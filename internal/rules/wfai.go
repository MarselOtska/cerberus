package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// WFAIID is the rule ID of WF-AI, an AI agent in a workflow that an outside
// user can trigger and that holds a write token.
const WFAIID = "WF-AI"

const (
	wfWrite   = "AI agent step runs on an event an outside user can trigger, and the job holds a write token"
	wfDefault = "AI agent step runs on an event an outside user can trigger, with the default token, " +
		"which may have write access"
	wfParse     = "Workflow: file could not be parsed, so its AI agent steps could not be checked"
	wfUnchecked = "Workflow: the file uses a form this rule does not read (anchor, alias, merge key, tag, " +
		"nesting deeper than 64 levels) " +
		"or is too large, so its AI agent steps could not be checked"
	wfOmitted = "Workflow: more than 50 AI agent steps run on events an outside user can trigger; " +
		"the rest of the file is not reported"
	wfCompositeWrite = "AI agent step in a local composite action runs on an event an outside user can trigger, " +
		"and the job holds a write token"
	wfCompositeDefault = "AI agent step in a local composite action runs on an event an outside user can trigger, " +
		"with the default token, which may have write access"
	wfAction = "Workflow: a local action this step uses is missing, could not be parsed, uses a form this rule " +
		"does not read or is too large, so its AI agent steps could not be checked"
)

// maxWorkflowBytes and maxWorkflowNodes cap the workflow WF-AI reads; past
// either it is one "could not be checked" finding.
const (
	maxWorkflowBytes = 1 << 20
	maxWorkflowNodes = 100_000
)

// maxWorkflowFindings caps the findings of one workflow; the next is one
// wfOmitted finding. wfOmitted names the number.
const maxWorkflowFindings = 50

// outsideEvents are the triggers whose run any GitHub user can start, or
// whose text any user writes: a comment, an issue, a review, a discussion,
// a pull request from a fork through pull_request_target, or a workflow run
// that such a pull request started.
func outsideEvents() []string {
	return []string{
		"pull_request_target", "issue_comment", "issues", "pull_request_review", "pull_request_review_comment",
		"discussion", "discussion_comment", "workflow_run",
	}
}

// aiActions are actions that run a coding agent or a model on the text of
// the event, matched by owner/name, without the ref, without case.
func aiActions() []string {
	return []string{
		"anthropics/claude-code-action", "anthropics/claude-code-base-action",
		"google-github-actions/run-gemini-cli", "google-gemini/gemini-cli-action",
		"openai/codex-action", "actions/ai-inference",
		"qodo-ai/pr-agent", "codium-ai/pr-agent", "coderabbitai/ai-pr-reviewer",
	}
}

// aiCommands are coding agent CLIs a run step can start.
func aiCommands() []string {
	return []string{
		"claude", "codex", "gemini", "copilot", "aider", "opencode", "goose", "cursor-agent", "qwen", "crush", "amp",
	}
}

// expression is one ${{ ... }} expression in a value.
var expression = regexp.MustCompile(`\$\{\{(.*?)\}\}`)

// tokenRef is a reference, anywhere in an expression, to a secret,
// secrets.NAME or secrets['NAME'], or to the token output of an earlier step,
// such as a GitHub App token from actions/create-github-app-token. So
// ${{ secrets.PAT || ” }} and ${{ steps.app.outputs.token || github.token }}
// count, as a lone reference does.
var tokenRef = regexp.MustCompile(`(?i)\bsecrets\s*(?:\.\s*([a-z0-9_]+)|\[\s*['"]([a-z0-9_]+)['"]\s*\])|` +
	`\bsteps\s*\.\s*[a-z0-9_-]+\s*\.\s*outputs\s*\.\s*[a-z0-9_-]*token\b`)

// passesToken reports whether a value passes a token from secrets other than
// the job's own GITHUB_TOKEN, such as a personal access token, or a step's
// token output: one whose write access the workflow's permissions do not
// limit.
func passesToken(value string) bool {
	for _, e := range expression.FindAllStringSubmatch(value, -1) {
		for _, m := range tokenRef.FindAllStringSubmatch(e[1], -1) {
			if !strings.EqualFold(m[1]+m[2], "GITHUB_TOKEN") {
				return true
			}
		}
	}

	return false
}

// githubInput is an action input that takes a GitHub token: token,
// github_token, github-token, gh_token, repo_token, a PAT. A model
// credential, such as claude_code_oauth_token or anthropic_api_key, is not.
var githubInput = regexp.MustCompile(`(?i)^(?:token|pat|repo[_-]token|personal[_-]access[_-]token|(?:github|gh)[_-](?:[a-z0-9_-]*[_-])?(?:token|pat)|[a-z0-9_-]*[_-]pat)$`)

// githubEnv is an environment variable the gh CLI, git credential helpers
// and agent CLIs read a GitHub token from: GH_TOKEN, GITHUB_TOKEN,
// GH_ENTERPRISE_TOKEN, GITHUB_PAT and the like.
var githubEnv = regexp.MustCompile(`(?i)^(?:(?:github|gh)_(?:[a-z0-9_]*_)?(?:token|pat)|[a-z0-9_]*_pat)$`)

// aiStep is one AI agent step, or one step whose local action could not be
// read: its key in the base comparison, the line of its uses or run key, and
// its message.
type aiStep struct {
	key string
	at  int
	msg string
}

// wfai reports each AI agent step of a workflow under .github/workflows
// that runs on an event an outside user can trigger in a job that holds a
// write token: permissions that grant write, a token from secrets passed to
// the step, or no permissions at all, which leaves the repository's default
// token. A step the base already had at the same path, with the same job
// and the same kind of token, is not reported. A workflow that does not
// parse or uses a form the reader does not model is one finding. High.
func wfai(f changeset.File, actions workflowActions) []review.Finding {
	base, head := actions.base.tree, actions.head.tree

	if f.Status == changeset.StatusDeleted || !workflowFile(f.NewPath.Raw()) {
		return nil
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	lines := splitLines(content)

	steps, read, form := workflowSteps(content, actions.head)

	var out []review.Finding

	switch read {
	case readUnparsed:
		out = []review.Finding{unparsed(WFAIID, wfParse, f)}
	case readUnchecked:
		if form >= 0 && form < len(lines) {
			out = []review.Finding{citeFinding(WFAIID, wfUnchecked, f.Path(), lines, form, -1)}
		} else {
			out = []review.Finding{unparsed(WFAIID, wfUnchecked, f)}
		}
	case readOK:
		out = newSteps(f, steps, baseSteps(f, base, actions.base), lines)
	}

	if len(out) == 0 {
		return nil
	}

	return maskFindings(out, nil)
}

// workflowFile reports whether p is a workflow GitHub runs: a .yml or .yaml
// file directly in .github/workflows.
func workflowFile(p string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(p), ".github/workflows/")
	ext := path.Ext(rest)

	return ok && !strings.Contains(rest, "/") && (ext == ".yml" || ext == ".yaml")
}

// newSteps are the findings of the steps the base did not have.
func newSteps(f changeset.File, steps []aiStep, before map[string]bool, lines []textLine) []review.Finding {
	var out []review.Finding

	for _, s := range steps {
		if before[s.key] || s.at < 0 || s.at >= len(lines) {
			continue
		}

		if len(out) == maxWorkflowFindings {
			return append(out, citeFinding(WFAIID, wfOmitted, f.Path(), lines, s.at, -1))
		}

		out = append(out, citeFinding(WFAIID, s.msg, f.Path(), lines, s.at, -1))
	}

	return out
}

// baseSteps are the keys of the AI agent steps of the base workflow at f's
// new path; none when f is new or the base does not have it or read it.
func baseSteps(f changeset.File, base Tree, actions *localActions) map[string]bool {
	out := map[string]bool{}

	if f.Status == changeset.StatusAdded {
		return out
	}

	content, ok := fileAt(base, f.NewPath)
	if !ok {
		return out
	}

	steps, read, _ := workflowSteps(content, actions)
	if read != readOK {
		return out
	}

	for _, s := range steps {
		out[s.key] = true
	}

	return out
}

// workflowSteps reads a workflow's AI agent steps that run on an outside
// event with a write or default token. A step that uses a local action,
// uses: ./dir, is read through dir/action.yml in tree (ADR 0012).
func workflowSteps(content review.Untrusted, actions *localActions) ([]aiStep, hookRead, int) {
	if content.Len() > maxWorkflowBytes {
		return nil, readUnchecked, -1
	}

	doc, read, form := readYAML([]byte(content.Raw()), 0, maxWorkflowNodes)
	if read != readOK {
		return nil, read, form
	}

	if doc.kind != yMap {
		return nil, readUnparsed, -1
	}

	on, _ := doc.get("on")
	if !outsideTrigger(on) {
		return nil, readOK, -1
	}

	top, topSet := doc.get("permissions")
	jobs, _ := doc.get("jobs")
	inherited := passesGitHubToken(doc, githubEnv, "env")

	var out []aiStep

	for i, id := range jobs.keys {
		job := jobs.vals[i]

		perms, set := job.get("permissions")
		if !set {
			perms, set = top, topSet
		}

		out = append(out, jobSteps(id, job, perms, set, inherited, actions)...)
	}

	return out, readOK, -1
}

// outsideTrigger reports whether a workflow's on value names an outside
// event: as a string, a list or a map's keys.
func outsideTrigger(on ynode) bool {
	events := on.strings()
	if on.kind == yMap {
		events = on.keys
	}

	for _, e := range events {
		for _, o := range outsideEvents() {
			if strings.EqualFold(strings.TrimSpace(e), o) {
				return true
			}
		}
	}

	return false
}

// jobSteps are a job's AI agent steps when its token can write. perms is
// the job's permissions, or the workflow's when the job sets none; set is
// false when neither does. inherited is whether the workflow's env passes a
// GitHub token, which every step sees, as it sees the job's env. A step that
// uses a local composite action with an AI agent step counts as one; a token
// the composite passes itself, or a token from secrets the step gives an
// input the composite hands on as a GitHub token, counts as the step's.
func jobSteps(id string, job, perms ynode, set, inherited bool, actions *localActions) []aiStep {
	write := set && grantsWrite(perms) || inherited || passesGitHubToken(job, githubEnv, "env")

	steps, _ := job.get("steps")

	var out []aiStep

	for _, st := range steps.items {
		ref, ok := agentOf(st, actions)
		if !ok {
			continue
		}

		if ref.unread {
			out = append(out, aiStep{key: id + "\x00" + ref.name + "\x00unchecked", at: ref.at, msg: wfAction})

			continue
		}

		stepWrite := write || ref.passed || passesGitHubToken(st, githubInput, "with") || passesGitHubToken(st, githubEnv, "env")
		if set && !stepWrite {
			continue
		}

		kind := "write"
		if !stepWrite {
			kind = "default"
		}

		out = append(out, aiStep{key: id + "\x00" + ref.name + "\x00" + kind, at: ref.at, msg: stepMessage(ref.composite, stepWrite)})
	}

	return out
}

// agentRef is the AI agent a step runs: its name in the base comparison and
// the line of its uses or run key. composite is an agent in a local composite
// action, and passed whether that action is handed or passes a GitHub token;
// unread is a local action WF-AI could not read.
type agentRef struct {
	name                      string
	at                        int
	composite, passed, unread bool
}

// agentOf is the AI agent of a step: the step itself, or the local composite
// action it uses. It is false for a step that runs none.
func agentOf(st ynode, actions *localActions) (agentRef, bool) {
	if name, at, ok := aiStepName(st); ok {
		return agentRef{name: name, at: at, composite: false, passed: false, unread: false}, true
	}

	dir, action, at, local := actions.step(st)

	switch {
	case !local || action.kind == actionOther:
		return agentRef{}, false
	case action.kind == actionUnchecked:
		return agentRef{name: "uses:./" + dir, at: at, composite: false, passed: false, unread: true}, true
	default:
		passed := action.token || passesForwarded(st, action.forwards)

		return agentRef{name: "uses:./" + dir + "\x00" + action.ai, at: at, composite: true, passed: passed, unread: false}, true
	}
}

// stepMessage is the finding's message for an AI agent step.
func stepMessage(composite, write bool) string {
	switch {
	case composite && write:
		return wfCompositeWrite
	case composite:
		return wfCompositeDefault
	case write:
		return wfWrite
	default:
		return wfDefault
	}
}

// grantsWrite reports whether a permissions value grants write: write-all,
// or any scope set to write. read-all, an empty map and read scopes do not;
// any other scalar is not one GitHub defines and counts as write.
func grantsWrite(perms ynode) bool {
	switch perms.kind {
	case yNull:
		return false
	case yScalar:
		v := strings.ToLower(strings.TrimSpace(perms.text))

		return v != "read-all" && v != "{}" && v != ""
	case yMap:
		for _, v := range perms.vals {
			if t := strings.ToLower(strings.TrimSpace(v.text)); v.kind != yScalar || (t != "read" && t != "none") {
				return true
			}
		}

		return false
	case yList:
	}

	return true
}

// passesGitHubToken reports whether node's key section (a step's with:, a
// step's or a job's env:) passes a token from secrets other than
// GITHUB_TOKEN under a name that takes a GitHub token.
func passesGitHubToken(node ynode, name *regexp.Regexp, key string) bool {
	section, _ := node.get(key)

	for i, k := range section.keys {
		v := section.vals[i]
		if v.kind != yScalar || !name.MatchString(k) {
			continue
		}

		if passesToken(v.text) {
			return true
		}
	}

	return false
}

// aiStepName names an AI agent step: the action without its ref for a uses
// step, or "run:" and the CLI for a run step, and the line of its key.
func aiStepName(step ynode) (string, int, bool) {
	if uses, ok := step.get("uses"); ok && uses.kind == yScalar {
		name, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(uses.text)), "@")
		for _, a := range aiActions() {
			if name == a || strings.HasPrefix(name, a+"/") {
				return name, uses.at, true
			}
		}

		return "", -1, false
	}

	run, ok := step.get("run")
	if !ok || run.kind != yScalar {
		return "", -1, false
	}

	if c, ok := aiCommand(run.text); ok {
		return "run:" + c, run.at, true
	}

	return "", -1, false
}

// aiCommand is the first coding agent CLI a run script starts, read as
// AGT-006 reads hook commands.
func aiCommand(script string) (string, bool) {
	for _, seg := range commandSegments(script) {
		i := commandWord(seg.words)
		if i < 0 {
			continue
		}

		prog := path.Base(seg.words[i])
		if slices.Contains(aiCommands(), prog) {
			return prog, true
		}
	}

	return "", false
}
