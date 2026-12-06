package rules_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
)

const (
	msgWFWrite   = "AI agent step runs on an event an outside user can trigger, and the job holds a write token"
	msgWFDefault = "AI agent step runs on an event an outside user can trigger, with the default token, " +
		"which may have write access"
	msgWFParse     = "Workflow: file could not be parsed, so its AI agent steps could not be checked"
	msgWFUnchecked = "Workflow: the file uses a form this rule does not read (anchor, alias, merge key, tag, " +
		"nesting deeper than 64 levels) " +
		"or is too large, so its AI agent steps could not be checked"
	msgWFOmitted = "Workflow: more than 50 AI agent steps run on events an outside user can trigger; " +
		"the rest of the file is not reported"
)

func TestWFAI(t *testing.T) {
	t.Parallel()

	const wf = ".github/workflows/claude.yml"

	note := rules.ExperimentalNote
	comment := `name: claude
on:
  issue_comment:
    types: [created]
permissions:
  contents: write
  pull-requests: write
jobs:
  claude:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
`
	readOnly := strings.Replace(comment, "  contents: write\n  pull-requests: write\n", "  contents: read\n", 1)
	noPerms := strings.Replace(comment, "permissions:\n  contents: write\n  pull-requests: write\n", "", 1)
	pushOnly := strings.Replace(comment, "on:\n  issue_comment:\n    types: [created]\n", "on: push\n", 1)
	jobRead := strings.Replace(comment, "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    permissions: read-all\n", 1)
	pat := strings.Replace(readOnly, "          anthropic_api_key:", "          github_token: ${{ secrets.BOT_PAT }}\n          anthropic_api_key:", 1)
	with := func(line string) string {
		return strings.Replace(readOnly, "          anthropic_api_key:", "          "+line+"\n          anthropic_api_key:", 1)
	}
	stepEnv := func(line string) string {
		return strings.Replace(readOnly, "        with:\n", "        env:\n          "+line+"\n        with:\n", 1)
	}
	jobEnv := strings.Replace(readOnly, "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    env:\n      GH_TOKEN: ${{ secrets.BOT_PAT }}\n", 1)
	wfEnv := strings.Replace(readOnly, "jobs:\n", "env:\n  GH_TOKEN: ${{ secrets.BOT_PAT }}\njobs:\n", 1)
	cli := `on: [pull_request_target]
permissions: write-all
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - run: |
          npm i -g @openai/codex
          codex exec "review this PR"
      - run: echo done
`
	gemini := `on:
  issues:
jobs:
  triage:
    permissions:
      issues: write
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
`

	tests := []struct {
		name       string
		file       changeset.File
		base, head rules.MapTree
		want       []ruleGot
	}{
		{"comment trigger, write token", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: comment}, []ruleGot{high(13, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"read-only token", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: readOnly}, nil},
		{"job overrides with read-all", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: jobRead}, nil},
		{"no permissions: the default token", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: noPerms}, []ruleGot{high(10, msgWFDefault+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"a token from secrets", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: pat}, []ruleGot{high(12, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		// A model credential is not a GitHub token (N3); only a GitHub token or
		// PAT from secrets, passed under a GitHub token's input or env name,
		// can write whatever the job's permissions say.
		{"a model OAuth token", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("claude_code_oauth_token: ${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}")}, nil},
		{"a model API token", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("openai_token: ${{ secrets.OPENAI_TOKEN }}")}, nil},
		{"the job's own token", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("github_token: ${{ secrets.GITHUB_TOKEN }}")}, nil},
		{"github-token input", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("github-token: ${{ secrets.BOT_PAT }}")}, []ruleGot{high(12, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"token input", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("token: ${{ secrets.RELEASE }}")}, []ruleGot{high(12, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"a PAT input", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("bot_pat: ${{ secrets.BOT }}")}, []ruleGot{high(12, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"GH_TOKEN in the step env", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: stepEnv("GH_TOKEN: ${{ secrets.BOT_PAT }}")}, []ruleGot{high(12, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"a model key in the step env", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: stepEnv("ANTHROPIC_API_KEY: ${{ secrets.KEY }}")}, nil},
		{"GH_TOKEN in the job env", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: jobEnv}, []ruleGot{high(14, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"GH_TOKEN in the workflow env", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: wfEnv}, []ruleGot{high(14, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		// A GitHub App token from an earlier step writes what the app may.
		{"an app token input", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("github_token: ${{ steps.app.outputs.token }}")}, []ruleGot{high(12, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"an app token in the step env", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: stepEnv("GH_TOKEN: ${{ steps.app-token.outputs.token }}")}, []ruleGot{high(12, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"a step output that is no token", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("github_token: ${{ steps.x.outputs.result }}")}, nil},
		{"an app token under a model input", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: with("openai_api_key: ${{ steps.app.outputs.token }}")}, nil},
		{"push only", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: pushOnly}, nil},
		{"CLI in a run step", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: cli}, []ruleGot{high(7, msgWFWrite+note, "      - run: |")}},
		{"job-level write", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: gemini}, []ruleGot{high(9, msgWFWrite+note, "      - uses: google-github-actions/run-gemini-cli@v0")}},
		{"already in the base", modified(wf, changeset.StatusModified), rules.MapTree{wf: comment}, rules.MapTree{wf: comment + "# x\n"}, nil},
		{"trigger added to a base workflow", modified(wf, changeset.StatusModified), rules.MapTree{wf: pushOnly}, rules.MapTree{wf: comment}, []ruleGot{high(13, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"renamed: compared at the new path", renamed(".github/workflows/old.yml", wf), rules.MapTree{".github/workflows/old.yml": comment}, rules.MapTree{wf: comment}, []ruleGot{high(13, msgWFWrite+note, "      - uses: anthropics/claude-code-action@v1")}},
		{"does not parse", addedTo(wf, "on: ["), nil, rules.MapTree{wf: "keep\non: [\n"}, []ruleGot{high(2, msgWFParse+note, "on: [")}},
		{"alias", modified(wf, changeset.StatusAdded), nil, rules.MapTree{wf: "on: &t push\nx: *t\n"}, []ruleGot{high(1, msgWFUnchecked+note, "on: &t push")}},
		{"not a workflow", modified("ci/claude.yml", changeset.StatusAdded), nil, rules.MapTree{"ci/claude.yml": comment}, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := changeset.Diff{Files: []changeset.File{tc.file}}

			got := gotOf(rules.Run(rules.Input{Diff: d, Base: tc.base, Head: tc.head}), rules.WFAIID)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// One workflow gives at most 50 findings and one for the rest.
func TestWFAIOmitted(t *testing.T) {
	t.Parallel()

	var b strings.Builder

	b.WriteString("on: issues\npermissions: write-all\njobs:\n  a:\n    steps:\n")
	b.WriteString(strings.Repeat("      - uses: openai/codex-action@v1\n", 60))

	head := rules.MapTree{".github/workflows/a.yml": b.String()}
	d := changeset.Diff{Files: []changeset.File{modified(".github/workflows/a.yml", changeset.StatusAdded)}}

	got := gotOf(rules.Run(rules.Input{Diff: d, Head: head}), rules.WFAIID)
	if len(got) != 51 || !strings.HasPrefix(got[50].Message, msgWFOmitted) {
		t.Errorf("got %d findings, last %+v", len(got), got[len(got)-1])
	}
}

const (
	msgWFCompositeWrite = "AI agent step in a local composite action runs on an event an outside user can trigger, " +
		"and the job holds a write token"
	msgWFCompositeDefault = "AI agent step in a local composite action runs on an event an outside user can trigger, " +
		"with the default token, which may have write access"
	msgWFAction = "Workflow: a local action this step uses is missing, could not be parsed, uses a form this rule " +
		"does not read or is too large, so its AI agent steps could not be checked"
)

// TestWFAIComposite follows a step's uses: ./path into the composite action
// in the head tree, one level deep.
func TestWFAIComposite(t *testing.T) {
	t.Parallel()

	const (
		wf  = ".github/workflows/triage.yml"
		act = ".github/actions/agent/action.yml"
	)

	note := rules.ExperimentalNote
	caller := func(perms, with string) string {
		s := "on:\n  issue_comment:\n" + perms + "jobs:\n  run:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./.github/actions/agent\n"
		if with != "" {
			s += "        with:\n          " + with + "\n"
		}

		return s
	}
	write := "permissions:\n  contents: write\n"
	read := "permissions:\n  contents: read\n"
	composite := func(steps string) string {
		return "name: agent\ndescription: d\ninputs:\n  creds:\n    description: c\nruns:\n  using: composite\n  steps:\n" + steps
	}
	claude := "    - shell: bash\n      run: claude -p \"act on the comment\"\n"
	forwarded := "    - shell: bash\n      env:\n        GH_TOKEN: ${{ inputs.creds }}\n      run: claude -p \"act on the comment\"\n"
	inner := composite("    - uses: ./.github/actions/inner\n")
	cite := "      - uses: ./.github/actions/agent"

	tests := []struct {
		name string
		head rules.MapTree
		base rules.MapTree
		want []ruleGot
	}{
		{"composite starts claude, write token", rules.MapTree{wf: caller(write, ""), act: composite(claude)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"action.yaml", rules.MapTree{wf: caller(write, ""), ".github/actions/agent/action.yaml": composite(claude)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"composite uses an AI action", rules.MapTree{wf: caller(write, ""), act: composite("    - uses: anthropics/claude-code-action@v1\n")}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"default token", rules.MapTree{wf: caller("", ""), act: composite(claude)}, nil, []ruleGot{high(8, msgWFCompositeDefault+note, cite)}},
		{"read token", rules.MapTree{wf: caller(read, ""), act: composite(claude)}, nil, nil},
		{"a PAT under a token input", rules.MapTree{wf: caller(read, "token: ${{ secrets.BOT_PAT }}"), act: composite(claude)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"a PAT the composite forwards as GH_TOKEN", rules.MapTree{wf: caller(read, "creds: ${{ secrets.BOT_PAT }}"), act: composite(forwarded)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"forwarded with a default to the job token", rules.MapTree{wf: caller(read, "creds: ${{ secrets.BOT_PAT }}"), act: composite("    - shell: bash\n      env:\n        GH_TOKEN: ${{ inputs.creds || github.token }}\n      run: claude -p \"act on the comment\"\n")}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"forwarded through inputs['creds']", rules.MapTree{wf: caller(read, "creds: ${{ secrets.BOT_PAT }}"), act: composite("    - shell: bash\n      env:\n        GH_TOKEN: ${{ inputs['creds'] }}\n      run: claude -p \"act on the comment\"\n")}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"a PAT with a default the composite forwards", rules.MapTree{wf: caller(read, "creds: ${{ secrets.BOT_PAT || '' }}"), act: composite(forwarded)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"a PAT with a default under a token input", rules.MapTree{wf: caller(read, "token: ${{ secrets.BOT_PAT || '' }}"), act: composite(claude)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"a PAT through secrets['BOT_PAT']", rules.MapTree{wf: caller(read, "token: ${{ secrets['BOT_PAT'] }}"), act: composite(claude)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"GITHUB_TOKEN with a default stays the job's", rules.MapTree{wf: caller(read, "token: ${{ secrets.GITHUB_TOKEN || '' }}"), act: composite(claude)}, nil, nil},
		{"a PAT under an input the composite does not forward", rules.MapTree{wf: caller(read, "creds: ${{ secrets.BOT_PAT }}"), act: composite(claude)}, nil, nil},
		// GITHUB_TOKEN is the job's own token: the permissions say what it can do.
		{"GITHUB_TOKEN forwarded, read permissions", rules.MapTree{wf: caller(read, "creds: ${{ secrets.GITHUB_TOKEN }}"), act: composite(forwarded)}, nil, nil},
		{"GITHUB_TOKEN forwarded, write permissions", rules.MapTree{wf: caller(write, "creds: ${{ secrets.GITHUB_TOKEN }}"), act: composite(forwarded)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"composite without an agent", rules.MapTree{wf: caller(write, ""), act: composite("    - shell: bash\n      run: make test\n")}, nil, nil},
		{"a JavaScript action is not followed", rules.MapTree{wf: caller(write, ""), act: "name: a\nruns:\n  using: node20\n  main: index.js\n"}, nil, nil},
		// Depth 1: a composite that calls another local action is not followed, and
		// is reported as could not be checked, not passed in silence.
		{"nested composite not followed", rules.MapTree{wf: caller(write, ""), act: inner, ".github/actions/inner/action.yml": composite(claude)}, nil, []ruleGot{high(10, msgWFAction+note, cite)}},
		{"missing action", rules.MapTree{wf: caller(write, "")}, nil, []ruleGot{high(10, msgWFAction+note, cite)}},
		{"action does not parse", rules.MapTree{wf: caller(write, ""), act: "runs: [\n"}, nil, []ruleGot{high(10, msgWFAction+note, cite)}},
		{"action uses an alias", rules.MapTree{wf: caller(write, ""), act: "x: &a composite\nruns:\n  using: *a\n"}, nil, []ruleGot{high(10, msgWFAction+note, cite)}},
		{"action too large", rules.MapTree{wf: caller(write, ""), act: composite(claude) + "#" + strings.Repeat("x", 1<<20) + "\n"}, nil, []ruleGot{high(10, msgWFAction+note, cite)}},
		{"path leaves the repository", rules.MapTree{wf: strings.Replace(caller(write, ""), "./.github/actions/agent", "./../agent", 1)}, nil, []ruleGot{high(10, msgWFAction+note, "      - uses: ./../agent")}},
		{"push only", rules.MapTree{wf: strings.Replace(caller(write, ""), "issue_comment", "push", 1)}, nil, nil},
		{"root action", rules.MapTree{wf: strings.Replace(caller(write, ""), "./.github/actions/agent", "./", 1), "action.yml": composite(claude)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, "      - uses: ./")}},
		// A token one composite step is given does not carry over to the next step.
		{"token stays with its step", rules.MapTree{wf: caller(read, "creds: ${{ secrets.BOT_PAT }}") + "      - uses: anthropics/claude-code-action@v1\n", act: composite(forwarded)}, nil, []ruleGot{high(10, msgWFCompositeWrite+note, cite)}},
		{"already in the base", rules.MapTree{wf: caller(write, "") + "# x\n", act: composite(claude)}, rules.MapTree{wf: caller(write, ""), act: composite(claude)}, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			status := changeset.StatusAdded
			if tc.base != nil {
				status = changeset.StatusModified
			}

			d := changeset.Diff{Files: []changeset.File{modified(wf, status)}}

			got := gotOf(rules.Run(rules.Input{Diff: d, Base: tc.base, Head: tc.head}), rules.WFAIID)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// countingTree counts the reads of each path.
type countingTree struct {
	rules.MapTree

	reads map[string]int
}

func (c *countingTree) File(p review.Untrusted) (review.Untrusted, bool) {
	c.reads[p.Raw()]++

	return c.MapTree.File(p)
}

// Three workflows that use the same local action, in one run, read its file
// once.
func TestWFAICompositeReadOncePerRun(t *testing.T) {
	t.Parallel()

	step := "      - uses: ./.github/actions/agent\n"
	wf := "on: issues\npermissions: write-all\njobs:\n  a:\n    steps:\n" + step
	head := &countingTree{MapTree: rules.MapTree{
		".github/actions/agent/action.yml": "runs:\n  using: composite\n  steps:\n    - run: codex exec x\n      shell: bash\n",
	}, reads: map[string]int{}}

	var files []changeset.File

	for _, name := range []string{"a", "b", "c"} {
		p := ".github/workflows/" + name + ".yml"
		head.MapTree[p] = wf
		files = append(files, modified(p, changeset.StatusAdded))
	}

	got := gotOf(rules.Run(rules.Input{Diff: changeset.Diff{Files: files}, Head: head}), rules.WFAIID)
	if len(got) != 3 {
		t.Errorf("got %d findings, want 3", len(got))
	}

	if n := head.reads[".github/actions/agent/action.yml"]; n != 1 {
		t.Errorf("action.yml read %d times, want 1", n)
	}
}

// Three steps that use the same local action read its file once.
func TestWFAICompositeReadOnce(t *testing.T) {
	t.Parallel()

	const wf = ".github/workflows/a.yml"

	step := "      - uses: ./.github/actions/agent\n"
	head := &countingTree{MapTree: rules.MapTree{
		wf:                                 "on: issues\npermissions: write-all\njobs:\n  a:\n    steps:\n" + step + step + step,
		".github/actions/agent/action.yml": "runs:\n  using: composite\n  steps:\n    - run: codex exec x\n      shell: bash\n",
	}, reads: map[string]int{}}

	got := rules.WFAI(modified(wf, changeset.StatusAdded), nil, head)
	if len(got) != 3 {
		t.Errorf("got %d findings, want 3", len(got))
	}

	if n := head.reads[".github/actions/agent/action.yml"]; n != 1 {
		t.Errorf("action.yml read %d times, want 1", n)
	}
}
