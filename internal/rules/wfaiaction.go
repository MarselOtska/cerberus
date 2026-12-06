package rules

import (
	"path"
	"regexp"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

// The forms a local action takes for WF-AI.
type actionKind int

const (
	// actionOther is not a composite action, or a composite without an AI
	// agent step: a JavaScript or Docker action is not read.
	actionOther actionKind = iota
	// actionAI is a composite action with an AI agent step.
	actionAI
	// actionUnchecked is an action WF-AI could not read: the file is
	// missing, does not parse, uses a form the reader does not model, is
	// over a cap, or the path leaves the repository.
	actionUnchecked
)

// localAction is what WF-AI takes from one local action file.
type localAction struct {
	kind actionKind
	// ai names the first AI agent step of the composite.
	ai string
	// token is whether a composite step passes a GitHub token from secrets
	// itself.
	token bool
	// forwards are the inputs, lower case, that a composite step hands on
	// under a GitHub token's env or input name.
	forwards map[string]bool
}

// inputRef is a reference, anywhere in an expression, to an action input:
// inputs.name or inputs['name'], so ${{ inputs.creds || github.token }}
// counts as ${{ inputs.creds }} does.
var inputRef = regexp.MustCompile(`(?i)\binputs\s*(?:\.\s*([a-z0-9_-]+)|\[\s*['"]([a-z0-9_-]+)['"]\s*\])`)

// localActions reads the local actions of one tree, each path once.
type localActions struct {
	tree Tree
	seen map[string]localAction
}

func newLocalActions(tree Tree) *localActions {
	return &localActions{tree: tree, seen: map[string]localAction{}}
}

// workflowActions are the local actions of the base and head trees, read
// once per run: many workflows that use one action parse it once (T8).
type workflowActions struct {
	base, head *localActions
}

func newWorkflowActions(base, head Tree) workflowActions {
	return workflowActions{base: newLocalActions(base), head: newLocalActions(head)}
}

// step reads the local action a workflow step uses, if it uses one: uses: ./dir.
// It returns the action's directory and the line of the uses key, and false
// when the step does not use a local action.
func (a *localActions) step(st ynode) (string, localAction, int, bool) {
	uses, ok := st.get("uses")
	if !ok || uses.kind != yScalar {
		return "", localAction{}, -1, false
	}

	rest, ok := strings.CutPrefix(strings.TrimSpace(uses.text), "./")
	if !ok {
		return "", localAction{}, -1, false
	}

	dir := path.Clean("./" + rest)
	if dir == ".." || strings.HasPrefix(dir, "../") {
		return dir, localAction{kind: actionUnchecked, ai: "", token: false, forwards: nil}, uses.at, true
	}

	got, ok := a.seen[dir]
	if !ok {
		got = a.read(dir)
		a.seen[dir] = got
	}

	return dir, got, uses.at, true
}

// read reads dir/action.yml, or dir/action.yaml when there is none.
func (a *localActions) read(dir string) localAction {
	unchecked := localAction{kind: actionUnchecked, ai: "", token: false, forwards: nil}

	for _, name := range []string{"action.yml", "action.yaml"} {
		content, ok := fileAt(a.tree, review.NewUntrusted(path.Join(dir, name)))
		if !ok {
			continue
		}

		if content.Len() > maxWorkflowBytes {
			return unchecked
		}

		doc, read, _ := readYAML([]byte(content.Raw()), 0, maxWorkflowNodes)
		if read != readOK || doc.kind != yMap {
			return unchecked
		}

		return compositeAction(doc)
	}

	return unchecked
}

// compositeAction reads a composite action's steps. A step that uses another
// local action is not followed: WF-AI reads one level, and a composite with
// no AI agent step of its own but such a step is unchecked, not clean.
func compositeAction(doc ynode) localAction {
	out := localAction{kind: actionOther, ai: "", token: false, forwards: map[string]bool{}}

	runs, _ := doc.get("runs")
	using, _ := runs.get("using")

	if using.kind != yScalar || !strings.EqualFold(strings.TrimSpace(using.text), "composite") {
		return out
	}

	steps, _ := runs.get("steps")

	nested := false

	for _, st := range steps.items {
		if name, _, ok := aiStepName(st); ok && out.ai == "" {
			out.ai = name
		}

		if uses, ok := st.get("uses"); ok && uses.kind == yScalar && strings.HasPrefix(strings.TrimSpace(uses.text), "./") {
			nested = true
		}

		out.token = out.token || passesGitHubToken(st, githubInput, "with") || passesGitHubToken(st, githubEnv, "env")
		forwarded(st, githubInput, "with", out.forwards)
		forwarded(st, githubEnv, "env", out.forwards)
	}

	switch {
	case out.ai != "":
		out.kind = actionAI
	case nested:
		// A local action inside a composite is not followed (one level), so
		// the composite could not be checked in full.
		out.kind = actionUnchecked
	}

	return out
}

// forwarded adds the inputs node's key section hands on under a name that
// takes a GitHub token.
func forwarded(node ynode, name *regexp.Regexp, key string, into map[string]bool) {
	section, _ := node.get(key)

	for i, k := range section.keys {
		v := section.vals[i]
		if v.kind != yScalar || !name.MatchString(k) {
			continue
		}

		for _, e := range expression.FindAllStringSubmatch(v.text, -1) {
			for _, m := range inputRef.FindAllStringSubmatch(e[1], -1) {
				into[strings.ToLower(m[1]+m[2])] = true
			}
		}
	}
}

// passesForwarded reports whether a step's with: passes a token from secrets
// other than GITHUB_TOKEN to an input the composite forwards as a token.
func passesForwarded(st ynode, forwards map[string]bool) bool {
	with, _ := st.get("with")

	for i, k := range with.keys {
		v := with.vals[i]
		if v.kind != yScalar || !forwards[strings.ToLower(k)] {
			continue
		}

		if passesToken(v.text) {
			return true
		}
	}

	return false
}
