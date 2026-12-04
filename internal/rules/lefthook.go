package rules

import (
	"errors"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml/ast"

	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/yamldepth"
)

// maxYAMLBytes caps a lefthook file, as config.MaxBytes caps .cerberus.yaml.
const maxYAMLBytes = 64 << 10

// maxYAMLNodes bounds the nodes one lefthook read visits, aliases followed
// included, so a small file cannot expand into a large walk.
const maxYAMLNodes = 10_000

// topKey is what a top-level lefthook key is to the read.
type topKey int

const (
	topOther topKey = iota // runs or loads something the read does not model
	topHook                // a git hook lefthook installs; its commands are read
	topInert               // a setting that names no command, file or source
)

// lefthookTop sorts a top-level key. The inert settings only shape output,
// version checks and file matching; none names a command, a file to run or a
// place to load hooks from. Any other key (templates, rc, source_dir,
// lefthook, extends, remotes, a custom hook) is topOther.
func lefthookTop(key string) topKey {
	switch key {
	case "applypatch-msg", "pre-applypatch", "post-applypatch",
		"pre-commit", "pre-merge-commit", "prepare-commit-msg",
		"commit-msg", "post-commit", "pre-rebase",
		"post-checkout", "post-merge", "pre-push",
		"pre-receive", "update", "proc-receive",
		"post-receive", "post-update", "reference-transaction",
		"push-to-checkout", "pre-auto-gc", "post-rewrite",
		"sendemail-validate", "fsmonitor-watchman",
		"p4-changelist", "p4-prepare-changelist",
		"p4-post-changelist", "p4-pre-submit", "post-index-change":
		return topHook
	case "assert_lefthook_installed", "colors", "no_tty", "min_version",
		"output", "skip_output", "skip_lfs", "glob_matcher":
		return topInert
	default:
		return topOther
	}
}

// lefthookCommands reads every run:, files: and runner: value of a lefthook
// file, wherever it nests (commands, scripts, jobs), each named by the keys
// above it (pre-commit.commands.lint.run). An alias is read as the anchor
// before it, and a hook that is an alias of another runs that hook's
// commands under its own name. The lines are those of the key through the end
// of its value. Forms the read does not model (a top-level key that is
// neither a git hook nor an inert setting, such as templates, lefthook, rc,
// source_dir, extends or remotes; a tag; an anchor defined twice; an alias or
// merge key; a command that is not a string) make the file unchecked rather
// than read in part, and the int is the index of the line holding the first
// of them, -1 when no line is known.
func lefthookCommands(content review.Untrusted, lines []textLine) ([]hookCmd, hookRead, int) {
	if content.Len() > maxYAMLBytes {
		return nil, readUnparsed, -1
	}

	file, err := yamldepth.Parse([]byte(content.Raw()))

	var deep *yamldepth.TooDeepError
	if errors.As(err, &deep) {
		form := deep.Line - 1
		if form >= len(lines) {
			form = -1
		}

		return nil, readUnchecked, form
	}

	if err != nil {
		return nil, readUnparsed, -1
	}

	r := &lefthookReader{anchors: map[string]ast.Node{}, runs: nil, nodes: 0, unchecked: false, form: -1}
	for _, doc := range file.Docs {
		r.walk(doc, "")
	}

	if r.unchecked {
		form := r.form
		if form >= len(lines) {
			form = -1
		}

		return nil, readUnchecked, form
	}

	out := make([]hookCmd, 0, len(r.runs))

	for _, run := range r.runs {
		tok := run.key.GetToken()
		at, to := yamlSpan(lines, tok.Position.Line-1, tok.Position.Column-1)
		text := run.text
		if run.script != "" {
			text = spanText(lines, at, to)
		}

		out = append(out, hookCmd{loc: run.loc, text: text, elems: nil, at: at, to: to, script: run.script})
	}

	return out, readOK, -1
}

type lefthookReader struct {
	anchors   map[string]ast.Node
	runs      []lefthookRun
	nodes     int
	unchecked bool
	form      int
}

// fail marks the file unchecked at n, the first unmodelled form it meets.
func (r *lefthookReader) fail(n ast.Node) {
	if !r.unchecked && n != nil {
		if tok := n.GetToken(); tok != nil && tok.Position != nil {
			r.form = tok.Position.Line - 1
		}
	}

	r.unchecked = true
}

// lefthookRun is one command: the keys above it, its key and its text. A
// script entry has script set to <hook>/<file> and its text is read from
// the lines of the entry.
type lefthookRun struct {
	loc    string
	key    ast.Node
	text   string
	script string
}

func (r *lefthookReader) walk(n ast.Node, loc string) {
	r.nodes++
	if r.unchecked {
		return
	}

	if r.nodes > maxYAMLNodes {
		r.fail(n)

		return
	}

	switch m := n.(type) {
	case *ast.DocumentNode:
		r.walk(m.Body, loc)
	case *ast.MappingNode:
		for _, v := range m.Values {
			r.walk(v, loc)
		}
	case *ast.MappingValueNode:
		r.pair(m, loc)
	case *ast.SequenceNode:
		for i, v := range m.Values {
			r.walk(v, loc+"["+strconv.Itoa(i)+"]")
		}
	case *ast.AnchorNode:
		r.anchor(m)
		r.walk(m.Value, loc)
	case *ast.AliasNode:
		r.walk(r.target(m), loc)
	case *ast.TagNode, *ast.MappingKeyNode, *ast.MergeKeyNode:
		r.fail(n)
	}
}

// pair reads one key and its value. At the top only git hook names are read
// and inert settings skipped; any other key (templates, rc, source_dir,
// lefthook, extends, remotes) runs or loads something this rule does not
// read.
func (r *lefthookReader) pair(m *ast.MappingValueNode, loc string) {
	key, ok := keyName(m.Key)

	top := topHook
	if loc == "" {
		top = lefthookTop(key)
	}

	if !ok || top == topOther {
		r.fail(m.Key)

		return
	}

	if top == topInert {
		return
	}

	at := key
	if loc != "" {
		at = loc + "." + key
	}

	hook, rest, _ := strings.Cut(loc, ".")

	switch {
	case rest == "scripts" && !strings.Contains(hook, "["):
		// A scripts: entry names a file under .lefthook/<hook>/.
		r.runs = append(r.runs, lefthookRun{loc: at, key: m.Key, text: "", script: hook + "/" + key})
		r.walk(m.Value, at)
	case key == "script":
		r.jobScript(m, at, hook)
	case key == "run", key == "files", key == "runner":
		r.command(m, at)
	default:
		r.walk(m.Value, at)
	}
}

// jobScript records a job's script: value, a file under .lefthook/<hook>/;
// a value that is not a string is not a form the read models.
func (r *lefthookReader) jobScript(m *ast.MappingValueNode, loc, hook string) {
	hook, _, _ = strings.Cut(hook, "[")

	v, ok := r.resolve(m.Value).(*ast.StringNode)
	if !ok {
		r.fail(m.Value)

		return
	}

	r.runs = append(r.runs, lefthookRun{loc: loc, key: m.Key, text: "", script: hook + "/" + v.Value})
}

// keyName is a plain or quoted key's text; false for a key the read does not
// model: a tag, an anchor, an alias, a merge key or a complex key.
func keyName(k ast.MapKeyNode) (string, bool) {
	switch m := k.(type) {
	case nil:
		return "", false
	case *ast.StringNode:
		return m.Value, true
	case *ast.TagNode, *ast.AnchorNode, *ast.AliasNode, *ast.MergeKeyNode, *ast.MappingKeyNode:
		return "", false
	default:
		tok := k.GetToken()
		if tok == nil {
			return "", false
		}

		return tok.Value, true
	}
}

// command records a command value: a string or a block scalar. An empty
// value runs nothing; any other value is not a command the read models.
func (r *lefthookReader) command(m *ast.MappingValueNode, loc string) {
	var text string

	switch v := r.resolve(m.Value).(type) {
	case nil, *ast.NullNode:
		return
	case *ast.StringNode:
		text = v.Value
	case *ast.LiteralNode:
		if v.Value == nil {
			return
		}

		text = v.Value.Value
	default:
		r.fail(m.Value)

		return
	}

	r.runs = append(r.runs, lefthookRun{loc: loc, key: m.Key, text: text, script: ""})
}

// anchor records an anchor in document order. A name anchored again on
// another value is a form the read does not model.
func (r *lefthookReader) anchor(m *ast.AnchorNode) {
	name := ""
	if m.Name != nil {
		name = m.Name.String()
	}

	if prev, ok := r.anchors[name]; ok && prev != m.Value {
		r.fail(m)

		return
	}

	r.anchors[name] = m.Value
}

// target is the value an alias names, from the anchors seen before it.
func (r *lefthookReader) target(m *ast.AliasNode) ast.Node {
	if m.Value == nil {
		return nil
	}

	return r.anchors[m.Value.String()]
}

// resolve follows anchors and aliases to the value they hold, a few steps at
// most.
func (r *lefthookReader) resolve(n ast.Node) ast.Node {
	for range 4 {
		switch m := n.(type) {
		case *ast.AnchorNode:
			r.anchor(m)
			n = m.Value
		case *ast.AliasNode:
			n = r.target(m)
		default:
			return n
		}
	}

	return n
}

// spanText is the text of lines at through to; to is -1 for at alone.
func spanText(lines []textLine, at, to int) string {
	if at < 0 {
		return ""
	}

	to = max(to, at)
	parts := make([]string, 0, to-at+1)

	for _, l := range lines[at : to+1] {
		parts = append(parts, l.Text.Raw())
	}

	return strings.Join(parts, "\n")
}

// yamlSpan is the lines of a value whose key is on line at, column col: the
// key's line and every line after it that is blank or indented past col,
// trailing blank lines left out. -1 when at is not a line.
func yamlSpan(lines []textLine, at, col int) (int, int) {
	if at < 0 || at >= len(lines) {
		return -1, -1
	}

	to := at

	for i := at + 1; i < len(lines); i++ {
		s := lines[i].Text.Raw()

		trimmed := strings.TrimLeft(s, " ")
		if trimmed == "" {
			continue
		}

		if len(s)-len(trimmed) <= col {
			break
		}

		to = i
	}

	return at, to
}
