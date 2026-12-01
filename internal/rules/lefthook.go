package rules

import (
	"strconv"
	"strings"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"

	"github.com/MarselOtska/cerberus/internal/review"
)

// maxYAMLBytes caps a lefthook file, as config.MaxBytes caps .cerberus.yaml.
const maxYAMLBytes = 64 << 10

// maxYAMLNodes bounds the nodes one lefthook read visits, aliases followed
// included, so a small file cannot expand into a large walk.
const maxYAMLNodes = 10_000

// lefthookCommands reads every run:, files: and runner: value of a lefthook
// file, wherever it nests (commands, scripts, jobs), each named by the keys
// above it (pre-commit.commands.lint.run). An alias is read as the anchor
// before it, and a hook that is an alias of another runs that hook's
// commands under its own name. The lines are those of the key through the end
// of its value. Forms the read does not model (a tag, an anchor defined
// twice, an alias or merge key, extends or remotes, a command that is not a
// string) make the file unchecked rather than read in part.
func lefthookCommands(content review.Untrusted, lines []textLine) ([]hookCmd, hookRead) {
	if content.Len() > maxYAMLBytes {
		return nil, readUnparsed
	}

	file, err := parser.ParseBytes([]byte(content.Raw()), 0)
	if err != nil {
		return nil, readUnparsed
	}

	r := &lefthookReader{anchors: map[string]ast.Node{}, runs: nil, nodes: 0, unchecked: false}
	for _, doc := range file.Docs {
		r.walk(doc, "")
	}

	if r.unchecked {
		return nil, readUnchecked
	}

	out := make([]hookCmd, 0, len(r.runs))

	for _, run := range r.runs {
		tok := run.key.GetToken()
		at, to := yamlSpan(lines, tok.Position.Line-1, tok.Position.Column-1)
		out = append(out, hookCmd{loc: run.loc, text: run.text, elems: nil, at: at, to: to})
	}

	return out, readOK
}

type lefthookReader struct {
	anchors   map[string]ast.Node
	runs      []lefthookRun
	nodes     int
	unchecked bool
}

// lefthookRun is one command: the keys above it, its key and its text.
type lefthookRun struct {
	loc  string
	key  ast.Node
	text string
}

func (r *lefthookReader) walk(n ast.Node, loc string) {
	r.nodes++
	if r.unchecked || r.nodes > maxYAMLNodes {
		r.unchecked = true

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
		r.unchecked = true
	}
}

// pair reads one key and its value. extends and remotes at the top load
// hooks from files and repositories this rule does not read.
func (r *lefthookReader) pair(m *ast.MappingValueNode, loc string) {
	key, ok := keyName(m.Key)
	if !ok || (loc == "" && (key == "extends" || key == "remotes")) {
		r.unchecked = true

		return
	}

	at := key
	if loc != "" {
		at = loc + "." + key
	}

	switch key {
	case "run", "files", "runner":
		r.command(m, at)
	default:
		r.walk(m.Value, at)
	}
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
		r.unchecked = true

		return
	}

	r.runs = append(r.runs, lefthookRun{loc: loc, key: m.Key, text: text})
}

// anchor records an anchor in document order. A name anchored again on
// another value is a form the read does not model.
func (r *lefthookReader) anchor(m *ast.AnchorNode) {
	name := ""
	if m.Name != nil {
		name = m.Name.String()
	}

	if prev, ok := r.anchors[name]; ok && prev != m.Value {
		r.unchecked = true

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
