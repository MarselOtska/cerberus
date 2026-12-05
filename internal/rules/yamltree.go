package rules

import (
	"errors"

	"github.com/goccy/go-yaml/ast"

	"github.com/MarselOtska/cerberus/internal/yamldepth"
)

// ykind is the kind of a ynode.
type ykind int

const (
	yNull ykind = iota
	yScalar
	yList
	yMap
)

// ynode is a YAML value as the S15 rules read it: a scalar's text, a list's
// items, or a map's keys and values in file order. at is the index of the
// line the value starts on; for a map member it is the line of its key.
type ynode struct {
	kind  ykind
	text  string
	items []ynode
	keys  []string
	vals  []ynode
	at    int
}

// get is the value of key in a map, and whether the map has it.
func (n ynode) get(key string) (ynode, bool) {
	for i, k := range n.keys {
		if k == key {
			return n.vals[i], true
		}
	}

	return ynode{kind: yNull, text: "", items: nil, keys: nil, vals: nil, at: n.at}, false
}

// strings is a scalar as a one-item list, a list's scalar items, or nothing.
func (n ynode) strings() []string {
	switch n.kind {
	case yScalar:
		return []string{n.text}
	case yList:
		out := make([]string, 0, len(n.items))
		for _, it := range n.items {
			if it.kind == yScalar {
				out = append(out, it.text)
			}
		}

		return out
	case yNull, yMap:
	}

	return nil
}

// yamlReader converts a goccy AST to ynodes. Anchors, aliases, merge keys,
// tags and complex keys are forms it does not model: the first one makes the
// read unchecked and form names its line, as for lefthook files.
type yamlReader struct {
	offset    int
	nodes     int
	maxNodes  int
	unchecked bool
	form      int
}

// readYAML parses src, the text of the lines from index offset on, as one
// YAML document. It is unparsed when src does not parse or holds more than
// one document, and unchecked, with the index of the first such line, when
// it uses a form the reader does not model or has more than maxNodes nodes.
// Nesting deeper than yamldepth.MaxDepth, or more than yamldepth.MaxTokens
// tokens, is unchecked at the line where src passed the cap, before the
// parser runs. goccy's parser is not linear: it costs time and memory
// quadratic in depth and in the entries of a flat map, so the parse is
// bounded by the two caps, not by src. The walk after it visits each node
// once and never follows an alias.
func readYAML(src []byte, offset, maxNodes int) (ynode, hookRead, int) {
	none := ynode{kind: yNull, text: "", items: nil, keys: nil, vals: nil, at: -1}

	file, err := yamldepth.Parse(src)
	if line, ok := yamlLimit(err); ok {
		return none, readUnchecked, offset + line - 1
	}

	if err != nil || len(file.Docs) > 1 {
		return none, readUnparsed, -1
	}

	if len(file.Docs) == 0 {
		return none, readOK, -1
	}

	r := &yamlReader{offset: offset, nodes: 0, maxNodes: maxNodes, unchecked: false, form: -1}

	doc := r.node(file.Docs[0], -1)
	if r.unchecked {
		return none, readUnchecked, r.form
	}

	return doc, readOK, -1
}

// yamlLimit is the 1-based line where src passed a yamldepth cap, nesting
// or tokens, when err reports one.
func yamlLimit(err error) (int, bool) {
	var deep *yamldepth.TooDeepError
	if errors.As(err, &deep) {
		return deep.Line, true
	}

	var many *yamldepth.TooManyTokensError
	if errors.As(err, &many) {
		return many.Line, true
	}

	return 0, false
}

// lineOf is the line index of n, or fallback when n has no position.
func (r *yamlReader) lineOf(n ast.Node, fallback int) int {
	if n == nil {
		return fallback
	}

	tok := n.GetToken()
	if tok == nil || tok.Position == nil {
		return fallback
	}

	return r.offset + tok.Position.Line - 1
}

func (r *yamlReader) fail(n ast.Node, at int) {
	if !r.unchecked {
		r.form = r.lineOf(n, at)
	}

	r.unchecked = true
}

func (r *yamlReader) node(n ast.Node, at int) ynode {
	out := ynode{kind: yNull, text: "", items: nil, keys: nil, vals: nil, at: at}

	r.nodes++
	if r.unchecked || r.nodes > r.maxNodes {
		r.fail(n, at)

		return out
	}

	switch m := n.(type) {
	case nil, *ast.NullNode:
	case *ast.DocumentNode:
		if m.Body != nil {
			return r.node(m.Body, at)
		}
	case *ast.MappingNode:
		out.kind, out.at = yMap, r.lineOf(m, at)
		for _, v := range m.Values {
			r.member(&out, v)
		}
	case *ast.MappingValueNode:
		out.kind, out.at = yMap, r.lineOf(m.Key, at)
		r.member(&out, m)
	case *ast.SequenceNode:
		out.kind, out.at = yList, r.lineOf(m, at)
		for _, v := range m.Values {
			out.items = append(out.items, r.node(v, r.lineOf(v, out.at)))
		}
	case *ast.StringNode:
		out.kind, out.text, out.at = yScalar, m.Value, r.lineOf(m, at)
	case *ast.LiteralNode:
		out.kind, out.at = yScalar, r.lineOf(m, at)
		if m.Value != nil {
			out.text = m.Value.Value
		}
	case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.InfinityNode, *ast.NanNode:
		out.kind, out.text, out.at = yScalar, m.GetToken().Value, r.lineOf(m, at)
	default:
		r.fail(n, at)
	}

	return out
}

// member adds one key and its value to the map out. A key that is not a
// plain or quoted scalar, such as a merge key, is a form the reader does not
// model.
func (r *yamlReader) member(out *ynode, m *ast.MappingValueNode) {
	if m == nil {
		return
	}

	key, ok := keyName(m.Key)
	if !ok {
		r.fail(m.Key, out.at)

		return
	}

	at := r.lineOf(m.Key, out.at)
	v := r.node(m.Value, at)
	v.at = at

	out.keys = append(out.keys, key)
	out.vals = append(out.vals, v)
}
