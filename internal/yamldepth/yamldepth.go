// Package yamldepth parses YAML with goccy/go-yaml after a check of nesting
// depth.
//
// goccy's parser allocates memory quadratic in the depth of nested flow
// collections: 64 KiB of "[" allocates 1.7 GB, and a 1 MiB workflow of them
// got the process killed. Its lexer is linear. Parse lexes the source once,
// measures the nesting of the tokens, the same tokens the parser reads, and
// hands them to the parser only when the depth is within MaxDepth. Brackets
// inside quoted strings, comments and block scalars are inside one token, so
// they are not counted, and a closing bracket the lexer did not read as one
// cannot hide an opening one.
package yamldepth

import (
	"fmt"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

// MaxDepth is the most levels of nesting Parse accepts. A workflow, a
// lefthook file or a skill's front matter nests fewer than ten.
const MaxDepth = 64

// TooDeepError reports YAML nested deeper than MaxDepth.
type TooDeepError struct {
	// Line is the 1-based line of the token that went past the cap.
	Line int
}

func (e *TooDeepError) Error() string { return "yaml: nested too deep" }

// Option is a parser option.
type Option = parser.Option

// AllowDuplicateMapKey lets duplicate mapping keys through the parser.
func AllowDuplicateMapKey() Option { return parser.AllowDuplicateMapKey() }

// Parse parses src as goccy's parser.ParseBytes does, but returns a
// *TooDeepError, without running the parser, when src nests deeper than
// MaxDepth. Its cost before the parser is linear in src.
func Parse(src []byte, opts ...Option) (*ast.File, error) {
	tokens := lexer.Tokenize(string(src))

	if line := tooDeep(tokens); line > 0 {
		return nil, &TooDeepError{Line: line}
	}

	file, err := parser.Parse(tokens, 0, opts...)
	if err != nil {
		return nil, fmt.Errorf("yaml: %w", err)
	}

	return file, nil
}

// tooDeep is the 1-based line of the first token nested deeper than
// MaxDepth, or 0. Depth is the open flow collections plus the open block
// levels. A block level opens at a sequence entry or a mapping key in block
// context, keyed by its column; a sequence entry ranks above a key at the
// same column, since a block sequence may sit at its parent key's indent.
func tooDeep(tokens token.Tokens) int {
	flow := 0

	var block []int

	for i, tk := range tokens {
		t := tk.Type

		switch {
		case t == token.SequenceStartType || t == token.MappingStartType:
			flow++
		case t == token.SequenceEndType || t == token.MappingEndType:
			flow = max(flow-1, 0)
		case flow > 0:
		case t == token.SequenceEntryType:
			block = openBlock(block, 2*column(tk)+1)
		case t == token.MappingKeyType || i+1 < len(tokens) && tokens[i+1].Type == token.MappingValueType:
			block = openBlock(block, 2*column(tk))
		}

		if len(block)+flow > MaxDepth {
			return line(tk)
		}
	}

	return 0
}

// openBlock closes the block levels deeper than level and opens level.
func openBlock(block []int, level int) []int {
	for len(block) > 0 && block[len(block)-1] > level {
		block = block[:len(block)-1]
	}

	if len(block) == 0 || block[len(block)-1] < level {
		block = append(block, level)
	}

	return block
}

func column(tk *token.Token) int {
	if tk.Position == nil {
		return 0
	}

	return tk.Position.Column
}

func line(tk *token.Token) int {
	if tk.Position == nil || tk.Position.Line < 1 {
		return 1
	}

	return tk.Position.Line
}
