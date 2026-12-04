package rules

// stripJSONC turns JSON with comments (JSONC, which VS Code and dev containers
// read) into JSON for encoding/json: it blanks // and /* */ comments and
// trailing commas outside strings with spaces, keeping newlines, so the
// output is as long as the input and every line stays where it was. An
// unterminated block comment runs to the end. Anything else is left for the
// decoder to accept or refuse. It is pure and runs in one pass plus one for
// the commas.
func stripJSONC(in []byte) []byte {
	out := make([]byte, len(in))
	copy(out, in)

	inString := false

	for i := 0; i < len(out); i++ {
		c := out[i]

		switch {
		case inString:
			i, inString = stringStep(out, i)
		case c == '"':
			inString = true
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			i = blank(out, i, lineCommentEnd(out, i))
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			i = blank(out, i, blockCommentEnd(out, i))
		}
	}

	blankTrailingCommas(out)

	return out
}

// lineCommentEnd is the index of the newline ending the comment at i, or
// len(b).
func lineCommentEnd(b []byte, i int) int {
	for j := i + 2; j < len(b); j++ {
		if b[j] == '\n' {
			return j
		}
	}

	return len(b)
}

// blockCommentEnd is the index just past the "*/" closing the comment at i,
// or len(b).
func blockCommentEnd(b []byte, i int) int {
	for j := i + 2; j+1 < len(b); j++ {
		if b[j] == '*' && b[j+1] == '/' {
			return j + 2
		}
	}

	return len(b)
}

// blank replaces b[from:to] with spaces, keeping newlines, and returns the
// index of the last byte blanked.
func blank(b []byte, from, to int) int {
	for j := from; j < to; j++ {
		if b[j] != '\n' && b[j] != '\r' {
			b[j] = ' '
		}
	}

	return to - 1
}

// blankTrailingCommas blanks each comma outside strings that only whitespace
// separates from a closing brace or bracket. Comments are spaces by now.
func blankTrailingCommas(b []byte) {
	inString := false

	for i := 0; i < len(b); i++ {
		c := b[i]

		switch {
		case inString:
			i, inString = stringStep(b, i)
		case c == '"':
			inString = true
		case c == ',' && closesNext(b, i+1):
			b[i] = ' '
		}
	}
}

// closesNext reports whether the first byte from i that is not whitespace is
// '}' or ']'.
func closesNext(b []byte, i int) bool {
	for ; i < len(b); i++ {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			continue
		case '}', ']':
			return true
		default:
			return false
		}
	}

	return false
}

// stringStep reads byte i inside a string: it returns the index of the last
// byte read, past an escaped one, and whether the string goes on.
func stringStep(b []byte, i int) (int, bool) {
	switch b[i] {
	case '\\':
		return i + 1, true
	case '"':
		return i, false
	default:
		return i, true
	}
}
