package rules

import (
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

// maxFrontLines, maxFrontBytes and maxFrontNodes cap the front matter of a
// markdown file: a skill or agent file opens with a few lines of YAML. Past
// any cap the front matter is unchecked.
const (
	maxFrontLines = 500
	maxFrontBytes = 64 << 10
	maxFrontNodes = 2_000
)

// frontMatter is the YAML block a markdown file opens with, between a first
// line of "---" and the next line of "---" or "...". read is readOK with
// doc the block's root when there is no block or it parses; readUnparsed
// when the block is not closed or does not parse; readUnchecked, with form
// the index of the line, when it uses a form readYAML does not model, and
// with form 0 when it is longer than maxFrontLines or maxFrontBytes.
type frontMatter struct {
	doc  ynode
	read hookRead
	form int
}

// readFrontMatter reads the front matter of lines, the whole file.
func readFrontMatter(lines []textLine) frontMatter {
	out := frontMatter{doc: ynode{kind: yNull, text: "", items: nil, keys: nil, vals: nil, at: -1}, read: readOK, form: -1}

	if len(lines) == 0 || fenceLine(lines[0].Text.Raw(), true) != "---" {
		return out
	}

	end, size := -1, 0

	for i := 1; i < len(lines) && i <= maxFrontLines+1 && size <= maxFrontBytes; i++ {
		if f := fenceLine(lines[i].Text.Raw(), false); f == "---" || f == "..." {
			end = i

			break
		}

		size += lines[i].Text.Len() + 1
	}

	switch {
	case size > maxFrontBytes, end < 0 && len(lines) > maxFrontLines+1:
		out.read, out.form = readUnchecked, 0

		return out
	case end < 0:
		out.read = readUnparsed

		return out
	}

	src := make([]string, 0, end-1)
	for _, l := range lines[1:end] {
		src = append(src, strings.TrimSuffix(l.Text.Raw(), "\r"))
	}

	out.doc, out.read, out.form = readYAML([]byte(strings.Join(src, "\n")), 1, maxFrontNodes)
	if out.read == readOK && out.doc.kind != yMap && out.doc.kind != yNull {
		out.read = readUnparsed
	}

	return out
}

// frontLines is the lines of content that readFrontMatter reads: the first
// line, then lines until maxFrontLines+1 more or until they pass
// maxFrontBytes. readFrontMatter reads them as it reads the whole file, at a
// cost bounded by the caps plus the last line, not by the file.
func frontLines(content review.Untrusted) []textLine {
	s := content.Raw()

	first := strings.IndexByte(s, '\n')
	if first < 0 {
		return splitLines(content)
	}

	end := first + 1
	for n := 1; n <= maxFrontLines+1 && end < len(s) && end-first-1 <= maxFrontBytes; n++ {
		i := strings.IndexByte(s[end:], '\n')
		if i < 0 {
			end = len(s)

			break
		}

		end += i + 1
	}

	return splitLines(review.NewUntrusted(s[:end]))
}

// fenceLine is a line without its line ending and trailing spaces, and on
// the first line without a byte order mark.
func fenceLine(s string, first bool) string {
	if first {
		s = strings.TrimPrefix(s, "")
	}

	return strings.TrimRight(s, " \t\r")
}

// toolEntries splits a tool list: each scalar is split at commas and white
// space outside parentheses, since skills write "Read, Grep" and
// "Bash(git add:*) Read" alike.
func toolEntries(values []string) []string {
	var out []string

	for _, v := range values {
		depth, start := 0, 0

		for i := 0; i <= len(v); i++ {
			if i < len(v) {
				switch c := v[i]; {
				case c == '(':
					depth++

					continue
				case c == ')':
					depth = max(depth-1, 0)

					continue
				case depth > 0 || (c != ',' && c != ' ' && c != '\t' && c != '\n'):
					continue
				}
			}

			if e := strings.TrimSpace(v[start:i]); e != "" {
				out = append(out, e)
			}

			start = i + 1
		}
	}

	return out
}

// unrestrictedShell reports whether a tool entry lets an agent run any shell
// command: Bash alone, or Bash with a pattern that matches every command
// (Bash(*), Bash(:*), Bash(*:*), Bash(**)), and a bare "*". Names compare
// without case.
func unrestrictedShell(entry string) bool {
	e := strings.ToLower(strings.TrimSpace(entry))
	if e == "*" || e == "bash" {
		return true
	}

	inner, ok := strings.CutPrefix(e, "bash(")
	if !ok || !strings.HasSuffix(inner, ")") {
		return false
	}

	switch strings.TrimSpace(strings.TrimSuffix(inner, ")")) {
	case "", "*", ":*", "*:*", "**":
		return true
	default:
		return false
	}
}
