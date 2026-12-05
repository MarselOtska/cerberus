package rules

import (
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

// pnpmReader reads a pnpm-lock.yaml line by line. pnpm writes the file in
// one block style: a top-level key per section, a package key two spaces in
// under packages:, its fields four spaces in. The reader models only that
// style and fails closed on anything a YAML parser would read differently:
// a tab, a flow mapping on a package key, an anchor, alias, merge key or tag.
type pnpmReader struct {
	section string
	entry   string
	entryAt int
	flagged bool
	entries int
	out     []lockEntry
}

// pnpmEntries reads the packages under packages: whose fields say
// requiresBuild: true. It is linear in the file.
func pnpmEntries(content review.Untrusted) ([]lockEntry, hookRead, int) {
	r := &pnpmReader{section: "", entry: "", entryAt: -1, flagged: false, entries: 0, out: nil}

	for i, raw := range strings.Split(content.Raw(), "\n") {
		if read := r.line(i, strings.TrimSuffix(raw, "\r")); read != readOK {
			return nil, read, i
		}
	}

	r.close()

	return r.out, readOK, -1
}

// line reads one line, the index-th.
func (r *pnpmReader) line(index int, s string) hookRead {
	trimmed := strings.TrimLeft(s, " ")
	indent := len(s) - len(trimmed)

	switch {
	case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		return readOK
	case strings.HasPrefix(trimmed, "\t"):
		return readUnparsed
	case yamlSpecial(trimmed):
		return readUnchecked
	case indent == 0:
		r.close()
		r.section, _, _ = strings.Cut(trimmed, ":")

		return readOK
	case r.section != "packages":
		return readOK
	case indent == 2:
		return r.key(index, trimmed)
	case indent < 4 || r.entry == "":
		return readUnchecked
	case indent == 4 && unquote(strings.TrimSpace(strings.SplitN(trimmed, ":", 2)[0])) == "requiresBuild":
		_, v, _ := strings.Cut(trimmed, ":")
		r.flagged = r.flagged || truthy(v)
	}

	return readOK
}

// key starts a package entry. A key with a value on its own line, such as
// a flow mapping, is a form the reader does not model.
func (r *pnpmReader) key(index int, trimmed string) hookRead {
	r.close()

	k, ok := strings.CutSuffix(trimmed, ":")
	if !ok || k == "" {
		return readUnchecked
	}

	r.entries++
	if r.entries > maxLockEntries {
		return readUnchecked
	}

	r.entry, r.entryAt = strings.TrimPrefix(unquote(k), "/"), index

	return readOK
}

// close ends the current package entry.
func (r *pnpmReader) close() {
	if r.entry != "" && r.flagged {
		r.out = append(r.out, lockEntry{key: r.entry, at: r.entryAt})
	}

	r.entry, r.entryAt, r.flagged = "", -1, false
}

// yamlSpecial reports a line that holds a YAML anchor, alias, merge key or
// tag where a value or a list item starts, or a document marker.
func yamlSpecial(trimmed string) bool {
	if strings.HasPrefix(trimmed, "<<") || strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "...") {
		return true
	}

	value := trimmed
	if _, v, ok := strings.Cut(trimmed, ": "); ok {
		value = v
	} else if v, ok := strings.CutPrefix(trimmed, "- "); ok {
		value = v
	}

	value = strings.TrimSpace(value)

	return strings.HasPrefix(value, "&") || strings.HasPrefix(value, "*") || strings.HasPrefix(value, "!") ||
		strings.HasPrefix(trimmed, "&") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "!")
}

// truthy reports whether a YAML value, with any comment, is not one that
// reads as false or null. A value it cannot tell counts as true, so a
// spelling the reader does not know errs toward a finding.
func truthy(v string) bool {
	v, _, _ = strings.Cut(v, " #")

	switch strings.ToLower(strings.TrimSpace(v)) {
	case "false", "null", "~", "", "'false'", "\"false\"":
		return false
	default:
		return true
	}
}

// unquote drops one pair of matching quotes around s.
func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}

	return s
}
