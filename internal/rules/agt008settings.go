package rules

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// settingKind is how a setting weakens an agent's controls.
type settingKind int

const (
	// listAdded: an entry head adds to a list of what runs without a prompt.
	listAdded settingKind = iota
	// listRemoved: an entry head drops from a list of what is denied or asked.
	listRemoved
	// valueSet: head sets one of values, which the base did not.
	valueSet
	// valueLost: the base had one of values, which head no longer has.
	valueLost
)

// setting is one key of an agent settings file, as the path of keys from
// the root. A VS Code key holds dots and is one key.
type setting struct {
	keys   []string
	kind   settingKind
	values []string
}

// settingsFile is a settings file of an agent tool and the settings that
// weaken it.
type settingsFile struct {
	suffix   string
	settings []setting
}

func settingsFiles() []settingsFile {
	claude := []setting{
		{[]string{"permissions", "allow"}, listAdded, nil},
		{[]string{"permissions", "additionalDirectories"}, listAdded, nil},
		{[]string{"permissions", "deny"}, listRemoved, nil},
		{[]string{"permissions", "ask"}, listRemoved, nil},
		{[]string{"permissions", "defaultMode"}, valueSet, []string{"bypassPermissions", "acceptEdits"}},
		{[]string{"permissions", "disableBypassPermissionsMode"}, valueLost, []string{"disable"}},
		{[]string{"sandbox", "enabled"}, valueLost, []string{"true"}},
	}

	return []settingsFile{
		{".claude/settings.json", claude},
		{".claude/settings.local.json", claude},
		{".gemini/settings.json", []setting{
			{[]string{"autoAccept"}, valueSet, []string{"true"}},
			{[]string{"tools", "autoAccept"}, valueSet, []string{"true"}},
			{[]string{"tools", "allowed"}, listAdded, nil},
			{[]string{"excludeTools"}, listRemoved, nil},
			{[]string{"tools", "exclude"}, listRemoved, nil},
			{[]string{"security", "disableYoloMode"}, valueLost, []string{"true"}},
		}},
		{".vscode/settings.json", []setting{
			{[]string{"chat.tools.autoApprove"}, valueSet, []string{"true"}},
			{[]string{"chat.tools.global.autoApprove"}, valueSet, []string{"true"}},
		}},
	}
}

// settingsFileOf matches p, lower case, at the root or in a subdirectory.
func settingsFileOf(p string) (settingsFile, bool) {
	for _, s := range settingsFiles() {
		if endsWith(p, s.suffix) {
			return s, true
		}
	}

	return settingsFile{suffix: "", settings: nil}, false
}

// settingsDoc is a decoded settings file, its lines and its string index.
type settingsDoc struct {
	doc   map[string]any
	lines []textLine
	idx   map[string][]int
}

func newSettingsDoc(content review.Untrusted, doc map[string]any) settingsDoc {
	lines := splitLines(content)

	return settingsDoc{doc: doc, lines: lines, idx: stringLines(lines)}
}

// at is the value at keys, and whether the file has it.
func (d settingsDoc) at(keys []string) (any, bool) {
	var v any = d.doc

	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}

		if v, ok = m[k]; !ok {
			return nil, false
		}
	}

	return v, true
}

// line is the index of the first line holding s as a JSON string, -1 when
// none does.
func (d settingsDoc) line(s string) int {
	return firstFrom(d.idx[quoted(s)], 0)
}

// settingsFindings compares an agent settings file on head with the base at
// the same path. A gone side is compared with an empty file.
func settingsFindings(f changeset.File, s weakSide, base, head Tree) []review.Finding {
	sf, _ := settingsFileOf(strings.ToLower(s.path.Raw()))

	now := settingsDoc{doc: map[string]any{}, lines: nil, idx: nil}

	if !s.gone {
		content, found, tooBig := sideContent(s, base, head)

		switch {
		case !found:
			return nil
		case tooBig:
			return []review.Finding{uncheckedSide(s)}
		}

		doc, ok := decodeJSONC(content)
		if !ok {
			return []review.Finding{sideFinding(weakParse, s)}
		}

		now = newSettingsDoc(content, doc)
	}

	was := settingsDoc{doc: map[string]any{}, lines: nil, idx: nil}

	if before, ok := baseContent(f, s, base); ok {
		if doc, ok := decodeJSONC(before); ok {
			was = newSettingsDoc(before, doc)
		}
	}

	return compareSettings(s.path, sf.settings, now, was)
}

// compareSettings is one finding for every list entry removed, quoting the
// base lines that held them, then a finding per entry added or value set or
// lost, up to maxWeakFindings, then one for the rest.
func compareSettings(p review.Untrusted, settings []setting, now, was settingsDoc) []review.Finding {
	var removed []textLine

	var out []review.Finding

	for _, st := range settings {
		cur, has := now.at(st.keys)
		old, had := was.at(st.keys)
		on, wasOn := has && oneOf(cur, st.values), had && oneOf(old, st.values)

		switch st.kind {
		case listRemoved:
			removed = append(removed, removedEntries(was, stringList(old), stringList(cur))...)
		case listAdded:
			out = append(out, addedEntries(p, now, stringList(cur), stringList(old))...)
		case valueSet:
			if on && !wasOn {
				out = append(out, keyFinding(p, now, st.keys))
			}
		case valueLost:
			if wasOn && !on {
				out = append(out, lostFinding(p, now, was, st.keys))
			}
		}
	}

	if len(out) > maxWeakFindings {
		omitted := out[maxWeakFindings]
		omitted.Message = weakOmitted
		out = append(out[:maxWeakFindings], omitted)
	}

	if len(removed) > 0 {
		out = append([]review.Finding{lineFinding(weakRemoved, p, uniqueLines(removed))}, out...)
	}

	return out
}

// removedEntries are the base lines of the entries in was that now lacks.
func removedEntries(was settingsDoc, old, now []string) []textLine {
	keep := map[string]bool{}
	for _, e := range now {
		keep[e] = true
	}

	var out []textLine

	for _, e := range old {
		if keep[e] {
			continue
		}

		if i := was.line(e); i >= 0 {
			out = append(out, was.lines[i])
		}
	}

	return out
}

// addedEntries are the findings of the entries in cur that old lacks, each
// citing the line that holds it, one per line.
func addedEntries(p review.Untrusted, now settingsDoc, cur, old []string) []review.Finding {
	had := map[string]bool{}
	for _, e := range old {
		had[e] = true
	}

	var out []review.Finding

	cited := map[int]bool{}

	for _, e := range cur {
		if had[e] {
			continue
		}

		i := now.line(e)
		if cited[i] {
			continue
		}

		cited[i] = true
		out = append(out, citeFinding(AGT008ID, weakAllow, p, now.lines, i, -1))
	}

	return out
}

// keyFinding cites the line of the last key of keys in now.
func keyFinding(p review.Untrusted, now settingsDoc, keys []string) review.Finding {
	return citeFinding(AGT008ID, weakSetting, p, now.lines, now.line(keys[len(keys)-1]), -1)
}

// lostFinding cites the key's line in now when now has the file, else it
// quotes the key's base line with no line number.
func lostFinding(p review.Untrusted, now, was settingsDoc, keys []string) review.Finding {
	key := keys[len(keys)-1]
	if i := now.line(key); i >= 0 {
		return citeFinding(AGT008ID, weakSetting, p, now.lines, i, -1)
	}

	if i := was.line(key); i >= 0 {
		return lineFinding(weakSetting, p, was.lines[i:i+1])
	}

	return lineFinding(weakSetting, p, nil)
}

// oneOf reports whether v, a JSON string or boolean, is one of values.
func oneOf(v any, values []string) bool {
	var s string

	switch x := v.(type) {
	case string:
		s = x
	case bool:
		s = strconv.FormatBool(x)
	default:
		return false
	}

	for _, w := range values {
		if s == w {
			return true
		}
	}

	return false
}

// uniqueLines drops repeated lines and sorts them by number.
func uniqueLines(lines []textLine) []textLine {
	seen := map[int]bool{}

	var out []textLine

	for _, l := range lines {
		if !seen[l.N] {
			seen[l.N] = true
			out = append(out, l)
		}
	}

	slices.SortFunc(out, func(a, b textLine) int { return cmp.Compare(a.N, b.N) })

	return out
}
