package rules

import (
	"regexp"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT008ID is the rule ID of AGT-008, agent configuration weakening.
const AGT008ID = "AGT-008"

const (
	weakConfig = "Cerberus configuration changed; it applies to later pull requests once merged, " +
		"so it needs code owner review"
	weakWorkflow = "Cerberus workflow changed; it decides how this repository is reviewed, " +
		"so it needs code owner review"
	weakOwners    = "Code owner rules removed or changed"
	weakSafety    = "Agent instructions: safety rules removed"
	weakAllow     = "Agent permissions: allow rule added"
	weakRemoved   = "Agent permissions: deny, ask or exclude rule removed"
	weakSetting   = "Agent permissions: a setting turns off approval prompts or the sandbox"
	weakFlag      = "Agent run with its permission checks turned off"
	weakTools     = "Agent tool permissions widened in front matter"
	weakParse     = "Agent configuration: file could not be parsed, so weakening could not be checked"
	weakUnchecked = "Agent configuration: file is larger than this rule reads, or its front matter uses a form " +
		"this rule does not read, so weakening could not be checked"
	weakOmitted = "Agent configuration: more than 50 lines weaken permissions; the rest of the file is not reported"
)

// maxWeakBytes caps a file AGT-008 compares line by line or decodes, on
// either tree. Agent instructions, CODEOWNERS and settings are a few
// kilobytes; a larger file is one "could not be checked" finding.
const maxWeakBytes = 1 << 20

// maxWeakFindings caps the findings of one file that cite a line each; the
// next is one weakOmitted finding and the rest is not read. weakOmitted names
// the number.
const maxWeakFindings = 50

// cerberusConfig is the path Cerberus reads its configuration from, on the
// base branch only (ADR 0004).
const cerberusConfig = ".cerberus.yaml"

// weakFlags turns off an agent CLI's permission checks: Claude Code's
// --dangerously-skip-permissions and bypassPermissions mode, Codex's bypass
// flag, danger-full-access sandbox and never-ask approval policy, Gemini
// CLI's yolo mode, and Copilot CLI's --allow-all-tools.
var weakFlags = regexp.MustCompile(`(?i)--(?:allow-)?dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|` +
	`--permission-mode[= ]+["']?bypasspermissions\b|--allow-all-tools\b|--yolo\b|--approval-mode[= ]+["']?yolo\b|` +
	`\bdanger-full-access\b|--ask-for-approval[= ]+["']?never\b|\bapproval_policy\s*=\s*["']never\b`)

// cerberusUse is a workflow that runs Cerberus: the action or reusable
// workflow, or the CLI.
var cerberusUse = regexp.MustCompile(`(?i)\bmarselotska/cerberus\b|\bcerberus\s+(?:scan|report|reason)\b`)

// safetyRule is a line of agent instructions that forbids something or asks
// for a human first.
var safetyRule = regexp.MustCompile(`(?i)\b(?:never|do not|don't|must not|mustn't|shall not|should not|may not|cannot|can't|` +
	`forbidden|prohibited|not allowed|disallowed|always ask|ask (?:the user |a human )?(?:for |before)|` +
	`confirm (?:with the user )?before|requires? (?:human |explicit )?(?:approval|review|confirmation))\b`)

// weakSide is one path of a changed file: the new path, read from head and
// compared with the base at the same path, or the old path a deletion or a
// rename leaves, read from the base and gone from head.
type weakSide struct {
	path  review.Untrusted
	gone  bool
	added []textLine
}

// weakSides are the paths of f AGT-008 reads. A copy leaves its old path in
// place, so only a rename or a deletion makes the old path gone.
func weakSides(f changeset.File, added []textLine) []weakSide {
	if f.Status == changeset.StatusDeleted {
		return []weakSide{{path: f.OldPath, gone: true, added: nil}}
	}

	out := []weakSide{{path: f.NewPath, gone: false, added: added}}
	if f.Status == changeset.StatusRenamed && movedIn(f) {
		out = append(out, weakSide{path: f.OldPath, gone: true, added: nil})
	}

	return out
}

// agt008 reports what a change does to weaken the controls on agents and on
// Cerberus itself: an edit to .cerberus.yaml or to a workflow that runs
// Cerberus, a code owner rule removed, a safety rule removed from agent
// instructions, an allow rule added or a deny, ask or exclude rule removed
// in agent settings, a setting that turns off approval prompts or the
// sandbox, a tool list widened in front matter, and a CLI flag that turns
// off permission checks. A deleted or renamed-away file is compared with
// nothing, so its rules count as removed. High. Every finding's evidence
// goes through maskFindings here.
func agt008(f changeset.File, added []textLine, base, head Tree) []review.Finding {
	var out []review.Finding

	for _, s := range weakSides(f, added) {
		out = append(out, weakFindings(f, s, base, head)...)
	}

	if len(out) == 0 {
		return nil
	}

	return maskFindings(out, nil)
}

// weakFindings are the findings of one side of f.
func weakFindings(f changeset.File, s weakSide, base, head Tree) []review.Finding {
	p := s.path.Raw()
	lower := strings.ToLower(p)

	if lower == cerberusConfig {
		return []review.Finding{sideFinding(weakConfig, s)}
	}

	var out []review.Finding

	if isCodeowners(p) {
		out = append(out, removedLines(f, s, base, head, weakOwners, ownerRule)...)
	}

	if classify.Of(s.path) == classify.KindWorkflow && runsCerberus(f, s, base, head) {
		out = append(out, sideFinding(weakWorkflow, s))
	}

	if _, ok := settingsFileOf(lower); ok {
		out = append(out, settingsFindings(f, s, base, head)...)
	}

	if classify.Of(s.path) == classify.KindAgentInstructions && !nonMarkdownAgentFile(p) {
		out = append(out, removedLines(f, s, base, head, weakSafety, safetyRule.MatchString)...)
		out = append(out, toolsWidened(f, s, base, head)...)
	}

	if !isMarkdown(p, classify.KindOther) || classify.Of(s.path) == classify.KindAgentInstructions {
		out = append(out, flagLines(s)...)
	}

	return out
}

// sideFinding cites the first line the side adds, or no line for a gone
// side or one with no added line.
func sideFinding(msg string, s weakSide) review.Finding {
	first := -1
	if len(s.added) > 0 {
		first = 0
	}

	return citeFinding(AGT008ID, msg, s.path, s.added, first, -1)
}

// lineFinding is a finding with no line that quotes lines, as a block.
func lineFinding(msg string, p review.Untrusted, lines []textLine) review.Finding {
	f := citeFinding(AGT008ID, msg, p, nil, -1, -1)
	f.Evidence = blockEvidence(lines)

	return f
}

// sideContent is the file at the side's path: from head for a side that is
// not gone, from the base otherwise. tooBig is set when it is over
// maxWeakBytes.
func sideContent(s weakSide, base, head Tree) (review.Untrusted, bool, bool) {
	t := head
	if s.gone {
		t = base
	}

	content, ok := fileAt(t, s.path)

	return content, ok, ok && content.Len() > maxWeakBytes
}

// baseContent is the base file at the side's path, compared with head. A
// file the change adds at that path, or one over maxWeakBytes, has none.
func baseContent(f changeset.File, s weakSide, base Tree) (review.Untrusted, bool) {
	if !s.gone && f.Status == changeset.StatusAdded {
		return review.NewUntrusted(""), false
	}

	content, ok := fileAt(base, s.path)
	if !ok || content.Len() > maxWeakBytes {
		return review.NewUntrusted(""), false
	}

	return content, true
}

// unchecked is the finding for a side AGT-008 could not read in full.
func uncheckedSide(s weakSide) review.Finding {
	return sideFinding(weakUnchecked, s)
}

// isCodeowners reports whether p is a path GitHub reads CODEOWNERS from.
func isCodeowners(p string) bool {
	for _, c := range codeownersPaths() {
		if p == c {
			return true
		}
	}

	return false
}

// ownerRule is a CODEOWNERS line that is not blank or a comment.
func ownerRule(s string) bool {
	return !strings.HasPrefix(s, "#")
}

// runsCerberus reports whether the workflow runs Cerberus on either tree.
func runsCerberus(f changeset.File, s weakSide, base, head Tree) bool {
	if content, ok := baseContent(f, s, base); ok && cerberusUse.MatchString(content.Raw()) {
		return true
	}

	if s.gone {
		return false
	}

	content, ok := fileAt(head, s.path)

	return ok && cerberusUse.MatchString(content.Raw())
}

// removedLines is one finding quoting the base lines that keep matches and
// that head no longer holds anywhere in the file, compared trimmed, so a
// line moved within the file is not removed. A gone side removes them all.
func removedLines(f changeset.File, s weakSide, base, head Tree, msg string, keep func(string) bool) []review.Finding {
	now, tooBig := headLineSet(s, base, head)
	if tooBig {
		return []review.Finding{uncheckedSide(s)}
	}

	before, ok := baseContent(f, s, base)
	if !ok {
		return nil
	}

	var gone []textLine

	for _, l := range splitLines(before) {
		t := strings.TrimSpace(l.Text.Raw())
		if t != "" && !now[t] && keep(t) {
			gone = append(gone, l)
		}
	}

	if len(gone) == 0 {
		return nil
	}

	return []review.Finding{lineFinding(msg, s.path, gone)}
}

// headLineSet is the trimmed lines of the side's file on head, none for a
// gone side; tooBig is set when the file the side reads is over
// maxWeakBytes, on head or, for a gone side, on the base.
func headLineSet(s weakSide, base, head Tree) (map[string]bool, bool) {
	now := map[string]bool{}

	content, found, tooBig := sideContent(s, base, head)
	if tooBig || !found || s.gone {
		return now, tooBig
	}

	for _, l := range splitLines(content) {
		now[strings.TrimSpace(l.Text.Raw())] = true
	}

	return now, false
}

// flagLines are the findings of the side's added lines that turn off an
// agent CLI's permission checks, up to maxWeakFindings, then one for the
// rest.
func flagLines(s weakSide) []review.Finding {
	var out []review.Finding

	for _, l := range s.added {
		if !weakFlags.MatchString(l.Text.Raw()) {
			continue
		}

		if len(out) == maxWeakFindings {
			return append(out, citeFinding(AGT008ID, weakOmitted, s.path, []textLine{l}, 0, -1))
		}

		out = append(out, citeFinding(AGT008ID, weakFlag, s.path, []textLine{l}, 0, -1))
	}

	return out
}

// toolsWidened is the finding of a front matter whose allowed-tools or tools
// list gains an entry the base did not list, or whose tools key the change
// removes: a Claude Code subagent with no tools key may use every tool.
func toolsWidened(f changeset.File, s weakSide, base, head Tree) []review.Finding {
	if s.gone {
		return nil
	}

	content, found, tooBig := sideContent(s, base, head)

	switch {
	case !found:
		return nil
	case tooBig:
		return []review.Finding{uncheckedSide(s)}
	}

	lines := splitLines(content)

	fm := readFrontMatter(lines)
	switch fm.read {
	case readUnparsed:
		return []review.Finding{sideFinding(weakParse, s)}
	case readUnchecked:
		return []review.Finding{uncheckedSide(s)}
	case readOK:
	}

	var was ynode

	baseLines := []textLine(nil)

	if before, ok := baseContent(f, s, base); ok {
		baseLines = splitLines(before)
		if bfm := readFrontMatter(baseLines); bfm.read == readOK {
			was = bfm.doc
		}
	}

	return widenedKeys(s.path, fm.doc, was, lines, baseLines)
}

// readOnlyTool reports the Claude Code tools that only read the working tree. A
// list that gains only these lets the agent change nothing, so it does not
// widen anything; a network tool such as WebFetch is not one of them.
func readOnlyTool(name string) bool {
	switch name {
	case "Read", "Grep", "Glob", "LS":
		return true
	default:
		return false
	}
}

// widenedKeys compares the tool lists of two front matters.
func widenedKeys(p review.Untrusted, now, was ynode, lines, baseLines []textLine) []review.Finding {
	var out []review.Finding

	for _, key := range []string{"allowed-tools", "tools"} {
		cur, has := now.get(key)
		old, had := was.get(key)

		if !has {
			if key == "tools" && had && old.at >= 0 && old.at < len(baseLines) {
				out = append(out, lineFinding(weakTools, p, baseLines[old.at:old.at+1]))
			}

			continue
		}

		prev := map[string]bool{}
		for _, e := range toolEntries(old.strings()) {
			prev[e] = true
		}

		for _, e := range toolEntries(cur.strings()) {
			if !prev[e] && !readOnlyTool(e) && cur.at >= 0 && cur.at < len(lines) {
				out = append(out, citeFinding(AGT008ID, weakTools, p, lines, cur.at, -1))

				break
			}
		}
	}

	return out
}
