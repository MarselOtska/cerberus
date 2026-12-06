package rules

import (
	"cmp"
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
)

// Input is what Run reads: the diff, the PR text, and the two trees the diff
// goes between.
type Input struct {
	Diff changeset.Diff
	Text []changeset.Text
	// Base is the base branch, the only source of trusted config (CODEOWNERS),
	// since a pull request can rewrite any file in Head (threat T5).
	Base Tree
	// Head is the pull request's head commit. It is attacker-controlled and is
	// read only as content to scan.
	Head Tree
	// Fork is set when the pull request comes from a fork.
	Fork bool
	// AllowRemoteMCP is the base config's rules.AGT-005.allow_remote_mcp:
	// the hosts a remote MCP server may use without an AGT-005 finding.
	AllowRemoteMCP []string
}

// Run applies every rule to the pull request. Findings are sorted by path,
// line and rule ID, and findings that tie keep the order their rule gave them.
// A nil Base or Head means that tree's content is unavailable: the rules that
// read it fall back or skip that check.
func Run(in Input) []review.Finding {
	owners := loadOwners(in.Base)
	agent := agentLines(in.Diff, in.Head)

	changed := changedPaths(in.Diff)
	scripts := scanSkillScripts(in.Diff, in.Base, in.Head)
	actions := newWorkflowActions(in.Base, in.Head)

	var out []review.Finding

	for _, f := range in.Diff.Files {
		path := f.Path()
		kind := classify.Of(path)
		added := changedLines(f, kind, in.Head)

		out = append(out, agt001(path, kind, added, headLines(in.Head, f, kind))...)
		out = append(out, agt002(f, added, in.Head, in.Fork, owners)...)
		out = append(out, agt003(path, kind, added)...)
		out = append(out, imageMetadata(f, in.Head, agent)...)
		out = append(out, agt004(path, added, markdownHead(in.Head, f))...)
		out = append(out, agt005(f, in.Base, in.Head, in.AllowRemoteMCP)...)
		out = append(out, agt006(f, in.Base, in.Head, changed)...)
		out = append(out, agt007(f, added, in.Base, in.Head, scripts)...)
		out = append(out, agt008(f, added, in.Base, in.Head)...)
		out = append(out, wfai(f, actions)...)
		out = append(out, dep001(f, in.Base, in.Head)...)
	}

	for _, t := range in.Text {
		path := review.NewUntrusted(t.Path)
		lines := textLines(t)
		out = append(out, agt001(path, classify.Of(path), lines, nil)...)
		out = append(out, agt004(path, lines, nil)...)
	}

	markExperimental(out)

	// Sorting compares paths byte by byte; nothing is printed.
	slices.SortStableFunc(out, func(a, b review.Finding) int {
		return cmp.Or(
			strings.Compare(a.Path.Raw(), b.Path.Raw()),
			cmp.Compare(a.Line, b.Line),
			strings.Compare(a.RuleID, b.RuleID),
		)
	})

	return dedupe(out)
}

// dedupe keeps the first of the findings that share rule, path, line and
// message: the same line cited twice for the same reason, such as two
// secrets on one line or a hook listed under an alias, says nothing more.
func dedupe(fs []review.Finding) []review.Finding {
	type same struct {
		rule, path, msg string
		line            int
	}

	seen := make(map[same]bool, len(fs))
	out := fs[:0]

	for _, f := range fs {
		k := same{rule: f.RuleID, path: f.Path.Raw(), msg: f.Message, line: f.Line}
		if seen[k] {
			continue
		}

		seen[k] = true
		out = append(out, f)
	}

	return out
}

// experimentalNote ends the message of an experimental rule's finding, so
// every place that shows the finding says it only advises (D12, ADR 0011).
const experimentalNote = " (experimental rule: advises only, never fails)"

// markExperimental appends experimentalNote to the findings of the rules
// decide.Experimental names. decide owns the list, so the note and the verdict
// cannot disagree.
func markExperimental(fs []review.Finding) {
	for i := range fs {
		if decide.Experimental(fs[i].RuleID) {
			fs[i].Message += experimentalNote
		}
	}
}

// markdownHead is the whole new file when it is markdown and Head has it, for
// the markdown parse of the rules that read any file; else nil.
func markdownHead(head Tree, f changeset.File) []textLine {
	if f.Status == changeset.StatusDeleted || !isMarkdown(f.NewPath.Raw(), classify.Of(f.NewPath)) {
		return nil
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	return splitLines(content)
}

// headLines is the whole new file for agt001's markdown parse, or nil when
// agt001 would not parse it or Head does not have it.
func headLines(head Tree, f changeset.File, kind classify.Kind) []textLine {
	if f.Status == changeset.StatusDeleted || kind != classify.KindAgentInstructions ||
		!isMarkdown(f.NewPath.Raw(), kind) {
		return nil
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	return splitLines(content)
}

// agentLines is every line the diff adds to an agent-instruction file.
func agentLines(d changeset.Diff, head Tree) []textLine {
	var lines []textLine

	for _, f := range d.Files {
		if kind := classify.Of(f.Path()); kind == classify.KindAgentInstructions {
			lines = append(lines, changedLines(f, kind, head)...)
		}
	}

	return lines
}

// changedLines is the lines the rules treat as added to f. A file git calls
// binary has no lines in the diff, and the pull request decides that: a
// worktree .gitattributes saying "-diff" or "binary", or one NUL byte, is
// enough. So an agent file git calls binary is read whole from Head, every
// line counted as added. Media keeps its binary reading; the text in an image
// is metadata, which imageMetadata reads.
func changedLines(f changeset.File, kind classify.Kind, head Tree) []textLine {
	if !f.Binary || f.Status == changeset.StatusDeleted || kind == classify.KindOther ||
		mediaPath(f.NewPath.Raw()) {
		return addedLines(f)
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	return splitLines(content)
}
