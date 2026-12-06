package rules

import (
	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// The external tests drive single rules on hand-built lines; Run takes a whole
// diff. These names exist only in the test binary.

type Line = textLine

func AGT001(path review.Untrusted, kind classify.Kind, lines []Line) []review.Finding {
	return agt001(path, kind, lines, nil)
}

func AddedLines(f changeset.File) []Line { return addedLines(f) }

func TextLines(t changeset.Text) []Line { return textLines(t) }

func AGT004(path review.Untrusted, lines, full []Line) []review.Finding {
	return agt004(path, lines, full)
}

const ExperimentalNote = experimentalNote

func StripJSONC(b []byte) []byte { return stripJSONC(b) }

func AGT005(f changeset.File, base, head Tree, allow []string) []review.Finding {
	return agt005(f, base, head, allow)
}

func UnpinnedLaunch(command string, args []string) bool {
	_, unpinned := unpinnedLaunch(command, args)

	return unpinned
}

func AGT006(f changeset.File, base, head Tree) []review.Finding {
	return agt006(f, base, head, changedPaths(changeset.Diff{Files: []changeset.File{f}}))
}

// HookCues is the labels of the cues a hook command holds, in label order.
func HookCues(cmd string) []string {
	var out []string
	for _, c := range hookCues(cmd) {
		out = append(out, c.label())
	}

	return out
}

// AGT007 runs AGT-007 on f with the skill script directories of diff.
func AGT007(f changeset.File, base, head Tree, diff changeset.Diff) []review.Finding {
	return agt007(f, addedLines(f), base, head, scanSkillScripts(diff, base, head))
}

func ToolEntries(values []string) []string { return toolEntries(values) }

func UnrestrictedShell(entry string) bool { return unrestrictedShell(entry) }

func AGT008(f changeset.File, base, head Tree) []review.Finding {
	return agt008(f, addedLines(f), base, head)
}

func WFAI(f changeset.File, base, head Tree) []review.Finding {
	return wfai(f, newWorkflowActions(base, head))
}

func DEP001(f changeset.File, base, head Tree) []review.Finding { return dep001(f, base, head) }
