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
