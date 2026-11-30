package app

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/gitrepo"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// FuzzReplayDecode feeds the trace decoder what a bug report could hold. The
// seed is a real trace, written by cerberus scan --trace over a repository
// that adds .claude/settings.json and edits AGENTS.md. A trace that decodes
// must sit within the caps a scan runs under, and the rules and the renderer
// must handle it.
func FuzzReplayDecode(f *testing.F) {
	seed := make([][]byte, 0, 4)

	for _, name := range []string{fileMeta, fileDiff, fileCommits, fileReads} {
		data, err := os.ReadFile(filepath.Join("testdata", "trace", name))
		if err != nil {
			f.Fatal(err)
		}

		seed = append(seed, data)
	}

	f.Add(seed[0], seed[1], seed[2], seed[3])
	f.Add([]byte("{}"), []byte{}, []byte("[]"), []byte("[]"))

	f.Fuzz(func(t *testing.T, meta, diff, commits, reads []byte) {
		ri, err := decodeTrace(meta, diff, commits, reads)
		if err != nil {
			return
		}

		checkCaps(t, ri)

		ev := evaluate(ri.in, nil, ri.failOn, ri.suppressions, nil)
		findings, outcome := ev.findings, ev.outcome
		if outcome != decide.Pass && outcome != decide.Advise && outcome != decide.Fail {
			t.Fatalf("outcome %d is not an outcome", outcome)
		}

		var out strings.Builder
		if err := report(&out, findings, outcome, scanners.Report{}); err != nil {
			t.Fatalf("report: %v", err)
		}

		checkInert(t, out.String())

		if err := report(io.Discard, findings, outcome, scanners.Report{}); err != nil {
			t.Fatalf("report to discard: %v", err)
		}
	})
}

func checkCaps(t *testing.T, ri replayInput) {
	t.Helper()

	if n := len(ri.in.Text); n > gitrepo.MaxCommits {
		t.Fatalf("%d commit texts, cap %d", n, gitrepo.MaxCommits)
	}

	for _, tree := range []rules.MapTree{ri.in.Base.(rules.MapTree), ri.in.Head.(rules.MapTree)} {
		total := 0

		for _, content := range tree {
			if len(content) > gitrepo.MaxBlobBytes {
				t.Fatalf("blob of %d bytes, cap %d", len(content), gitrepo.MaxBlobBytes)
			}

			total += len(content)
		}

		if total > gitrepo.MaxTreeBytes {
			t.Fatalf("tree of %d bytes, cap %d", total, gitrepo.MaxTreeBytes)
		}
	}
}

// checkInert holds the renderer to T10 on fuzzed text: no control character
// but the newline, and valid UTF-8, so nothing in a trace can drive the
// terminal it is replayed in.
func checkInert(t *testing.T, s string) {
	t.Helper()

	if !utf8.ValidString(s) {
		t.Fatal("report is not valid UTF-8")
	}

	for _, r := range s {
		if r != '\n' && unicode.IsControl(r) {
			t.Fatalf("report holds control character U+%04X", r)
		}
	}
}
