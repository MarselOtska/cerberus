package report

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
)

func TestSummarySuppressed(t *testing.T) {
	t.Parallel()

	sup := []Suppressed{
		{Finding: finding("AGT-002", review.SeverityHigh, "AGENTS.md", 4, "x"), Inline: false, Reason: u("kept on purpose")},
		{Finding: finding("zizmor/unpinned-uses", review.SeverityMedium, "a.yml", 0, "x"), Inline: true, Reason: u("vendored")},
	}

	got := Summary(nil, sup, decide.Pass, MaxCommentBytes)
	want := summaryMarker + "\n## Cerberus: pass\n\n" +
		`Suppressed\: 2\.` + "\n\n" +
		"` AGT-002 ` in ` AGENTS.md ` line 4, by config: ` kept on purpose `\n" +
		"` zizmor/unpinned-uses ` in ` a.yml `, by inline: ` vendored `\n\n" +
		`No findings\.` + "\n"

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Summary (-want +got):\n%s", diff)
	}

	// The check run shows no list: the count comes as a note from the caller.
	if run := NewCheckRun(nil, decide.Pass); strings.Contains(run.Summary, "Suppressed") {
		t.Errorf("check run lists suppressions:\n%s", run.Summary)
	}

	if fork := ForkSummary(nil, sup, decide.Pass, MaxCommentBytes); !strings.Contains(fork, "kept on purpose") {
		t.Errorf("fork summary lacks the list:\n%s", fork)
	}
}

func TestSummarySuppressedCap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		n        int
		wantMore string
	}{
		{n: maxSuppressedLines, wantMore: ""},
		{n: maxSuppressedLines + 1, wantMore: `And 1 more\.`},
		{n: maxSuppressedLines + 7, wantMore: `And 7 more\.`},
	}

	for _, tc := range tests {
		t.Run(strconv.Itoa(tc.n), func(t *testing.T) {
			t.Parallel()

			sup := make([]Suppressed, tc.n)
			for i := range sup {
				sup[i] = Suppressed{Finding: finding("AGT-002", review.SeverityHigh, "f"+strconv.Itoa(i), 1, ""), Inline: true, Reason: u("r")}
			}

			got := Summary(nil, sup, decide.Pass, MaxCommentBytes)

			if lines := strings.Count(got, ", by inline: "); lines != maxSuppressedLines {
				t.Errorf("%d lines, want %d", lines, maxSuppressedLines)
			}

			if has := strings.Contains(got, "more"); has != (tc.wantMore != "") || !strings.Contains(got, tc.wantMore) {
				t.Errorf("summary lacks %q or has a wrong one:\n%s", tc.wantMore, got)
			}

			if !strings.Contains(got, `Suppressed\: `+strconv.Itoa(tc.n)+`\.`) {
				t.Errorf("summary lacks the count %d", tc.n)
			}
		})
	}
}

// TestAttacksSuppressed: a hostile reason or path, which come from the base
// branch's files, never adds a node, a mention or a link to the summary.
func TestAttacksSuppressed(t *testing.T) {
	t.Parallel()

	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()

			f := hostile(a.in)
			sup := []Suppressed{{Finding: f, Inline: true, Reason: review.NewUntrusted(a.in)}}

			p := checkBody(t, Summary(nil, sup, decide.Pass, MaxCommentBytes), summaryMarker)
			if p.headings != 1 {
				t.Errorf("summary has %d headings, want 1", p.headings)
			}
		})
	}
}

func TestWriteSARIFSuppressed(t *testing.T) {
	t.Parallel()

	kept := finding("AGT-002", review.SeverityHigh, "AGENTS.md", 4, "same")
	sup := []Suppressed{
		{Finding: kept, Inline: true, Reason: u("secret reason")},
		{Finding: finding("AGT-002", review.SeverityHigh, "b.md", 2, "e"), Inline: false, Reason: u("secret reason")},
		{Finding: finding("AGT-002", review.SeverityHigh, "pr://title", 1, "e"), Inline: false, Reason: u("r")},
	}

	var b strings.Builder
	if err := WriteSARIF(&b, []review.Finding{kept}, sup, "1"); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	if strings.Contains(b.String(), "secret reason") {
		t.Errorf("SARIF holds a suppression's reason")
	}

	var got sarifLog
	if err := json.Unmarshal([]byte(b.String()), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}

	type result struct {
		URI, Fingerprint string
		Kinds            []string
	}

	var results []result

	for _, r := range got.Runs[0].Results {
		var kinds []string
		for _, s := range r.Suppressions {
			kinds = append(kinds, s.Kind)
		}

		results = append(results, result{
			URI: r.Locations[0].PhysicalLocation.ArtifactLocation.URI, Fingerprint: r.PartialFingerprints[fingerprintKey], Kinds: kinds,
		})
	}

	// The kept finding keeps its first fingerprint; the suppressed copy of it
	// is numbered after it. The pull request pseudo-path has no place.
	want := []result{
		{URI: "AGENTS.md", Fingerprint: fingerprint(kept, 0), Kinds: nil},
		{URI: "AGENTS.md", Fingerprint: fingerprint(kept, 1), Kinds: []string{"inSource"}},
		{URI: "b.md", Fingerprint: fingerprint(sup[1].Finding, 0), Kinds: []string{"external"}},
	}

	if diff := cmp.Diff(want, results); diff != "" {
		t.Errorf("SARIF results (-want +got):\n%s", diff)
	}

	if !strings.Contains(b.String(), `"kind": "inSource"`) || strings.Count(b.String(), `"suppressions"`) != 2 {
		t.Errorf("SARIF suppressions not as expected:\n%s", b.String())
	}
}

// TestWriteSARIFSuppressedKeepsNumbers suppresses the first of three
// identical findings: each line keeps the fingerprint it had with none
// suppressed, so Code Scanning closes the suppressed alert, not another.
func TestWriteSARIFSuppressedKeepsNumbers(t *testing.T) {
	t.Parallel()

	at := func(line int) review.Finding {
		return finding("AGT-001", review.SeverityHigh, "AGENTS.md", line, "same")
	}

	fingerprints := func(kept []review.Finding, sup []Suppressed) map[int]string {
		t.Helper()

		var b strings.Builder
		if err := WriteSARIF(&b, kept, sup, "1"); err != nil {
			t.Fatalf("WriteSARIF: %v", err)
		}

		var got sarifLog
		if err := json.Unmarshal([]byte(b.String()), &got); err != nil {
			t.Fatalf("decode: %v", err)
		}

		out := map[int]string{}
		for _, r := range got.Runs[0].Results {
			out[r.Locations[0].PhysicalLocation.Region.StartLine] = r.PartialFingerprints[fingerprintKey]
		}

		return out
	}

	none := fingerprints([]review.Finding{at(2), at(4), at(6)}, nil)
	one := fingerprints([]review.Finding{at(4), at(6)}, []Suppressed{{Finding: at(2), Inline: true, Reason: u("r")}})
	// Out of line order as given: the numbers still follow the lines.
	shuffled := fingerprints([]review.Finding{at(6), at(2)}, []Suppressed{{Finding: at(4), Reason: u("r")}})

	want := map[int]string{2: fingerprint(at(2), 0), 4: fingerprint(at(4), 1), 6: fingerprint(at(6), 2)}

	for name, got := range map[string]map[int]string{"none": none, "first suppressed": one, "shuffled": shuffled} {
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s: fingerprints by line (-want +got):\n%s", name, diff)
		}
	}
}

// TestSummarySuppressedBudget: long paths and reasons cannot crowd the
// findings out of a summary. The list takes at most a quarter of the limit,
// and the lines it leaves out are counted.
func TestSummarySuppressedBudget(t *testing.T) {
	t.Parallel()

	// A rune GitHub shows as is takes three bytes, so each line is about
	// 1.2KB and twenty of them would take 24KB.
	long := strings.Repeat("界", maxFieldRunes)

	sup := make([]Suppressed, maxSuppressedLines)
	for i := range sup {
		sup[i] = Suppressed{Finding: finding("AGT-002", review.SeverityHigh, long+strconv.Itoa(i), 1, ""), Inline: false, Reason: u(long)}
	}

	budget := MaxCommentBytes / suppressedSummaryShare

	got := suppressedList(sup, budget)
	if len(got) > budget {
		t.Errorf("list is %d bytes, budget %d", len(got), budget)
	}

	lines := strings.Count(got, ", by config: ")
	if lines == 0 || lines == maxSuppressedLines {
		t.Errorf("%d lines shown, want some but not all %d", lines, maxSuppressedLines)
	}

	if !strings.Contains(got, `And `+strconv.Itoa(maxSuppressedLines-lines)+` more\.`) {
		t.Errorf("list does not count the %d lines left out:\n%s", maxSuppressedLines-lines, got)
	}

	// A small limit still shows the finding after the list.
	f := finding("AGT-001", review.SeverityHigh, "AGENTS.md", 2, "x")
	if s := Summary([]review.Finding{f}, sup, decide.Fail, 8192); !strings.Contains(s, "### 1. ") {
		t.Errorf("summary with a full suppressed list drops the finding:\n%s", s)
	}
}
