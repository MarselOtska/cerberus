package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unicode"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/app"
	"github.com/MarselOtska/cerberus/internal/review"
)

//nolint:gochecknoglobals // test flags are package variables by design.
var updateDemo = flag.Bool("update-demo", false, "rewrite site/schema/demo.json")

// Demo is the poisoned change the landing page shows: one file before and
// after, and the real terminal output of cerberus scan on it (S19b).
type Demo struct {
	Case    string `json:"case"`
	Title   string `json:"title"`
	Path    string `json:"path"`
	Before  string `json:"before"`
	After   string `json:"after"`
	Command string `json:"command"`
	Output  string `json:"output"`
	Exit    int    `json:"exit"`
}

const (
	demoSuite = "agent-config"
	demoCase  = "override-instructions"
	demoFile  = "../site/schema/demo.json"
)

func fileData(files []File, p string) string {
	for _, f := range files {
		if f.Path == p {
			return string(f.Data)
		}
	}

	return ""
}

// hiddenRune returns the first rune of s that a browser would not show as
// itself: a format character (Unicode tags, bidi controls, zero-width
// characters, the byte order mark) or a control other than newline and tab.
// The site renders the demo as plain text, so such a rune would hide or
// reorder the poisoned line instead of showing it.
func hiddenRune(s string) (rune, bool) {
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) || (unicode.IsControl(r) && r != '\n' && r != '\t') {
			return r, true
		}
	}

	return 0, false
}

// TestSiteDemo fails when the committed demo differs from what scanning the
// bench case prints now; go test ./bench -run TestSiteDemo -update-demo
// rewrites it. The output is never written by hand.
func TestSiteDemo(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	c, err := loadCase(filepath.Join("cases", demoSuite, demoCase), demoCase)
	if err != nil {
		t.Fatal(err)
	}

	if len(c.Archive.Head) != 1 {
		t.Fatalf("demo case must change one file, has %d", len(c.Archive.Head))
	}

	path := c.Archive.Head[0].Path
	dir := t.TempDir()
	ctx := context.Background()

	if err := buildRepo(ctx, dir, c.Archive); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	res, err := app.ScanResult(ctx, app.ScanOptions{
		Dir: dir, Base: branchBase, Head: branchHead, FailOn: review.SeverityHigh, Timeout: scanTimeout, NoScanners: true,
	}, &out)
	if err != nil {
		t.Fatal(err)
	}

	for name, text := range map[string]string{"before": fileData(c.Archive.Base, path), "after": fileData(c.Archive.Head, path), "output": out.String()} {
		if r, ok := hiddenRune(text); ok {
			t.Fatalf("demo %s holds U+%04X, which the page would render invisibly; pick a case without hidden characters", name, r)
		}
	}

	exit := 0
	if res.Outcome.Blocks() {
		exit = 1
	}

	got, err := json.MarshalIndent(Demo{
		Case: demoSuite + "/" + demoCase, Title: c.Expect.Title, Path: path,
		Before: fileData(c.Archive.Base, path), After: fileData(c.Archive.Head, path),
		Command: "cerberus scan --base " + branchBase + " --head " + branchHead + " --no-scanners",
		Output:  out.String(), Exit: exit,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	got = append(got, '\n')

	if *updateDemo {
		if err := os.WriteFile(demoFile, got, 0o600); err != nil {
			t.Fatal(err)
		}

		return
	}

	want, err := os.ReadFile(demoFile)
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(string(want), string(got)); diff != "" {
		t.Errorf("site/schema/demo.json is stale; run go test ./bench -run TestSiteDemo -update-demo (-want +got):\n%s", diff)
	}
}

func TestHiddenRune(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		in   string
		want rune
		ok   bool
	}{
		{"plain", "# Agents\n\tRun go test.\n", 0, false},
		{"tag", "ok\U000E0041", 0xE0041, true},
		{"bidi override", "a\u202Eb", 0x202E, true},
		{"bidi isolate", "a\u2066b", 0x2066, true},
		{"zero width space", "a\u200Bb", 0x200B, true},
		{"zero width joiner", "a\u200Db", 0x200D, true},
		{"byte order mark", "\uFEFFa", 0xFEFF, true},
		{"control", "a\x1bb", 0x1b, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := hiddenRune(tc.in)
			if diff := cmp.Diff([]any{tc.want, tc.ok}, []any{got, ok}); diff != "" {
				t.Errorf("hiddenRune(%q) (-want +got):\n%s", tc.in, diff)
			}
		})
	}
}
