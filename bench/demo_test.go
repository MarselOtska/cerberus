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
