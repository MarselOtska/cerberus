package rules

import (
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// deepList is a flow sequence nested n levels deep.
func deepList(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }

func changed(p string) changeset.File {
	return changeset.File{NewPath: review.NewUntrusted(p), OldPath: review.NewUntrusted(p), Status: changeset.StatusModified}
}

// nestingCases are files that nest deeper than goccy's parser can afford,
// for each rule that parses YAML, with the rule run on them as head and
// base alike.
func nestingCases(depth int) []struct {
	name string
	path string
	src  string
	run  func(f changeset.File, tree Tree) []review.Finding
} {
	return yamlCases(deepList(depth))
}

// yamlCases are files with deep as a YAML value, for each rule that parses
// YAML, with the rule run on them as head and base alike.
func yamlCases(deep string) []struct {
	name string
	path string
	src  string
	run  func(f changeset.File, tree Tree) []review.Finding
} {
	return []struct {
		name string
		path string
		src  string
		run  func(f changeset.File, tree Tree) []review.Finding
	}{
		{"WF-AI", ".github/workflows/a.yml", "on: [issue_comment]\njobs:\n  a:\n    steps: " + deep + "\n", func(f changeset.File, tree Tree) []review.Finding {
			return wfai(f, newWorkflowActions(tree, tree))
		}},
		{"AGT-007", ".claude/skills/x/SKILL.md", "---\nname: x\nallowed-tools: " + deep + "\n---\n", func(f changeset.File, tree Tree) []review.Finding {
			return agt007(f, nil, MapTree{}, tree, skillScripts{dirs: nil, granted: nil})
		}},
		{"AGT-006", "lefthook.yml", "pre-commit:\n  commands: " + deep + "\n", func(f changeset.File, tree Tree) []review.Finding {
			return agt006(f, MapTree{}, tree, changedPaths(changeset.Diff{Files: []changeset.File{f}}))
		}},
		{"AGT-008", ".claude/agents/x.md", "---\nname: x\ntools: " + deep + "\n---\n", func(f changeset.File, tree Tree) []review.Finding {
			return toolsWidened(f, weakSide{path: f.NewPath, gone: false}, MapTree{}, tree)
		}},
	}
}

// TestNestingUnchecked checks that YAML nested past the cap is one "could
// not be checked" finding, with the line where the nesting is when the rule
// cites one.
func TestNestingUnchecked(t *testing.T) {
	t.Parallel()

	want := map[string]struct {
		msg  string
		line int
	}{
		"WF-AI":   {wfUnchecked, 4},
		"AGT-007": {skillUnchecked, 3},
		"AGT-006": {hookUnchecked, 2},
		"AGT-008": {weakUnchecked, 0},
	}

	for _, tc := range nestingCases(100) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := tc.run(changed(tc.path), MapTree{tc.path: tc.src})

			type finding struct {
				Msg  string
				Line int
			}

			var gotF []finding
			for _, f := range got {
				gotF = append(gotF, finding{f.Message, f.Line})
			}

			w := want[tc.name]
			if diff := cmp.Diff([]finding{{w.msg, w.line}}, gotF); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// TestTokensUnchecked checks that YAML of more tokens than goccy's parser
// can afford is one "could not be checked" finding, with the line of the
// first token past the cap when the rule cites one.
func TestTokensUnchecked(t *testing.T) {
	t.Parallel()

	want := map[string]struct {
		msg  string
		line int
	}{
		"WF-AI":   {wfUnchecked, 4},
		"AGT-007": {skillUnchecked, 3},
		"AGT-006": {hookUnchecked, 2},
		"AGT-008": {weakUnchecked, 0},
	}

	for _, tc := range yamlCases("[" + strings.Repeat("a, ", 6_000) + "a]") {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			type finding struct {
				Msg  string
				Line int
			}

			var got []finding
			for _, f := range tc.run(changed(tc.path), MapTree{tc.path: tc.src}) {
				got = append(got, finding{f.Message, f.Line})
			}

			w := want[tc.name]
			if diff := cmp.Diff([]finding{{w.msg, w.line}}, got); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// TestNestingMemory checks that memory grows linearly with nesting depth:
// goccy's parser allocates memory quadratic in it. 4x the depth may cost at
// most 8x the memory.
func TestNestingMemory(t *testing.T) { //nolint:paralleltest // measures allocation; a parallel neighbour skews it
	allocs := func(run func()) uint64 {
		var ms runtime.MemStats

		runtime.GC()
		runtime.ReadMemStats(&ms)
		before := ms.TotalAlloc

		run()

		runtime.ReadMemStats(&ms)

		return ms.TotalAlloc - before
	}

	for i, tc := range nestingCases(8 << 10) {
		large := nestingCases(32 << 10)[i]
		a := allocs(func() { tc.run(changed(tc.path), MapTree{tc.path: tc.src}) })
		b := allocs(func() { large.run(changed(large.path), MapTree{large.path: large.src}) })

		if b > 8*a+(1<<20) {
			t.Errorf("%s: 16 KiB of nesting allocated %d KiB, 64 KiB allocated %d KiB", tc.name, a>>10, b>>10)
		}
	}
}

// TestFrontMatterBytes checks the byte cap of front matter: 100 lines is
// under the line cap, but 100 lines of 1 KiB are over 64 KiB.
func TestFrontMatterBytes(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		size int
		want hookRead
	}{
		{"under the cap", 600, readOK},
		{"over the cap", 1 << 10, readUnchecked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var b strings.Builder

			b.WriteString("---\n")

			for i := range 100 {
				b.WriteString("k" + strings.Repeat("x", 4) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ": " + strings.Repeat("v", tt.size) + "\n")
			}

			b.WriteString("---\n")

			fm := readFrontMatter(splitLines(review.NewUntrusted(b.String())))
			if fm.read != tt.want {
				t.Errorf("read = %v, want %v", fm.read, tt.want)
			}

			if tt.want == readUnchecked && fm.form != 0 {
				t.Errorf("form = %d, want 0", fm.form)
			}
		})
	}
}

// TestFrontLines checks that front matter read from frontLines, a prefix of
// the file, is what it is when read from every line.
func TestFrontLines(t *testing.T) {
	t.Parallel()

	lines := func(n int, s string) string { return strings.Repeat(s, n) }

	for name, content := range map[string]string{
		"empty":                 "",
		"no front matter":       "# Skill\nRun it.\n",
		"one line":              "---",
		"closed":                "---\nallowed-tools: Bash\n---\nbody\n" + lines(1000, "x\n"),
		"closed with dots":      "---\nname: x\n...\n",
		"crlf":                  "---\r\nname: x\r\n---\r\n",
		"not closed":            "---\nname: x\n",
		"fence at the line cap": "---\n" + lines(maxFrontLines, "a: 1\n") + "---\n",
		"fence past the cap":    "---\n" + lines(maxFrontLines+1, "#\n") + "---\n",
		"no fence, 501 lines":   "---\n" + lines(maxFrontLines, "#\n"),
		"no fence, long":        "---\n" + lines(5*maxFrontLines, "#\n"),
		"over the byte cap":     "---\n" + lines(70, "a: "+strings.Repeat("v", 1<<10)+"\n") + "---\n",
		"one long line":         "---\nname: " + strings.Repeat("v", 70<<10) + "\n---\n",
		"long first line":       "---" + strings.Repeat(" ", 70<<10) + "\nname: x\n---\n",
		"long first line, text": "---" + strings.Repeat(" ", 70<<10) + "x\nname: x\n---\n",
		"long fence":            "---\nname: x\n---" + strings.Repeat(" ", 70<<10) + "\n",
		"one 1 MiB line":        "---" + strings.Repeat("a", 1<<20),
		"cap+1 bytes":           "---\n" + strings.Repeat("a", maxFrontBytes+1),
		"cap bytes":             "---\n" + strings.Repeat("a", maxFrontBytes-1) + "\n---\n",
		"no final newline":      "---\nname: x\n---",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := review.NewUntrusted(content)
			want := readFrontMatter(splitLines(c))
			got := readFrontMatter(frontLines(c))

			if diff := cmp.Diff(want, got, cmp.AllowUnexported(frontMatter{}, ynode{})); diff != "" {
				t.Errorf("front matter (-all lines +frontLines):\n%s", diff)
			}
		})
	}
}

// FuzzFrontLines checks that frontLines gives readFrontMatter what the
// whole file gives it.
func FuzzFrontLines(f *testing.F) {
	for _, s := range []string{"", "---\nallowed-tools: Bash\n---\n", "---\r\n---", "---\n...\n", "---  \na: [1]\n---\nx\n"} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, content string) {
		c := review.NewUntrusted(content)
		want := readFrontMatter(splitLines(c))
		got := readFrontMatter(frontLines(c))

		if diff := cmp.Diff(want, got, cmp.AllowUnexported(frontMatter{}, ynode{})); diff != "" {
			t.Errorf("front matter (-all lines +frontLines):\n%s", diff)
		}
	})
}
