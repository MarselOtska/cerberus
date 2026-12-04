package yamldepth_test

import (
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/yamldepth"
)

// nestedBlock is a block sequence nested depth levels deep, one level per line.
func nestedBlock(depth int) string {
	var b strings.Builder
	for i := range depth {
		b.WriteString(strings.Repeat(" ", i) + "-\n")
	}

	return b.String()
}

// nestedMap is a block mapping nested depth levels deep.
func nestedMap(depth int) string {
	var b strings.Builder
	for i := range depth {
		b.WriteString(strings.Repeat(" ", i) + "a:\n")
	}

	return b.String()
}

func TestParse(t *testing.T) {
	t.Parallel()

	limit := yamldepth.MaxDepth

	tests := []struct {
		name string
		src  string
		// line is the 1-based line of the too-deep error, 0 when the source
		// is within the cap.
		line int
		// bad is true when the source is within the cap but does not parse.
		bad bool
	}{
		{"empty", "", 0, false},
		{"flat map", "a: 1\nb: [1, 2]\n", 0, false},
		{"flow list at the cap", "x: " + strings.Repeat("[", limit-1) + strings.Repeat("]", limit-1) + "\n", 0, false},
		{"flow list past the cap", "x: " + strings.Repeat("[", limit) + strings.Repeat("]", limit) + "\n", 1, false},
		{"flow map past the cap", "x: " + strings.Repeat("{a: ", limit) + "1" + strings.Repeat("}", limit) + "\n", 1, false},
		{"flow list on a later line", "a: 1\nx: " + strings.Repeat("[", limit) + strings.Repeat("]", limit) + "\n", 2, false},
		{"flow spanning lines", "x:\n" + strings.Repeat("[\n", limit) + strings.Repeat("]\n", limit), limit + 1, false},
		{"brackets in a double-quoted string", "x: \"" + strings.Repeat("[", 4*limit) + "\"\n", 0, false},
		{"brackets in a single-quoted string", "x: '" + strings.Repeat("{", 4*limit) + "'\n", 0, false},
		{"brackets in a comment", "x: 1 # " + strings.Repeat("[", 4*limit) + "\n", 0, false},
		{"brackets in a block scalar", "x: |\n  " + strings.Repeat("[", 4*limit) + "\n", 0, false},
		{"closers in a comment do not hide openers", "x: [ # " + strings.Repeat("]", limit) + "\n" + strings.Repeat("[", limit) + strings.Repeat("]", limit+1) + "\n", 2, false},
		{"closers in a string do not hide openers", "x: [\"" + strings.Repeat("]", limit) + "\", " + strings.Repeat("[", limit) + strings.Repeat("]", limit+1) + "\n", 1, false},
		{"block sequence at the cap", nestedBlock(limit), 0, false},
		{"block sequence past the cap", nestedBlock(limit + 1), limit + 1, false},
		{"block mapping past the cap", nestedMap(limit + 1), limit + 1, false},
		{"compact sequence past the cap", strings.Repeat("- ", limit+1) + "x\n", 1, false},
		{"block and flow add up", nestedMap(limit/2) + strings.Repeat(" ", limit/2) + "a: " + strings.Repeat("[", limit/2) + strings.Repeat("]", limit/2) + "\n", limit/2 + 1, false},
		{"siblings do not add up", strings.Repeat("- a: [[1]]\n  b:\n    c: [2]\n", 4*limit), 0, false},
		{"many flat siblings", strings.Repeat("- [1, [2]]\n", 4*limit), 0, false},
		{"does not parse", "a: [\n", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := yamldepth.Parse([]byte(tt.src))

			var deep *yamldepth.TooDeepError

			line := 0
			if errors.As(err, &deep) {
				line = deep.Line
			}

			if diff := cmp.Diff(tt.line, line); diff != "" {
				t.Errorf("too-deep line (-want +got):\n%s\nerr: %v", diff, err)
			}

			if tt.line == 0 && (err != nil) != tt.bad {
				t.Errorf("err = %v, want error %v", err, tt.bad)
			}
		})
	}
}

// TestParseOptions checks that parser options reach the parser.
func TestParseOptions(t *testing.T) {
	t.Parallel()

	if _, err := yamldepth.Parse([]byte("a: 1\na: 2\n")); err == nil {
		t.Errorf("duplicate key parsed without the option")
	}

	if _, err := yamldepth.Parse([]byte("a: 1\na: 2\n"), yamldepth.AllowDuplicateMapKey()); err != nil {
		t.Errorf("duplicate key with the option: %v", err)
	}
}

// allocs is the bytes Parse allocates for src.
func allocs(src []byte) uint64 {
	var ms runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&ms)
	before := ms.TotalAlloc

	_, _ = yamldepth.Parse(src)

	runtime.ReadMemStats(&ms)

	return ms.TotalAlloc - before
}

// TestParseMemoryLinear checks that memory grows linearly with nesting:
// goccy's parser allocates memory quadratic in the depth of nested flow
// collections (16 KiB of "[" allocated 110 MiB and 64 KiB 1.7 GB), so Parse
// must refuse them before the parser runs. 4x the input may cost at most 8x
// the memory; the parser alone gave 15x.
func TestParseMemoryLinear(t *testing.T) { //nolint:paralleltest // measures allocation; a parallel neighbour skews it
	for name, gen := range map[string]func(int) string{
		"list": func(n int) string { return "x: " + strings.Repeat("[", n/2) + strings.Repeat("]", n/2) + "\n" },
		"map":  func(n int) string { return "x: " + strings.Repeat("{a: ", n/4) + "1" + strings.Repeat("}", n/4) + "\n" },
	} {
		small := allocs([]byte(gen(16 << 10)))
		large := allocs([]byte(gen(64 << 10)))

		if large > 8*small || large > 64<<20 {
			t.Errorf("%s: 16 KiB allocated %d MiB, 64 KiB allocated %d MiB", name, small>>20, large>>20)
		}
	}
}

// wideMap is a block mapping of n keys after a first line: 3n+3 tokens.
func wideMap(n int) string {
	var b strings.Builder

	b.WriteString("on: push\n")

	for i := range n {
		b.WriteString("k" + strconv.Itoa(i) + ": v\n")
	}

	return b.String()
}

// TestParseTokens checks the token cap: goccy's parser costs time and
// memory quadratic in the entries of a flat map too, so Parse refuses more
// than MaxTokens tokens before the parser runs.
func TestParseTokens(t *testing.T) {
	t.Parallel()

	keys := (yamldepth.MaxTokens - 3) / 3

	tests := []struct {
		name string
		src  string
		// line is the 1-based line of the too-many-tokens error, 0 when the
		// source is within the cap.
		line int
	}{
		{"wide map at the cap", wideMap(keys), 0},
		{"wide map past the cap", wideMap(keys + 1), keys + 2},
		{"long flow list past the cap", "x: [" + strings.Repeat("1, ", yamldepth.MaxTokens) + "\n", 1},
		{"documents past the cap", strings.Repeat("---\nk: 1\n", yamldepth.MaxTokens/4+1), yamldepth.MaxTokens/2 + 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := yamldepth.Parse([]byte(tt.src))

			var many *yamldepth.TooManyTokensError

			line := 0
			if errors.As(err, &many) {
				line = many.Line
			}

			if diff := cmp.Diff(tt.line, line); diff != "" {
				t.Errorf("too-many-tokens line (-want +got):\n%s\nerr: %v", diff, err)
			}
		})
	}
}

// TestParseTimeLinear checks that Parse costs about 4x the time on 4x the
// input for a wide block map and an unclosed flow list: goccy's parser took
// 0.37 s on a 256 KiB wide map and 4.75 s on 1 MiB, and 13 s on a 1 MiB
// unclosed list.
func TestParseTimeLinear(t *testing.T) { //nolint:paralleltest // timing; a parallel neighbour skews it
	took := func(src string) time.Duration {
		best := time.Duration(0)

		for range 2 {
			start := time.Now()
			_, _ = yamldepth.Parse([]byte(src))

			if d := time.Since(start); best == 0 || d < best {
				best = d
			}
		}

		return best
	}

	for name, gen := range map[string]func(int) string{
		"wide map":      func(n int) string { return wideMap(n / 8) },
		"unclosed list": func(n int) string { return "x: [" + strings.Repeat("1, ", n/3) },
	} {
		a, b := took(gen(256<<10)), took(gen(1<<20))
		if b > 8*a+100*time.Millisecond {
			t.Errorf("%s: 256 KiB took %v, 1 MiB took %v; linear is about 4x", name, a, b)
		}
	}
}
