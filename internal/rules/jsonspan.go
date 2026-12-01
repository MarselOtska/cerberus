package rules

import (
	"bytes"
	"encoding/json"
	"slices"
	"sort"

	"github.com/MarselOtska/cerberus/internal/review"
)

// jsonPos is where a member of a JSON object sits in the file's lines: the
// line of its name and the byte just past the name, and the line its value
// ends on. Indexes are into the file's lines.
type jsonPos struct {
	at, col, end int
}

// memberPositions finds, in one pass of a decoder over the file, the
// position of every member of the object under the top-level key. The file
// is JSONC with its comments blanked, so offsets are those of the file. A
// name given twice keeps its last position, as decoding keeps its last
// value. A file the decoder refuses gives what was read before.
func memberPositions(content review.Untrusted, key string) map[string]jsonPos {
	text := stripJSONC([]byte(content.Raw()))
	starts := lineStarts(text)
	dec := json.NewDecoder(bytes.NewReader(text))
	out := map[string]jsonPos{}

	if !delim(dec, '{') {
		return out
	}

	for dec.More() {
		name, ok := stringToken(dec)
		if !ok {
			return out
		}

		if name != key {
			if !skipValue(dec) {
				return out
			}

			continue
		}

		if !delim(dec, '{') {
			return out
		}

		readMembers(dec, starts, out)

		if !delim(dec, '}') {
			return out
		}
	}

	return out
}

func readMembers(dec *json.Decoder, starts []int, out map[string]jsonPos) {
	for dec.More() {
		name, ok := stringToken(dec)
		if !ok {
			return
		}

		at, col := lineAt(starts, int(dec.InputOffset()))

		if !skipValue(dec) {
			return
		}

		end, _ := lineAt(starts, int(dec.InputOffset())-1)
		out[name] = jsonPos{at: at, col: col, end: end}
	}
}

func delim(dec *json.Decoder, want json.Delim) bool {
	tok, err := dec.Token()

	return err == nil && tok == want
}

func stringToken(dec *json.Decoder) (string, bool) {
	tok, err := dec.Token()
	s, ok := tok.(string)

	return s, err == nil && ok
}

func skipValue(dec *json.Decoder) bool {
	var skip json.RawMessage

	return dec.Decode(&skip) == nil
}

// lineStarts is the byte offset each line of text starts at.
func lineStarts(text []byte) []int {
	starts := []int{0}

	for i, c := range text {
		if c == '\n' {
			starts = append(starts, i+1)
		}
	}

	return starts
}

// lineAt is the index of the line holding byte off and off's column in it.
func lineAt(starts []int, off int) (int, int) {
	i := sort.SearchInts(starts, off+1) - 1

	return i, off - starts[i]
}

// findTextTo is findText that stops after line index to.
func findTextTo(lines []textLine, from, col, to int, needle string) (int, int) {
	if to < len(lines)-1 && to >= 0 {
		lines = lines[:to+1]
	}

	return findText(lines, from, col, needle)
}

// stringLines indexes every double-quoted string of a file, as written and
// quotes included, by the lines that hold it, in order. It reads each line
// once, so finding many strings costs one read of the file.
func stringLines(lines []textLine) map[string][]int {
	out := map[string][]int{}

	for i, l := range lines {
		for _, s := range jsonStrings(l.Text.Raw()) {
			q := `"` + s + `"`
			if n := out[q]; len(n) == 0 || n[len(n)-1] != i {
				out[q] = append(n, i)
			}
		}
	}

	return out
}

// firstFrom is the first line index in the sorted at that is at least from,
// or -1.
func firstFrom(at []int, from int) int {
	i, _ := slices.BinarySearch(at, from)
	if i == len(at) {
		return -1
	}

	return at[i]
}
