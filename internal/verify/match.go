package verify

import (
	"strconv"
	"strings"

	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
)

// This file is the only one in verify that reads the bytes of PR or model
// text (Untrusted.Raw allowlist in .golangci.yml). It compares them and
// returns line numbers and drop reasons; no text leaves it.

const (
	pathTitle = "pr://title"
	pathBody  = "pr://body"
)

// headLine is one head-side line of a diff: a context or an added line.
type headLine struct {
	n    int
	text string
}

// source is the pack as Verify reads it: each changed file's head-side
// lines, in order, and the title and body.
type source struct {
	files map[string][]headLine
	title string
	body  string
}

func newSource(p pack.Pack, changed []review.Untrusted) source {
	s := source{files: make(map[string][]headLine, len(p.Files)), title: p.Title.Raw(), body: p.Body.Raw()}

	inTrace := make(map[string]bool, len(changed))
	for _, c := range changed {
		inTrace[c.Raw()] = true
	}

	for _, f := range p.Files {
		if path := f.Path.Raw(); inTrace[path] {
			s.files[path] = headLines(f.Diff.Raw())
		}
	}

	return s
}

// headLines parses a diff as pack.render writes it: hunks opened by
// "@@ -a,b +c,d @@", then lines each with a one-character prefix. A context
// (" ") or added ("+") line is on the head side and takes the next head line
// number; a removed ("-") line or a "\ No newline" marker does not. Text
// before the first hunk, such as "Binary files differ", has no lines, and a
// hunk header that does not parse ends the lines until the next one.
func headLines(diff string) []headLine {
	var (
		out []headLine
		n   int
		in  bool
	)

	for line := range strings.SplitSeq(diff, "\n") {
		if strings.HasPrefix(line, "@@") {
			var start int

			// Hunks run forward. One that starts before the last head line
			// would give a line number two texts, so it is skipped.
			start, in = hunkStart(line)
			in = in && start >= n
			n = max(n, start)

			continue
		}

		if !in || line == "" {
			continue
		}

		switch line[0] {
		case ' ', '+':
			out = append(out, headLine{n: n, text: line[1:]})
			n++
		default:
			// "-" and "\" lines are not on the head side.
		}
	}

	return out
}

// hunkStart reads c from a header as pack.render writes it, "@@ -a,b +c,d @@"
// where ",b" and ",d" may be missing, then the end of the line or a space and
// the section heading. Any other line that starts with "@@" ends the
// head-side lines until the next header.
func hunkStart(header string) (int, bool) {
	rest, ok := strings.CutPrefix(header, "@@ -")
	if !ok {
		return 0, false
	}

	if _, rest, ok = lineRange(rest); !ok {
		return 0, false
	}

	if rest, ok = strings.CutPrefix(rest, " +"); !ok {
		return 0, false
	}

	n, rest, ok := lineRange(rest)
	if !ok {
		return 0, false
	}

	rest, ok = strings.CutPrefix(rest, " @@")
	if !ok || (rest != "" && rest[0] != ' ') {
		return 0, false
	}

	return n, true
}

// lineRange reads "n" or "n,m" and returns n.
func lineRange(s string) (int, string, bool) {
	n, rest, ok := number(s)
	if !ok {
		return 0, "", false
	}

	if after, comma := strings.CutPrefix(rest, ","); comma {
		if _, rest, ok = number(after); !ok {
			return 0, "", false
		}
	}

	return n, rest, true
}

// maxDigits keeps a line number within maxLine, so it cannot overflow.
const maxDigits = 10

func number(s string) (int, string, bool) {
	end := 0
	for end < len(s) && end <= maxDigits && s[end] >= '0' && s[end] <= '9' {
		end++
	}

	if end == 0 || end > maxDigits {
		return 0, "", false
	}

	n, err := strconv.Atoi(s[:end])
	if err != nil || n > maxLine {
		return 0, "", false
	}

	return n, s[end:], true
}

// normalize turns CRLF into LF, so a file with Windows line endings matches
// the quote the model gave. A lone CR stays: it is not a line ending, and
// turning it into one would let a quote show two lines the file does not
// have.
func normalize(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

// check proves a model finding: the line it is shown on, or why it is
// dropped. The line is the first head line of the cited range that the
// quote's match starts on, so it is a line of the diff, and an inline
// comment lands on the quoted text rather than on start_line.
func (s source) check(f Finding) (int, DropReason) {
	path, quote := f.Path.Raw(), normalize(f.Quote.Raw())

	if path == pathTitle || path == pathBody {
		return 0, s.inText(path, quote)
	}

	lines, ok := s.files[path]
	if !ok {
		return 0, ReasonPath
	}

	// Decoded findings start at 1 and end at or after the start; checking
	// again keeps the subtraction below from overflowing on any Input.
	if f.StartLine < 1 || f.EndLine < f.StartLine || f.EndLine-f.StartLine >= MaxSpan {
		return 0, ReasonLines
	}

	var inRange []headLine

	for _, l := range lines {
		if l.n >= f.StartLine && l.n <= f.EndLine {
			inRange = append(inRange, l)
		}
	}

	if len(inRange) == 0 {
		return 0, ReasonLines
	}

	if r := quoteReason(quote); r != 0 {
		return 0, r
	}

	n, ok := find(inRange, quote)
	if !ok {
		return 0, ReasonQuote
	}

	return n, 0
}

// injection proves the injection signal: its quote anywhere on the head side
// of its file, or in the title or body. The line is the first head line the
// quote starts on, or 0 for the title and body.
func (s source) injection(inj Injection) (int, DropReason) {
	path, quote := inj.Path.Raw(), normalize(inj.Quote.Raw())

	if path == "" && quote == "" {
		return 0, ReasonNoText
	}

	if path == pathTitle || path == pathBody {
		return 0, s.inText(path, quote)
	}

	lines, ok := s.files[path]
	if !ok {
		return 0, ReasonPath
	}

	if r := quoteReason(quote); r != 0 {
		return 0, r
	}

	n, ok := find(lines, quote)
	if !ok {
		return 0, ReasonQuote
	}

	return n, 0
}

func (s source) inText(path, quote string) DropReason {
	if r := quoteReason(quote); r != 0 {
		return r
	}

	text := s.title
	if path == pathBody {
		text = s.body
	}

	if !strings.Contains(normalize(text), quote) {
		return ReasonQuote
	}

	return 0
}

// quoteReason drops a blank quote, which proves nothing, and one that holds
// a masked secret, which cannot be shown.
func quoteReason(quote string) DropReason {
	switch {
	case strings.TrimSpace(quote) == "":
		return ReasonQuote
	case strings.Contains(quote, review.Redacted):
		return ReasonMasked
	default:
		return 0
	}
}

// find looks for quote in runs of consecutive lines, each run joined with
// "\n". A quote cannot span a gap between two hunks, where the model saw no
// text. It returns the number of the line the first match starts on.
func find(lines []headLine, quote string) (int, bool) {
	for start := 0; start < len(lines); {
		end := start + 1
		for end < len(lines) && lines[end].n == lines[end-1].n+1 {
			end++
		}

		if n, ok := findInRun(lines[start:end], quote); ok {
			return n, true
		}

		start = end
	}

	return 0, false
}

func findInRun(run []headLine, quote string) (int, bool) {
	var b strings.Builder

	offsets := make([]int, len(run))

	for i, l := range run {
		if i > 0 {
			b.WriteByte('\n')
		}

		offsets[i] = b.Len()
		// A CRLF line ends in "\r" before the "\n" the join adds: the pair
		// is one line ending. A line holds no "\n", so nothing else changes.
		b.WriteString(strings.TrimSuffix(l.text, "\r"))
	}

	at := strings.Index(b.String(), quote)
	if at < 0 {
		return 0, false
	}

	line := run[0].n
	for i, off := range offsets {
		if off <= at {
			line = run[i].n
		}
	}

	return line, true
}

// places are the deterministic findings by path, for the duplicate check.
type places map[string][]int

func newPlaces(findings []review.Finding) places {
	p := places{}
	for _, f := range findings {
		path := f.Path.Raw()
		p[path] = append(p[path], f.Line)
	}

	return p
}

// covers reports whether a deterministic finding sits on path within
// start..end, or on the same title or body.
func (p places) covers(path review.Untrusted, start, end int) bool {
	lines, ok := p[path.Raw()]
	if !ok {
		return false
	}

	if raw := path.Raw(); raw == pathTitle || raw == pathBody {
		return true
	}

	for _, n := range lines {
		if n >= start && n <= end {
			return true
		}
	}

	return false
}

// seen holds the model findings kept so far, to drop repeats.
type seen map[string]bool

func newSeen() seen { return seen{} }

// add records f and reports whether it is new: no earlier kept finding has
// the same path and quote. The range is left out: the same quote under
// fifty ranges is one finding, not fifty that crowd out the rest.
func (s seen) add(f Finding) bool {
	key := strconv.Quote(f.Path.Raw()) + " " + strconv.Quote(normalize(f.Quote.Raw()))
	if s[key] {
		return false
	}

	s[key] = true

	return true
}
