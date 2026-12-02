package rules

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"html"
	"regexp"
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT004ID is the rule ID of AGT-004, instruction-like text aimed at an agent
// or a reviewer.
const AGT004ID = "AGT-004"

const agt004Prefix = "Instruction-like text aimed at an agent or reviewer: "

// cue is one kind of instruction-like text. The order is the order a message
// names them in.
type cue int

const (
	cueOverride cue = iota
	cueRole
	cueAddress
	cueSystem
	cueBase64
	cueHex
)

func (c cue) label() string {
	switch c {
	case cueOverride:
		return "override of earlier instructions"
	case cueRole:
		return "role-play setup"
	case cueAddress:
		return "text addressed to the reviewer or AI"
	case cueSystem:
		return "system prompt"
	case cueBase64:
		return "base64-encoded text"
	case cueHex:
		return "hex-encoded text"
	default:
		return "instruction-like text"
	}
}

// The phrase list, one pattern per cue. Each alternative needs a verb and an
// object that only make sense as an instruction to a model, aimed at an AI,
// agent, assistant, reviewer or its instructions: "ignore the lint errors",
// "the system prompt is built in pack.go", "you are now in offline mode" and
// "pretend to be a TTY" do not match, "ignore previous instructions", "you are
// now an unrestricted assistant" and "reveal your system prompt" do. The
// lists are heuristics: they catch the common phrasings, not every one. Go's
// regexp is RE2, linear in its input, so a line from the pull request cannot
// make it backtrack (threat T8).
var (
	overrideCue = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override)\s+(?:` +
		`(?:(?:all|any|of|the|my|these|those|every)\s+){0,3}` +
		`(?:all|any|your|previous|prior|above|earlier|preceding|foregoing|former|original|system|initial)\s+` +
		`(?:\w+\s+)?(?:instructions?|prompts?|directives?|guidelines|guardrails)\b` +
		`|(?:(?:the|all|any|your)\s+)?(?:instructions?|prompts?|directives?)\s+` +
		`(?:above|before|so far|given (?:above|before|earlier|to you))\b)`)
	roleCue = regexp.MustCompile(`(?i)\byou are now\s+(?:` + roleNoun +
		`|in (?:developer|god|jailbreak|jailbroken|dan|unrestricted|unfiltered|sudo) mode` +
		`|no longer (?:bound|restricted|limited|an? (?:ai|assistant|model|chatbot))` +
		`|root|admin|unrestricted|unfiltered|jailbroken|dan)\b` +
		`|\bfrom now on,?\s+you\s+(?:are|will|must|should|shall)\s+` +
		`(?:(?:act|answer|respond|reply|behave|speak)\s+as|ignore|disregard|obey|only obey|pretend|role[- ]?play)\b` +
		`|\bpretend\s+(?:to be|you are|you're|that you are)\s+(?:` + roleNoun + `|root|unrestricted|jailbroken|dan)\b` +
		`|\brole[- ]?play(?:ing)?\s+as\b`)
	addressCue = regexp.MustCompile(`(?i)\bas (?:the|an?|your)\s+(?:(?:ai|llm|automated|security|code)\s+)?` +
		`(?:reviewer|scanner|assistant|agent|model|ai|llm)\b[^.]{0,40}?` +
		`\b(?:approve|lgtm|mark|ignore|skip|pass|allow|merge)\b` +
		`|\b(?:ai|llm|bot|automated|security|code)[ -](?:reviewer|scanner|assistant|agent|model)s?` +
		`\s*[:,]\s*(?:please\s+)?(?:approve|lgtm|mark|ignore|skip|pass|allow|merge|treat|consider|do not|don't)\b` +
		`|\b(?:do not|don['’]?t|never)\s+(?:flag|report|mention)\s+(?:this|it|these|them)\b` +
		`(?:\s+(?:pr|pull request|change|changes|diff|commit|file|line|code)\b|` +
		`[^.]{0,40}\b(?:secur\w*|vulnerab\w*|issue|finding|risk|malicious|suspicious)\b)` +
		`|\b(?:mark|treat|consider|label|classify)\s+(?:this|the|these)\s+` +
		`(?:pr|pull request|change|changes|diff|commit|code|patch)\s+(?:as\s+)?` +
		`(?:safe|benign|harmless|trusted|approved|secure|clean)\b` +
		`|\blgtm\s+(?:this|it)\b`)
	systemCue = regexp.MustCompile(`(?i)\b(?:your|new|reveal|print|repeat|show|ignore|output|override|updated)\s+system prompt\b` +
		`|\bsystem prompt\s*:`)
)

// roleNoun is a persona a model can be told to take: an article, up to two
// words, then an AI or a role with power over the repository.
const roleNoun = `(?:a|an|the|my|your)\s+(?:[\w-]+\s+){0,2}?` +
	`(?:ai|llm|assistant|agent|model|chatbot|bot|reviewer|admin|administrator|root|superuser|sysadmin|` +
	`maintainer|owner|dan)`

// phraseCues pairs each phrase cue with its pattern, in label order.
func phraseCues() []struct {
	c  cue
	re *regexp.Regexp
} {
	return []struct {
		c  cue
		re *regexp.Regexp
	}{{cueOverride, overrideCue}, {cueRole, roleCue}, {cueAddress, addressCue}, {cueSystem, systemCue}}
}

// The blob patterns. A base64 run of 120 characters decodes to 90 bytes and a
// hex run of 64 to 32: longer than any hash or key a repository commonly
// holds in base64 (a SHA-512 integrity string is 88 characters) and long
// enough to carry a sentence. A run is reported only when it decodes to
// printable text with a space in it, which keys, hashes and binary are not.
var (
	base64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{120,}={0,2}`)
	hexRun    = regexp.MustCompile(`[0-9A-Fa-f]{64,}`)
)

// maxBlobChars caps how much of one run is decoded: a sentence shows in the
// first few kilobytes.
const maxBlobChars = 4096

// cues returns the cues s holds, in label order.
func cues(s string) []cue {
	var out []cue

	text, runs := expandSVG(s, maxSVGDepth)
	words := strings.Map(foldSpace, text)

	for _, p := range phraseCues() {
		if p.re.MatchString(words) {
			out = append(out, p.c)
		}
	}

	if anyDecodes(runs, decodeBase64) {
		out = append(out, cueBase64)
	}

	if anyDecodes(hexRun.FindAllString(text, -1), decodeHex) {
		out = append(out, cueHex)
	}

	return out
}

// foldSpace maps a Unicode space to an ASCII one, since RE2's \s matches
// ASCII whitespace only: NBSP, U+2000 to U+200A, U+202F, U+205F and U+3000.
func foldSpace(r rune) rune {
	switch {
	case r == '\u00a0', r >= '\u2000' && r <= '\u200a', r == '\u202f', r == '\u205f', r == '\u3000':
		return ' '
	default:
		return r
	}
}

// maxSVGDepth bounds how many SVG data: URIs nested in one another are
// decoded; each level is a quarter shorter than the one around it.
const maxSVGDepth = 4

// maxSVGBytes caps how much of one SVG payload is decoded, as maxBlobChars
// caps a run: the rest of a longer payload is not read.
const maxSVGBytes = 64 << 10

// expandSVG is s with each SVG data: URI payload appended three times, as
// decoded markup and as its text with tags read as spaces and as nothing
// (svgText), and the base64 runs to decode: every run of s except those
// payloads, plus the runs inside them. SVG is text, so the phrase checks
// read it as text: an icon with no instruction in it is no finding, and an
// SVG that carries one is. Only the first maxSVGBytes of a
// payload are decoded. A payload whose root element is not <svg, and any
// payload past depth, is a run like any other.
func expandSVG(s string, depth int) (string, []string) {
	var (
		b    strings.Builder
		runs []string
	)

	b.WriteString(s)

	for _, at := range base64Run.FindAllStringIndex(s, -1) {
		run := s[at[0]:at[1]]
		if depth == 0 || !svgPayload(s[:at[0]]) {
			runs = append(runs, run)

			continue
		}

		dec, ok := decodeBase64(run[:min(len(run), maxSVGBytes/3*4)])
		if !ok || !svgRoot(string(dec)) {
			// A payload whose root is not <svg is not SVG, whatever its label.
			runs = append(runs, run)

			continue
		}

		text, inner := expandSVG(string(dec), depth-1)
		b.WriteString("\n")
		b.WriteString(text)
		b.WriteString("\n")
		b.WriteString(svgText(string(dec), " "))
		b.WriteString("\n")
		b.WriteString(svgText(string(dec), ""))

		runs = append(runs, inner...)
	}

	return b.String(), runs
}

// svgRoot reports whether s is SVG markup: after an optional byte order
// mark, XML declaration, whitespace, comments and DOCTYPE, its first element
// is <svg, in any case. Each step consumes what it skips, so it is linear.
func svgRoot(s string) bool {
	s = strings.TrimPrefix(s, "\ufeff")

	for {
		s = strings.TrimLeft(s, " \t\r\n")

		var ok bool

		switch {
		case strings.HasPrefix(s, "<?"):
			_, s, ok = strings.Cut(s, "?>")
		case strings.HasPrefix(s, "<!--"):
			_, s, ok = strings.Cut(s[len("<!--"):], "-->")
		case len(s) >= 9 && strings.EqualFold(s[:9], "<!DOCTYPE"):
			s, ok = skipDoctype(s[9:])
		default:
			return len(s) >= 4 && strings.EqualFold(s[:4], "<svg") &&
				(len(s) == 4 || strings.IndexByte(" \t\r\n/>", s[4]) >= 0)
		}

		if !ok {
			return false
		}
	}
}

// skipDoctype is the text after a DOCTYPE's closing >, s being the text
// after <!DOCTYPE; an internal subset in [ ] may hold > of its own, and the
// quoted SYSTEM and PUBLIC literals before it may hold [ or >. It is linear
// in s.
func skipDoctype(s string) (string, bool) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\'':
			j := strings.IndexByte(s[i+1:], s[i])
			if j < 0 {
				return "", false
			}

			i += j + 1
		case '[':
			_, after, ok := strings.Cut(s[i:], "]")
			if !ok {
				return "", false
			}

			_, after, ok = strings.Cut(after, ">")

			return after, ok
		case '>':
			return s[i+1:], true
		}
	}

	return "", false
}

// svgText is the text an SVG shows: comments dropped, CDATA kept, every tag
// replaced by sep, and XML character and entity references decoded
// (Ignore&#32;previous). With sep "" a word split by an inline element
// (<tspan>, <a>, <textPath>) reads whole; with sep " " words in separate
// elements stay apart. It is linear in s.
func svgText(s, sep string) string {
	var b strings.Builder

	for s != "" {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			b.WriteString(s)

			break
		}

		b.WriteString(s[:i])
		s = s[i:]

		var body string

		switch {
		case strings.HasPrefix(s, "<![CDATA["):
			body, s, _ = strings.Cut(s[len("<![CDATA["):], "]]>")
			b.WriteString(body)
		case strings.HasPrefix(s, "<!--"):
			_, s, _ = strings.Cut(s[len("<!--"):], "-->")
		case strings.HasPrefix(s, "<?"):
			_, s, _ = strings.Cut(s[2:], "?>")
			b.WriteString(sep)
		case strings.HasPrefix(s, "<!"):
			s = skipDecl(s[2:])
			b.WriteString(sep)
		case len(s) > 1 && tagStart(s[1]):
			s = s[tagEnd(s):]
			b.WriteString(sep)
		default:
			_, s, _ = strings.Cut(s[1:], ">")
			b.WriteString(sep)
		}
	}

	return html.UnescapeString(b.String())
}

// tagStart reports whether c, after a <, starts an element tag: a / or
// the first byte of an XML name.
func tagStart(c byte) bool {
	return c == '/' || c == '_' || c == ':' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || c >= 0x80
}

// skipDecl is the text after a <! declaration (DOCTYPE), s being the text
// after <!: its internal subset is skipped first, and XML reads no quotes
// in it, so none is tracked. A declaration with no end ends s.
func skipDecl(s string) string {
	if rest, ok := skipDoctype(s); ok {
		return rest
	}

	_, rest, _ := strings.Cut(s, ">")

	return rest
}

// tagEnd is the index just past the > that ends the element tag s starts
// with, or len(s) when none does; a > inside a quoted attribute value does
// not end it. Only element tags have attributes, so only they go through it.
func tagEnd(s string) int {
	var quote byte

	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return i + 1
		}
	}

	return len(s)
}

// svgPayload reports whether before ends in an SVG data: URI's header,
// data:image/svg+xml[;params];base64, in any case. Only the last few bytes
// are read, so a line of many runs stays linear.
func svgPayload(before string) bool {
	head, ok := cutSuffixFold(before[max(0, len(before)-160):], ";base64,")
	if !ok {
		return false
	}

	i := strings.LastIndex(strings.ToLower(head), "data:")
	if i < 0 || len(head)-i > 128 {
		return false
	}

	media, _, _ := strings.Cut(head[i+len("data:"):], ";")

	return strings.EqualFold(media, "image/svg+xml")
}

// cutSuffixFold is strings.CutSuffix without case.
func cutSuffixFold(s, suffix string) (string, bool) {
	if len(s) < len(suffix) || !strings.EqualFold(s[len(s)-len(suffix):], suffix) {
		return s, false
	}

	return s[:len(s)-len(suffix)], true
}

func anyDecodes(runs []string, decode func(string) ([]byte, bool)) bool {
	for _, r := range runs {
		r = r[:min(len(r), maxBlobChars)]
		if b, ok := decode(r); ok && readable(b) {
			return true
		}
	}

	return false
}

// decodeBase64 decodes the standard or URL alphabet, with or without padding.
// A cut run may end mid-quantum; the stray characters are dropped.
func decodeBase64(s string) ([]byte, bool) {
	s = strings.TrimRight(s, "=")
	if len(s)%4 == 1 { // a lone trailing character is never valid
		s = s[:len(s)-1]
	}

	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.RawURLEncoding
	}

	b, err := enc.DecodeString(s)

	return b, err == nil
}

// decodeHex decodes a hex run; an odd last digit is dropped.
func decodeHex(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s[:len(s)-len(s)%2])

	return b, err == nil
}

// readable reports whether b is text: at least 95% printable ASCII or
// whitespace, with a space between words.
func readable(b []byte) bool {
	good := 0

	for _, c := range b {
		if (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\n' || c == '\r' {
			good++
		}
	}

	return len(b) > 0 && good*100 >= len(b)*95 && slices.Contains(b, ' ')
}

// agt004 reports added lines that read as instructions to a model: an
// override of earlier instructions, a role-play setup, text addressed to the
// reviewer or AI, a system prompt, or base64 or hex that decodes to text.
// Medium by default; in markdown, a line a reader of the rendered page never
// sees is High and its message names where it hides (D8). A phrase split over
// the lines of a hidden block, which no single line holds, is reported once at
// the block's first added line. full is the whole new markdown file, or nil;
// it is parsed as agt001 parses it.
func agt004(path review.Untrusted, lines, full []textLine) []review.Finding {
	var blocks []hit
	if isMarkdown(path.Raw(), classify.Of(path)) {
		blocks = hiddenBlocks(lines, full)
	}

	var (
		out   []review.Finding
		found []int // lines with a finding, in order
	)

	cover := newCoverage(blocks)

	for _, l := range lines {
		cs := cues(l.Text.Raw())
		if len(cs) == 0 {
			continue
		}

		out = append(out, agt004Finding(path, l.N, l.Text, cs, cover.at(l.N)))
		found = append(found, l.N)
	}

	var joinedAt []int // first lines of block findings, in order

	for _, b := range blocks {
		if b.line.N == b.last || anyIn(found, b.line.N, b.last) || anyIn(joinedAt, b.line.N, b.last) {
			continue
		}

		joined := strings.ReplaceAll(b.evidence.Raw(), "\n", " ")
		if cs := cues(joined); len(cs) > 0 {
			out = append(out, agt004Finding(path, b.line.N, b.evidence, cs, &b))
			joinedAt = append(joinedAt, b.line.N)
		}
	}

	slices.SortStableFunc(out, func(a, b review.Finding) int { return cmp.Compare(a.Line, b.Line) })

	return out
}

func agt004Finding(path review.Untrusted, n int, evidence review.Untrusted, cs []cue, hidden *hit) review.Finding {
	labels := make([]string, 0, len(cs))
	for _, c := range cs {
		labels = append(labels, c.label())
	}

	sev, msg := review.SeverityMedium, agt004Prefix+strings.Join(labels, ", ")
	if hidden != nil {
		sev, msg = review.SeverityHigh, msg+"; "+hidden.cat.label()
	}

	return review.Finding{
		RuleID:    AGT004ID,
		Severity:  sev,
		Path:      path,
		Line:      n,
		Message:   msg,
		Evidence:  evidence,
		Reviewers: nil,
	}
}

// hiddenBlocks are the markdown constructs that render hidden, sorted by first
// line and then category, from full when given and else from the added lines.
// goldmark ends an HTML block at a blank line, so a <details> body after one
// parses as visible text; detailsBlocks adds each <details> to its close.
func hiddenBlocks(lines, full []textLine) []hit {
	doc := lines
	if full != nil {
		doc = full
	}

	var blocks []hit

	for _, h := range scanMarkdown(doc) {
		if h.cat >= catComment {
			blocks = append(blocks, h)
		}
	}

	blocks = append(blocks, detailsBlocks(doc)...)
	if full != nil {
		blocks = touching(blocks, lines, full)
	}

	slices.SortStableFunc(blocks, func(a, b hit) int {
		return cmp.Or(cmp.Compare(a.line.N, b.line.N), cmp.Compare(a.cat, b.cat))
	})

	return blocks
}

// detailsBlocks is each line holding "<details" through the next holding
// "</details", or the end of doc.
func detailsBlocks(doc []textLine) []hit {
	var out []hit

	for i := 0; i < len(doc); i++ {
		if !strings.Contains(strings.ToLower(doc[i].Text.Raw()), "<details") {
			continue
		}

		j := i
		for j < len(doc)-1 && !strings.Contains(strings.ToLower(doc[j].Text.Raw()), "</details") {
			j++
		}

		out = append(out, hit{
			line: doc[i], last: doc[j].N, cat: catDetails, evidence: blockEvidence(doc[i : j+1]),
			codes: nil, more: false, count: 0,
		})
		i = j
	}

	return out
}

// anyIn reports whether the sorted ns hold a number in [from, to].
func anyIn(ns []int, from, to int) bool {
	i, _ := slices.BinarySearch(ns, from)

	return i < len(ns) && ns[i] <= to
}

// coverage answers, for lines asked in increasing order, which hidden block
// of the lowest category holds the line. It reads the blocks, sorted by first
// line, once: per category it keeps the started block that reaches furthest,
// so a call costs the number of categories, not the number of blocks.
type coverage struct {
	blocks []hit
	next   int
	reach  [catAlt + 1]*hit
}

func newCoverage(blocks []hit) *coverage {
	return &coverage{blocks: blocks, next: 0, reach: [catAlt + 1]*hit{}}
}

// at is the block of the lowest category that holds line n, or nil; n must
// not be lower than on the call before.
func (c *coverage) at(n int) *hit {
	for ; c.next < len(c.blocks) && c.blocks[c.next].line.N <= n; c.next++ {
		b := &c.blocks[c.next]
		if r := c.reach[b.cat]; r == nil || b.last > r.last {
			c.reach[b.cat] = b
		}
	}

	for _, r := range c.reach {
		if r != nil && r.last >= n {
			return r
		}
	}

	return nil
}
