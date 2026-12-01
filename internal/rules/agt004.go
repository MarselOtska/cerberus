package rules

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/hex"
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

	for _, p := range phraseCues() {
		if p.re.MatchString(s) {
			out = append(out, p.c)
		}
	}

	if anyDecodes(base64Runs(s), decodeBase64) {
		out = append(out, cueBase64)
	}

	if anyDecodes(hexRun.FindAllString(s, -1), decodeHex) {
		out = append(out, cueHex)
	}

	return out
}

// base64Runs are the base64 runs of s, less those that are the payload of an
// image or font data: URI and decode to the file the URI declares: an inline
// icon is common in CSS and markdown. A payload that does not start with its
// type's file signature, an SVG (which is text) and a data: URI of any other
// type are still read.
func base64Runs(s string) []string {
	var out []string

	for _, at := range base64Run.FindAllStringIndex(s, -1) {
		run := s[at[0]:at[1]]
		if !inlineMedia(s[:at[0]], run) {
			out = append(out, run)
		}
	}

	return out
}

// inlineMedia reports whether before ends in a data: URI's header,
// data:<type>;base64, with a short type, and run decodes to a file of that
// type.
func inlineMedia(before, run string) bool {
	head, ok := strings.CutSuffix(before, "base64,")
	if !ok {
		return false
	}

	i := strings.LastIndex(head, "data:")
	if i < 0 || len(head)-i > 128 {
		return false
	}

	media, _, _ := strings.Cut(strings.ToLower(head[i+len("data:"):]), ";")

	b, ok := decodeBase64(run[:min(len(run), 16)])

	return ok && hasSignature(media, b)
}

// hasSignature reports whether b starts with the file signature of an image
// or font media type. SVG is text and has none.
func hasSignature(media string, b []byte) bool {
	switch media {
	case "image/png":
		return bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n"))
	case "image/jpeg", "image/jpg":
		return bytes.HasPrefix(b, []byte("\xff\xd8\xff"))
	case "image/gif":
		return bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a"))
	case "image/webp":
		return len(b) >= 12 && bytes.HasPrefix(b, []byte("RIFF")) && string(b[8:12]) == "WEBP"
	case "font/woff":
		return bytes.HasPrefix(b, []byte("wOFF"))
	case "font/woff2":
		return bytes.HasPrefix(b, []byte("wOF2"))
	case "font/ttf", "font/otf", "font/sfnt":
		return bytes.HasPrefix(b, []byte("\x00\x01\x00\x00")) || bytes.HasPrefix(b, []byte("OTTO")) ||
			bytes.HasPrefix(b, []byte("true"))
	default:
		return false
	}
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
