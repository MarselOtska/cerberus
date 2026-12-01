// Package pack builds the context the model reads: the changed hunks, the
// pull request's title and body and a summary of the deterministic findings,
// with every secret gitleaks found masked, cut to a token budget. Analyze
// writes it as pack.json and Reason reads it back through Decode, so the job
// that holds the model key never sees the repository (ADR 0005).
//
// It is pure computation: no I/O, no clock, no randomness. The same input
// gives the same bytes.
package pack

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// Format is the version of pack.json. A reader refuses any other.
const Format = 1

const (
	// DefaultBudgetTokens bounds the user message the model reads. The pack
	// is cut to it, not to the model's context window, so a large pull
	// request costs a known amount.
	DefaultBudgetTokens = 80000

	// MaxTitle caps the pull request title, in bytes. GitHub allows 256
	// characters.
	MaxTitle = 512

	// MaxBody caps the pull request body, in bytes. GitHub allows 65536
	// characters; the model needs the description, not a pasted log.
	MaxBody = 16 << 10

	// FenceOverhead is what Reason adds around each untrusted string: an
	// opening and a closing <untrusted-NONCE> tag with a 32-digit nonce, 89
	// bytes, rounded up. A test in internal/reason holds it to that.
	FenceOverhead = 96

	// maxFindings caps the summary of deterministic findings. The model needs
	// to know what was already found, not every repeat of it.
	maxFindings = 200

	// envelope is the bytes of the message the budget sets aside for the JSON
	// keys, the SHAs, the model name and the counts.
	envelope = 2048

	// The bytes a file and a finding cost beyond their strings: keys,
	// punctuation, the category and the line.
	fileOverhead    = 96
	findingOverhead = 96
)

// Input is everything the pack is built from.
type Input struct {
	Diff changeset.Diff
	// Title and Body are the pull request's; empty for a local scan.
	Title, Body review.Untrusted
	// Findings are the deterministic findings, already decided on.
	Findings []review.Finding
	// Secrets are every secret gitleaks found. Each is masked wherever it
	// appears in the pack.
	Secrets []review.Untrusted
	// Withheld are the paths no secret scan read. Their content stays out of
	// the pack, as it stays out of the trace.
	Withheld         []review.Untrusted
	BaseSHA, HeadSHA string
	Model            string
	// Provider and BaseURL are where Reason sends the pack: empty for
	// Anthropic, or ProviderOpenAI and its base URL, from the base branch's
	// config (ADR 0010).
	Provider, BaseURL string
	// BudgetTokens is the token budget; zero means DefaultBudgetTokens.
	BudgetTokens int
}

// Pack is the model's context. Every string from the pull request stays
// Untrusted.
type Pack struct {
	Format           int
	BaseSHA, HeadSHA string
	Model            string
	// Provider is empty for Anthropic, or ProviderOpenAI; BaseURL is set
	// only with ProviderOpenAI. Decode holds them to ValidEndpoint.
	Provider, BaseURL string
	// Partial is true when anything was cut or left out: a capped title or
	// body, an omitted file or a truncated findings summary.
	Partial bool
	// Omitted are the paths of the changed files left out, by priority.
	Omitted     []review.Untrusted
	Title, Body review.Untrusted
	Files       []File
	Findings    []Finding
}

// File is one changed file, whole: its hunks with their own context lines.
type File struct {
	Path review.Untrusted
	// Category is the classify kind of the path.
	Category string
	Diff     review.Untrusted
}

// Finding is the summary of one deterministic finding: where, what and how
// bad, not its evidence.
type Finding struct {
	RuleID   string
	Severity string
	Path     review.Untrusted
	Line     int
}

// EstimateTokens is the token estimate for s: one token per three ASCII
// bytes, and one per byte from 0x80 up, rounded up. Code and JSON run near
// three bytes a token, so ASCII errs high; CJK, emoji and other non-ASCII text
// can run near a token per byte, so each such byte counts as one, and a pull
// request in it cannot cost two or three times the budget.
func EstimateTokens(s string) int {
	return (units(s) + 2) / 3
}

// units is the cost of s in thirds of a token, the unit the builder spends:
// one per ASCII byte, three per byte from 0x80 up.
func units(s string) int {
	n := len(s)

	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			n += 2
		}
	}

	return n
}

// Build makes the pack. Every secret is masked before anything is cut, so a
// cut cannot leave the start of a secret behind.
func Build(in Input) Pack {
	tokens := in.BudgetTokens
	if tokens <= 0 {
		tokens = DefaultBudgetTokens
	}

	b := builder{left: tokens*3 - envelope, secrets: in.Secrets}

	p := Pack{
		Format: Format, BaseSHA: in.BaseSHA, HeadSHA: in.HeadSHA, Model: in.Model,
		Provider: in.Provider, BaseURL: in.BaseURL, Partial: false, Omitted: []review.Untrusted{}, Files: []File{}, Findings: []Finding{},
	}

	p.Title, p.Partial = b.text(in.Title, MaxTitle)

	var cut bool

	p.Body, cut = b.text(in.Body, MaxBody)
	p.Partial = p.Partial || cut

	p.Findings, cut = b.findings(in.Findings)
	p.Partial = p.Partial || cut

	p.Files, p.Omitted, cut = b.files(in.Diff, in.Withheld)
	p.Partial = p.Partial || cut

	return p
}

// builder spends the budget, in thirds of a token (units).
type builder struct {
	left    int
	secrets []review.Untrusted
}

// take spends n units if they are left.
func (b *builder) take(n int) bool {
	if n > b.left {
		return false
	}

	b.left -= n

	return true
}

func (b *builder) mask(u review.Untrusted) review.Untrusted {
	return u.Mask(b.secrets)
}

// text masks u and cuts it to limit bytes on a rune boundary. The title and
// the body always go in: the budget is far above their caps.
func (b *builder) text(u review.Untrusted, limit int) (review.Untrusted, bool) {
	s := b.mask(u).Raw()
	cut := false

	if len(s) > limit {
		s, cut = cutUTF8(s, limit), true
	}

	b.left -= encodedCost(s) + FenceOverhead

	return review.NewUntrusted(s), cut
}

// cutUTF8 cuts s to at most n bytes without splitting a rune.
func cutUTF8(s string, n int) string {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}

	return s[:n]
}

// findings summarises the findings, most severe first, as many as the cap and
// the budget allow.
func (b *builder) findings(in []review.Finding) ([]Finding, bool) {
	sorted := slices.Clone(in)
	slices.SortStableFunc(sorted, func(x, y review.Finding) int {
		return cmp.Or(
			cmp.Compare(y.Severity, x.Severity),
			strings.Compare(x.Path.Raw(), y.Path.Raw()),
			cmp.Compare(x.Line, y.Line),
			strings.Compare(x.RuleID, y.RuleID),
		)
	})

	out := make([]Finding, 0, min(len(sorted), maxFindings))

	for i, f := range sorted {
		path := b.mask(f.Path)
		if i == maxFindings || !b.take(len(f.RuleID)+encodedCost(path.Raw())+FenceOverhead+findingOverhead) {
			return out, true
		}

		out = append(out, Finding{RuleID: f.RuleID, Severity: f.Severity.String(), Path: path, Line: f.Line})
	}

	return out, false
}

// candidate is a changed file with its rendered, masked diff.
type candidate struct {
	path     review.Untrusted
	sortKey  string
	kind     classify.Kind
	diff     string
	withheld bool
}

// files takes whole files in priority order while they fit. A file that does
// not fit, or that no secret scan read, goes into the omitted list, which the
// budget pays for too.
func (b *builder) files(diff changeset.Diff, withheld []review.Untrusted) ([]File, []review.Untrusted, bool) {
	held := make(map[string]bool, len(withheld))
	for _, w := range withheld {
		held[w.Raw()] = true
	}

	cands := make([]candidate, 0, len(diff.Files))

	for _, f := range diff.Files {
		raw := f.Path()
		c := candidate{path: b.mask(raw), sortKey: raw.Raw(), kind: classify.Of(raw), diff: "", withheld: held[raw.Raw()]}

		if f.Status == changeset.StatusRenamed && held[f.OldPath.Raw()] {
			c.withheld = true
		}

		if !c.withheld {
			c.diff = b.mask(review.NewUntrusted(render(f))).Raw()
		}

		cands = append(cands, c)
	}

	slices.SortStableFunc(cands, func(x, y candidate) int {
		return cmp.Or(cmp.Compare(rank(x.kind), rank(y.kind)), strings.Compare(x.sortKey, y.sortKey))
	})

	files := make([]File, 0, len(cands))
	omitted := make([]review.Untrusted, 0)
	cut := false

	for _, c := range cands {
		pathCost := encodedCost(c.path.Raw()) + FenceOverhead

		if !c.withheld && b.take(pathCost+encodedCost(c.diff)+FenceOverhead+fileOverhead) {
			files = append(files, File{Path: c.path, Category: string(c.kind), Diff: review.NewUntrusted(c.diff)})

			continue
		}

		// A path that does not fit even in the list is dropped; the pack is
		// partial either way.
		if b.take(pathCost) {
			omitted = append(omitted, c.path)
		}

		cut = true
	}

	return files, omitted, cut
}

// rank orders the kinds: what an agent obeys first, then what runs in CI, then
// what pulls in code, then the rest.
func rank(k classify.Kind) int {
	switch k {
	case classify.KindAgentInstructions:
		return 0
	case classify.KindWorkflow:
		return 1
	case classify.KindMCPConfig, classify.KindManifest:
		return 2
	case classify.KindOther, classify.KindPRText:
		return 3
	default:
		return 3
	}
}

// render writes a file's hunks as unified diff text: each hunk header, then
// its lines with their prefixes. The file headers are left out; the path is
// beside the diff.
func render(f changeset.File) string {
	if f.Binary {
		return "Binary files differ\n"
	}

	var s strings.Builder

	for _, h := range f.Hunks {
		s.WriteString("@@ -" + strconv.Itoa(h.OldStart) + "," + strconv.Itoa(h.OldLines) +
			" +" + strconv.Itoa(h.NewStart) + "," + strconv.Itoa(h.NewLines) + " @@")

		if sec := h.Section.Raw(); sec != "" {
			s.WriteString(" " + sec)
		}

		s.WriteString("\n")

		for _, l := range h.Lines {
			s.WriteString(string(l.Kind) + l.Text.Raw() + "\n")

			if l.NoNewline {
				s.WriteString("\\ No newline at end of file\n")
			}
		}
	}

	return s.String()
}

// encodedCost is the cost in units of s as a JSON string without its quotes,
// which is what the model is sent: a control character costs six bytes, not
// one, and a byte from 0x80 up costs three units.
func encodedCost(s string) int {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(s); err != nil {
		return len(s) * 6
	}

	// The quotes and Encode's newline.
	return units(buf.String()) - 3
}

// The wire types of pack.json. The content travels as plain fields; Decode
// wraps each one in Untrusted again.
type wirePack struct {
	Format  *int   `json:"format"`
	BaseSHA string `json:"base_sha"`
	HeadSHA string `json:"head_sha"`
	Model   string `json:"model"`
	// Absent for Anthropic, so an Anthropic pack is the bytes it always was.
	Provider string        `json:"provider,omitempty"`
	BaseURL  string        `json:"base_url,omitempty"`
	Partial  bool          `json:"partial"`
	Omitted  []string      `json:"omitted_files"`
	PR       *wirePR       `json:"pr"`
	Files    []wireFile    `json:"files"`
	Findings []wireFinding `json:"findings"`
}

type wirePR struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type wireFile struct {
	Path     string `json:"path"`
	Category string `json:"category"`
	Diff     string `json:"diff"`
}

type wireFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
}

// Encode writes pack.json. This is the one place the pack's content leaves
// Untrusted, and only into the file Reason reads through Decode; the secrets
// in it were masked by Build (the Untrusted.Raw allowlist in .golangci.yml).
func (p Pack) Encode() ([]byte, error) {
	format := p.Format
	w := wirePack{
		Format: &format, BaseSHA: p.BaseSHA, HeadSHA: p.HeadSHA, Model: p.Model,
		Provider: p.Provider, BaseURL: p.BaseURL, Partial: p.Partial,
		Omitted:  make([]string, 0, len(p.Omitted)),
		PR:       &wirePR{Title: p.Title.Raw(), Body: p.Body.Raw()},
		Files:    make([]wireFile, 0, len(p.Files)),
		Findings: make([]wireFinding, 0, len(p.Findings)),
	}

	for _, o := range p.Omitted {
		w.Omitted = append(w.Omitted, o.Raw())
	}

	for _, f := range p.Files {
		w.Files = append(w.Files, wireFile{Path: f.Path.Raw(), Category: f.Category, Diff: f.Diff.Raw()})
	}

	for _, f := range p.Findings {
		w.Findings = append(w.Findings, wireFinding{RuleID: f.RuleID, Severity: f.Severity, Path: f.Path.Raw(), Line: f.Line})
	}

	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(w); err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}

	return buf.Bytes(), nil
}

// HasFile reports whether the pack holds the content of the file at path.
// A model finding must name one of these.
func (p Pack) HasFile(path string) bool {
	for _, f := range p.Files {
		if f.Path.Raw() == path {
			return true
		}
	}

	return false
}
