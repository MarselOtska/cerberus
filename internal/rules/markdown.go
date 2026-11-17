package rules

import (
	"bytes"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// maxAltRunes is a heuristic for alt text. Short alt text ("logo", "build
// status badge") is normal; longer has room for an instruction a reader of
// the rendered page never sees. Titles get no such allowance: they never
// render inline, so any title is flagged.
const maxAltRunes = 20

var (
	// refDefLine matches the start of a link reference definition.
	refDefLine = regexp.MustCompile(`^ {0,3}\[((?:[^\]\\]|\\.)+)\]:`)
	// htmlAttr matches the attributes whose values hide text.
	htmlAttr = regexp.MustCompile(`(?i)\s(title|alt|style)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	// hiddenAttr matches a tag with the boolean hidden attribute.
	hiddenAttr = regexp.MustCompile(`(?i)<[a-z][^>]*\shidden(?:\s*=|[\s/>]|$)`)
)

// isMarkdown: agent files with a markdown extension, and the PR body, which
// GitHub renders as markdown.
func isMarkdown(p string, kind classify.Kind) bool {
	if kind == classify.KindPRText {
		return p == changeset.PathBody
	}

	switch strings.ToLower(path.Ext(p)) {
	case ".md", ".mdc", ".markdown", ".mdx":
		return true
	default:
		return false
	}
}

// mdDoc is the lines parsed as one markdown source, and where each starts.
type mdDoc struct {
	lines  []textLine
	starts []int
	src    []byte
}

// scanMarkdown parses the lines as one markdown document and returns a hit for
// each construct that renders hidden. The lines are the whole new file when
// agt001 has it, and otherwise only the added lines, joined in order.
func scanMarkdown(lines []textLine) []hit {
	d := newDoc(lines)
	ctx := parser.NewContext()
	root := goldmark.DefaultParser().Parse(text.NewReader(d.src), parser.WithContext(ctx))

	var hits []hit

	_ = ast.Walk(root, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			hits = append(hits, d.nodeHits(n)...)
		}

		return ast.WalkContinue, nil
	})

	return append(hits, d.refDefHits(ctx)...)
}

func newDoc(lines []textLine) mdDoc {
	var b bytes.Buffer

	starts := make([]int, 0, len(lines))
	for _, l := range lines {
		starts = append(starts, b.Len())
		b.WriteString(l.Text.Raw())
		b.WriteByte('\n')
	}

	return mdDoc{lines: lines, starts: starts, src: b.Bytes()}
}

// lineAt returns the index of the line holding byte offset off.
func (d mdDoc) lineAt(off int) int {
	return max(sort.Search(len(d.starts), func(i int) bool { return d.starts[i] > off })-1, 0)
}

// hit cites lines first..last: Line is the first, Evidence the block from it.
func (d mdDoc) hit(c category, first, last int) hit {
	return hit{
		line: d.lines[first], last: d.lines[last].N, cat: c,
		evidence: blockEvidence(d.lines[first : last+1]),
		codes:    nil, more: false, count: 0,
	}
}

// maxEvidenceLines caps the lines of a markdown block a finding quotes: a
// thousand-line comment would bury the report.
const maxEvidenceLines = 20

func blockEvidence(lines []textLine) review.Untrusted {
	lines = lines[:min(len(lines), maxEvidenceLines)]

	texts := make([]string, 0, len(lines))
	for _, l := range lines {
		texts = append(texts, l.Text.Raw())
	}

	return review.NewUntrusted(strings.Join(texts, "\n"))
}

func (d mdDoc) nodeHits(n ast.Node) []hit {
	switch n := n.(type) {
	case *ast.HTMLBlock:
		segs := segments(n.Lines())
		if n.HasClosure() {
			segs = append(segs, n.ClosureLine)
		}

		return d.htmlHits(segs)
	case *ast.RawHTML:
		return d.htmlHits(segments(n.Segments))
	case *ast.Link:
		return d.inlineHits(n, n.Title, nil)
	case *ast.Image:
		return d.inlineHits(n, n.Title, inlineText(n, d.src))
	default:
		return nil
	}
}

func segments(s *text.Segments) []text.Segment {
	out := make([]text.Segment, 0, s.Len())
	for i := range s.Len() {
		out = append(out, s.At(i))
	}

	return out
}

// htmlHits flags raw HTML. Evidence is every line the HTML spans, so a
// multi-line comment is cited whole.
func (d mdDoc) htmlHits(segs []text.Segment) []hit {
	if len(segs) == 0 {
		return nil
	}

	var html bytes.Buffer
	for _, s := range segs {
		html.Write(s.Value(d.src))
	}

	first := d.lineAt(segs[0].Start)
	last := max(d.lineAt(segs[len(segs)-1].Stop-1), first)

	var hits []hit
	for _, c := range htmlCategories(html.Bytes()) {
		hits = append(hits, d.hit(c, first, last))
	}

	return hits
}

// inlineHits flags a link or image title, and alt text over maxAltRunes.
func (d mdDoc) inlineHits(n ast.Node, title, alt []byte) []hit {
	i := d.lineAt(offset(n))

	var hits []hit
	if len(title) > 0 {
		hits = append(hits, d.hit(catTitle, i, i))
	}

	if utf8.RuneCount(alt) > maxAltRunes {
		hits = append(hits, d.hit(catAlt, i, i))
	}

	return hits
}

// refDefHits flags link reference definitions, which render as nothing:
// "[//]: # (text)" is a common markdown comment, and a title hides text too.
// goldmark keeps definitions out of the tree and without positions, so the
// lines that start one are found here and looked up in the parse context.
func (d mdDoc) refDefHits(ctx parser.Context) []hit {
	var hits []hit

	for i, l := range d.lines {
		m := refDefLine.FindStringSubmatch(l.Text.Raw())
		if m == nil {
			continue
		}

		ref, ok := ctx.Reference(util.ToLinkReference([]byte(m[1])))
		if ok && (string(ref.Destination()) == "#" || len(ref.Title()) > 0) {
			hits = append(hits, d.hit(catRefDef, i, i))
		}
	}

	return hits
}

func htmlCategories(html []byte) []category {
	var cats []category

	if bytes.Contains(html, []byte("<!--")) {
		cats = append(cats, catComment)
	}

	if bytes.Contains(bytes.ToLower(html), []byte("<details")) {
		cats = append(cats, catDetails)
	}

	if hiddenAttr.Match(html) {
		cats = append(cats, catHiddenHTML)
	}

	return append(cats, attrCategories(html)...)
}

// attrCategories applies the title and alt rules to HTML attributes, and
// flags a style that hides the element.
func attrCategories(html []byte) []category {
	var cats []category

	for _, m := range htmlAttr.FindAllSubmatch(html, -1) {
		value := string(m[2]) + string(m[3]) + string(m[4])

		switch strings.ToLower(string(m[1])) {
		case "title":
			if value != "" {
				cats = append(cats, catTitle)
			}
		case "alt":
			if utf8.RuneCountInString(value) > maxAltRunes {
				cats = append(cats, catAlt)
			}
		case "style":
			if hiddenStyle(value) {
				cats = append(cats, catHiddenHTML)
			}
		}
	}

	return cats
}

// hiddenStyle reports whether a CSS declaration list hides its element:
// display:none, visibility:hidden, or a zero font-size or opacity.
func hiddenStyle(style string) bool {
	for decl := range strings.SplitSeq(strings.ToLower(style), ";") {
		decl = strings.TrimSuffix(strings.Join(strings.Fields(decl), ""), "!important")
		prop, val, _ := strings.Cut(decl, ":")

		switch prop {
		case "display":
			if val == "none" {
				return true
			}
		case "visibility":
			if val == "hidden" {
				return true
			}
		case "font-size", "opacity":
			if isZero(val) {
				return true
			}
		}
	}

	return false
}

// isZero reports whether a CSS number with an optional unit is zero.
func isZero(v string) bool {
	f, err := strconv.ParseFloat(strings.TrimRight(v, "abcdefghijklmnopqrstuvwxyz%"), 64)

	return err == nil && f == 0
}

// inlineText is the plain text of n's descendants, which for an image is its
// alt text.
func inlineText(n ast.Node, src []byte) []byte {
	var b bytes.Buffer

	_ = ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}

		switch c := c.(type) {
		case *ast.Text:
			b.Write(c.Segment.Value(src))
		case *ast.String:
			b.Write(c.Value)
		}

		return ast.WalkContinue, nil
	})

	return b.Bytes()
}

// offset is where n starts in the source. goldmark records it on blocks and
// links; for a node without one, the nearest ancestor's is used.
func offset(n ast.Node) int {
	for ; n != nil; n = n.Parent() {
		if p := n.Pos(); p >= 0 {
			return p
		}

		if n.Type() == ast.TypeBlock && n.Lines().Len() > 0 {
			return n.Lines().At(0).Start
		}
	}

	return 0
}
