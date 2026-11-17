package rules

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/imagetext"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT003ID is the rule ID of AGT-003, content the reviewer cannot read in the
// diff.
const AGT003ID = "AGT-003"

// maxMetaEvidence bounds the metadata text a finding quotes.
const maxMetaEvidence = 512

// htmlMedia is an HTML tag that embeds content. Its target need not end in a
// media extension to be fetched and shown.
var htmlMedia = regexp.MustCompile(`(?i)<(?:img|video|audio|source|object|embed|iframe|picture)\b`)

// mediaExts are extensions of files a reviewer reads as a picture, a sound or
// opaque bytes, if at all, while an agent may decode the text in them.
func mediaExts() []string {
	return []string{
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico", ".tif", ".tiff", ".heic", ".avif",
		".mp3", ".wav", ".ogg", ".mp4", ".mov", ".webm",
		".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
		".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".jar", ".class", ".pyc",
		".pdf", ".docx", ".xlsx", ".pptx",
	}
}

// agt003 flags added agent-instruction lines that point the agent at content
// the diff does not show. A reference to an image, media or binary file is
// High: the instructions it carries stay out of review. A remote URL is Medium:
// its content can change after review, but links to documentation are common.
// A line gets one finding, the higher one.
func agt003(p review.Untrusted, kind classify.Kind, lines []textLine) []review.Finding {
	if kind != classify.KindAgentInstructions {
		return nil
	}

	var out []review.Finding

	remote := remoteTokens()

	for _, l := range lines {
		media, url := references(strings.ToLower(l.Text.Raw()), remote)

		var (
			sev review.Severity
			msg string
		)

		switch {
		case media:
			sev, msg = review.SeverityHigh, "Agent configuration references binary or media content"
		case url:
			sev, msg = review.SeverityMedium, "Agent configuration references remote content"
		default:
			continue
		}

		out = append(out, review.Finding{
			RuleID:    AGT003ID,
			Severity:  sev,
			Path:      p,
			Line:      l.N,
			Message:   msg,
			Evidence:  l.Text,
			Reviewers: nil,
		})
	}

	return out
}

func remoteTokens() []token {
	return slices.DeleteFunc(tokens(), func(t token) bool { return t.sig != sigRemote })
}

// references reports whether a lower-cased line names media or a remote URL.
// Tokens break at characters that cannot be in a path or URL, and at "?" and
// "#", so "a.png?raw=1" still ends in ".png".
func references(lower string, remote []token) (bool, bool) {
	media, url := markdownImage(lower) || htmlMedia.MatchString(lower), false

	for _, tok := range refTokens(lower) {
		switch {
		case mediaPath(tok):
			media = true
		case slices.ContainsFunc(remote, func(t token) bool { return containsToken(tok, t) }):
			url = true
		}
	}

	return media, url
}

// markdownImage reports whether s holds a "![" that no backslash escapes. The
// rest of the syntax is not checked: a shortcut reference "![logo]", nested
// brackets, and alt text that goes on to the next line all render an image.
func markdownImage(s string) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], "![")
		if i < 0 {
			return false
		}

		i += from

		// An even run of backslashes escapes itself, not the "!".
		slashes := 0
		for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
			slashes++
		}

		if slashes%2 == 0 {
			return true
		}

		from = i + 2
	}
}

// refTokens splits a line into the paths and URLs it may hold.
func refTokens(lower string) []string {
	toks := strings.FieldsFunc(lower, func(r rune) bool { return !isRefRune(r) })
	for i, tok := range toks {
		toks[i] = strings.TrimRight(tok, ".:")
	}

	return toks
}

func isRefRune(r rune) bool {
	return isWordRune(r) || strings.ContainsRune(`._~/\:%+@-`, r)
}

// mediaPath reports whether tok ends in a media extension after a file name:
// ".png" alone, as in "the .png files", names no file.
func mediaPath(tok string) bool {
	base := path.Base(strings.ReplaceAll(tok, `\`, "/"))
	ext := path.Ext(base)

	return ext != base && slices.Contains(mediaExts(), ext)
}

// benignKeys are metadata keys image tools write on their own. Their short
// values (a program name, a timestamp) are noise in a finding; a long one is
// still reported.
func benignKeys() []string {
	return []string{
		"Software", "Creation Time", "date:create", "date:modify", "date:timestamp",
		"Make", "Model", "DateTime", "DateTimeOriginal", "DateTimeDigitized",
	}
}

const maxBenignValue = 64

// imageMetadata flags a PNG or JPEG in Head whose metadata holds text. An
// agent that opens the image reads that text as readily as the pixels, and no
// diff shows it. It is High when the image sits among agent instructions or an
// added agent-instruction line names it, else Medium.
func imageMetadata(f changeset.File, head Tree, agent []textLine) []review.Finding {
	if f.Status == changeset.StatusDeleted {
		return nil
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	entries, err := imagetext.Extract([]byte(content.Raw()))
	if errors.Is(err, imagetext.ErrTooLarge) {
		// Padding an image past the limit must not be a way around the scan.
		return []review.Finding{metaFinding(f, review.SeverityMedium,
			"Image too large to scan for hidden text metadata", review.NewUntrusted(""))}
	}

	var out []review.Finding
	if found, ok := hiddenMetadata(f, entries, agent); ok {
		out = append(out, found)
	}

	if errors.Is(err, imagetext.ErrTruncated) {
		// The unread part may be where the text is: a limit hit or bytes after
		// the end of the image must not read as an image without text.
		out = append(out, metaFinding(f, review.SeverityMedium,
			"Image could not be fully scanned for hidden text metadata", review.NewUntrusted("")))
	}

	return out
}

// hiddenMetadata is the finding for the entries that are not benign, if any.
func hiddenMetadata(f changeset.File, entries []imagetext.Entry, agent []textLine) (review.Finding, bool) {
	uses := make(map[string]int, len(entries))
	for _, e := range entries {
		uses[e.Key.Raw()]++
	}

	var (
		kinds    []string
		evidence review.Untrusted
	)

	for _, e := range entries {
		if benign(e, uses[e.Key.Raw()]) {
			continue
		}

		if len(kinds) == 0 {
			evidence = review.NewUntrusted(clip(e.Value.Raw(), maxMetaEvidence))
		}

		if !slices.Contains(kinds, e.Kind) {
			kinds = append(kinds, e.Kind)
		}
	}

	if len(kinds) == 0 {
		var none review.Finding

		return none, false
	}

	sev, why := review.SeverityMedium, ""

	switch {
	case classify.Of(f.NewPath) == classify.KindAgentInstructions:
		sev, why = review.SeverityHigh, "; the image is in an agent directory"
	case namedBy(f.NewPath, agent):
		sev, why = review.SeverityHigh, "; an agent instruction file references it"
	}

	return metaFinding(f, sev,
		"Image carries hidden text metadata ("+strings.Join(kinds, ", ")+")"+why, evidence), true
}

func metaFinding(f changeset.File, sev review.Severity, msg string, evidence review.Untrusted) review.Finding {
	return review.Finding{
		RuleID:    AGT003ID,
		Severity:  sev,
		Path:      f.Path(),
		Line:      0,
		Message:   msg,
		Evidence:  evidence,
		Reviewers: nil,
	}
}

// benign: an entry with no visible text, or a short value under a key tools
// write themselves, once. A value that reached the length limit was cut, so
// what it looks like says nothing about the rest; a benign key used more than
// once can split a payload into short pieces. uses counts e's key in the image.
func benign(e imagetext.Entry, uses int) bool {
	if e.Value.Len() >= imagetext.MaxValue {
		return false
	}

	v := strings.TrimSpace(e.Value.Raw())

	return v == "" || (uses == 1 && len(v) <= maxBenignValue && slices.Contains(benignKeys(), e.Key.Raw()))
}

// namedBy reports whether an agent line has a path whose file name is the
// image's. The match ignores case and directories, so it errs toward High,
// but compares whole names: "data.png" does not name "a.png".
func namedBy(p review.Untrusted, agent []textLine) bool {
	base := strings.ToLower(path.Base(p.Raw()))

	return slices.ContainsFunc(agent, func(l textLine) bool {
		return slices.ContainsFunc(refTokens(strings.ToLower(l.Text.Raw())), func(tok string) bool {
			return path.Base(strings.ReplaceAll(tok, `\`, "/")) == base
		})
	})
}

// clip cuts s to at most n bytes without splitting a UTF-8 sequence.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}

	cut := n
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(s[cut]); i++ {
		cut--
	}

	return s[:cut]
}
