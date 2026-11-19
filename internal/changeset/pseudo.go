package changeset

import (
	"errors"
	"fmt"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

// PR text that is not a file gets a pseudo-path, so rules scan it and findings
// cite it the same way as file content. A file path cannot collide with one:
// the diff parser collapses "//" in names, so no file path contains it.
const (
	PseudoPrefix = "pr://"
	PathTitle    = PseudoPrefix + "title"
	PathBody     = PseudoPrefix + "body"
	PathHeadRef  = PseudoPrefix + "head-ref"
	// PathCommitPrefix is followed by the commit's full hex object ID.
	PathCommitPrefix = PseudoPrefix + "commits/"
)

// IsPseudo reports whether path names PR text rather than a file.
func IsPseudo(path string) bool {
	return strings.HasPrefix(path, PseudoPrefix)
}

// Commit is one commit of the pull request.
type Commit struct {
	// SHA is the full object ID, 40 hex digits for SHA-1 or 64 for SHA-256.
	SHA     string
	Message review.Untrusted
}

// Meta is the pull request text that sits outside the diff.
type Meta struct {
	Title   review.Untrusted
	Body    review.Untrusted
	HeadRef review.Untrusted
	Commits []Commit
}

// Text is one pseudo-file.
type Text struct {
	Path    string
	Content review.Untrusted
}

// ErrBadSHA is returned for a commit ID that is not a full hex object ID. The
// ID becomes part of a path, so it is checked rather than trusted.
var ErrBadSHA = errors.New("changeset: commit SHA is not a full hex object ID")

// Texts returns the non-empty PR text as pseudo-files: title, body, head ref,
// then commits in order.
func (m Meta) Texts() ([]Text, error) {
	texts := make([]Text, 0, 3+len(m.Commits))

	for _, t := range []Text{
		{Path: PathTitle, Content: m.Title},
		{Path: PathBody, Content: m.Body},
		{Path: PathHeadRef, Content: m.HeadRef},
	} {
		if t.Content.Len() > 0 {
			texts = append(texts, t)
		}
	}

	for i, c := range m.Commits {
		if !validSHA(c.SHA) {
			return nil, fmt.Errorf("commit %d: %w", i, ErrBadSHA)
		}

		if c.Message.Len() > 0 {
			texts = append(texts, Text{Path: PathCommitPrefix + c.SHA, Content: c.Message})
		}
	}

	return texts, nil
}

func validSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}

	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}

	return true
}

// ValidPseudo reports whether path is a pseudo-path Texts can produce. A path
// read back from a trace is checked with it rather than trusted.
func ValidPseudo(path string) bool {
	switch path {
	case PathTitle, PathBody, PathHeadRef:
		return true
	}

	sha, ok := strings.CutPrefix(path, PathCommitPrefix)

	return ok && validSHA(sha)
}
