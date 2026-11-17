package rules

import "github.com/MarselOtska/cerberus/internal/review"

// Tree reads files at one commit. Git-backed implementation lands in S5.
//
// File returns the file's content and true, or false when the commit has no
// such file. Content is Untrusted and may be binary: Go strings hold bytes.
type Tree interface {
	File(path review.Untrusted) (review.Untrusted, bool)
}

// MapTree is an in-memory Tree keyed by path, for tests and callers that
// already hold content.
type MapTree map[string]string

// File implements Tree.
func (t MapTree) File(path review.Untrusted) (review.Untrusted, bool) {
	content, ok := t[path.Raw()]
	if !ok {
		return review.NewUntrusted(""), false
	}

	return review.NewUntrusted(content), true
}

// fileAt is t.File with a nil t meaning no content is available.
func fileAt(t Tree, path review.Untrusted) (review.Untrusted, bool) {
	if t == nil {
		return review.NewUntrusted(""), false
	}

	return t.File(path)
}
