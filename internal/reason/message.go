package reason

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
)

// nonceBytes is the size of the fence nonce: 128 bits, which no pull request
// can guess before the run draws it.
const nonceBytes = 16

// nonceTries bounds the redraws when the pull request happens to hold the
// nonce. A second collision of 128 random bits means the source is broken.
const nonceTries = 3

// ErrNonce means no nonce could be drawn that the pull request does not
// already contain.
var ErrNonce = errors.New("reason: could not draw a fence nonce")

// fence wraps every string from the pull request before the model reads it.
// The closing tag needs the nonce, so text inside cannot end the fence.
type fence struct {
	open, close string
}

func newFence(nonce string) fence {
	return fence{open: "<untrusted-" + nonce + ">", close: "</untrusted-" + nonce + ">"}
}

func (f fence) tag() string {
	return f.open[1 : len(f.open)-1]
}

// wrap is the only place in Reason where pull request text reaches its
// bytes on the way to the model (the Untrusted.Raw allowlist).
func (f fence) wrap(u review.Untrusted) string {
	return f.open + u.Raw() + f.close
}

// drawFence draws a nonce from rnd that no untrusted string in p contains.
func drawFence(rnd io.Reader, p pack.Pack) (fence, error) {
	buf := make([]byte, nonceBytes)

	for range nonceTries {
		if _, err := io.ReadFull(rnd, buf); err != nil {
			return fence{}, fmt.Errorf("%w: %w", ErrNonce, err)
		}

		nonce := hex.EncodeToString(buf)
		if !packContains(p, nonce) {
			return newFence(nonce), nil
		}
	}

	return fence{}, ErrNonce
}

// packContains reports whether any untrusted string in p holds s.
func packContains(p pack.Pack, s string) bool {
	texts := []review.Untrusted{p.Title, p.Body}
	texts = append(texts, p.Omitted...)

	for _, f := range p.Files {
		texts = append(texts, f.Path, f.Diff)
	}

	for _, f := range p.Findings {
		texts = append(texts, f.Path)
	}

	for _, t := range texts {
		if strings.Contains(t.Raw(), s) {
			return true
		}
	}

	return false
}

// The user message. Keys under "untrusted" hold fenced pull request text;
// everything else is Cerberus's own.
type (
	userMessage struct {
		Fence         string        `json:"fence"`
		BaseSHA       string        `json:"base_sha"`
		HeadSHA       string        `json:"head_sha"`
		Partial       bool          `json:"partial"`
		Omitted       []string      `json:"omitted_files"`
		PullRequest   userPR        `json:"pull_request"`
		Files         []userFile    `json:"files"`
		Deterministic []userFinding `json:"deterministic_findings"`
	}
	userPR struct {
		Untrusted userPRText `json:"untrusted"`
	}
	userPRText struct {
		Title string `json:"pr_title"`
		Body  string `json:"pr_body"`
	}
	userFile struct {
		Category  string       `json:"category"`
		Untrusted userFileText `json:"untrusted"`
	}
	userFileText struct {
		Path string `json:"path"`
		Diff string `json:"diff"`
	}
	userFinding struct {
		RuleID    string       `json:"rule_id"`
		Severity  string       `json:"severity"`
		Line      int          `json:"line"`
		Untrusted userPathText `json:"untrusted"`
	}
	userPathText struct {
		Path string `json:"path"`
	}
)

// userText renders p as the user message, every pull request string fenced.
// HTML is not escaped, so the model reads the fence tags as written.
func userText(p pack.Pack, f fence) (string, error) {
	m := userMessage{
		Fence: f.tag(), BaseSHA: p.BaseSHA, HeadSHA: p.HeadSHA, Partial: p.Partial,
		Omitted:       make([]string, 0, len(p.Omitted)),
		PullRequest:   userPR{Untrusted: userPRText{Title: f.wrap(p.Title), Body: f.wrap(p.Body)}},
		Files:         make([]userFile, 0, len(p.Files)),
		Deterministic: make([]userFinding, 0, len(p.Findings)),
	}

	for _, o := range p.Omitted {
		m.Omitted = append(m.Omitted, f.wrap(o))
	}

	for _, file := range p.Files {
		m.Files = append(m.Files, userFile{
			Category:  file.Category,
			Untrusted: userFileText{Path: f.wrap(file.Path), Diff: f.wrap(file.Diff)},
		})
	}

	for _, d := range p.Findings {
		m.Deterministic = append(m.Deterministic, userFinding{
			RuleID: d.RuleID, Severity: d.Severity, Line: d.Line,
			Untrusted: userPathText{Path: f.wrap(d.Path)},
		})
	}

	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(m); err != nil {
		return "", fmt.Errorf("reason: user message: %w", err)
	}

	return buf.String(), nil
}

// defaultRand is the nonce source in production.
func defaultRand() io.Reader {
	return rand.Reader
}
