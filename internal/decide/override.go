package decide

import (
	"slices"
	"strings"
	"time"

	"github.com/MarselOtska/cerberus/internal/review"
)

// Review is one pull request review as the forge returned it: only the
// fields the override reads (ADR 0009).
type Review struct {
	ID          int64
	Login       string
	Bot         bool
	State       string
	CommitID    string
	SubmittedAt time.Time
	Association string
}

// Review states that decide a reviewer's standing. COMMENTED and PENDING
// leave it as it was; any other state is ignored.
const (
	StateApproved         = "APPROVED"
	StateChangesRequested = "CHANGES_REQUESTED"
	StateDismissed        = "DISMISSED"
)

// shortSHA is how much of the head commit the override marker names.
const shortSHA = 7

// Approvers are the lowercased logins whose latest deciding review approved
// head: not a bot, not the pull request's author, with a login of GitHub's
// shape and the association OWNER, MEMBER or COLLABORATOR. The latest review
// is the one submitted last, then the one with the higher ID. A later
// approval of an older commit does not count, and a later request for
// changes or a dismissal withdraws an approval. Sorted, without repeats. An
// author that is empty or not of a login's shape gives none: the self-review
// check cannot be made, so no approval counts (fail closed).
func Approvers(reviews []Review, head, author string) []string {
	if !ValidLogin(author) {
		return nil
	}

	latest := map[string]Review{}

	for _, r := range reviews {
		if !ValidLogin(r.Login) || !deciding(r.State) {
			continue
		}

		login := strings.ToLower(r.Login)
		if prev, ok := latest[login]; ok && !after(r, prev) {
			continue
		}

		latest[login] = r
	}

	var out []string

	for login, r := range latest {
		if r.State == StateApproved && r.CommitID == head && head != "" && !r.Bot &&
			trusted(r.Association) && login != strings.ToLower(author) {
			out = append(out, login)
		}
	}

	slices.Sort(out)

	return out
}

func deciding(state string) bool {
	return state == StateApproved || state == StateChangesRequested || state == StateDismissed
}

func after(r, prev Review) bool {
	if !r.SubmittedAt.Equal(prev.SubmittedAt) {
		return r.SubmittedAt.After(prev.SubmittedAt)
	}

	return r.ID > prev.ID
}

func trusted(association string) bool {
	return association == "OWNER" || association == "MEMBER" || association == "COLLABORATOR"
}

// maxLoginBytes is the longest GitHub login.
const maxLoginBytes = 39

// ValidLogin reports whether s has the shape of a GitHub login: 1 to 39
// ASCII letters, digits, hyphens and underscores, starting with a letter or
// digit. The underscore is for Enterprise Managed Users, whose logins end in
// "_" and the enterprise's short code.
func ValidLogin(s string) bool {
	if s == "" || len(s) > maxLoginBytes || s[0] == '-' || s[0] == '_' {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}

	return true
}

// modelPrefix opens the rule ID of a model finding (verify.RuleID), which
// only advises and is never overridden.
const modelPrefix = "model/"

// Overrides marks each finding a code owner of its path approved: a finding
// with a path, at or above failOn, below Critical and not a model finding,
// whose owners include an "@login" in approvers. owners is the base
// branch's CODEOWNERS lookup; it returns nil for a path with no owners and
// for a pull request pseudo-path. A team or an email owner never matches.
// The marked finding keeps its severity and gets a fixed sentence appended
// to its message; overridden[i] says whether findings[i] was marked.
func Overrides(
	findings []review.Finding, failOn review.Severity, owners func(review.Untrusted) []string,
	approvers []string, head string,
) (marked []review.Finding, overridden []bool) {
	marked = slices.Clone(findings)
	overridden = make([]bool, len(findings))

	if failOn == 0 || !known(failOn) || len(head) < shortSHA || owners == nil || len(approvers) == 0 {
		return marked, overridden
	}

	for i, f := range findings {
		if !overridable(f, failOn) {
			continue
		}

		if login, ok := approvedBy(owners(f.Path), approvers); ok {
			marked[i].Message = f.Message + " Approved by code owner @" + login + " at " + head[:shortSHA] + "."
			overridden[i] = true
		}
	}

	return marked, overridden
}

func overridable(f review.Finding, failOn review.Severity) bool {
	return f.Path.Len() > 0 && f.Severity >= failOn && f.Severity < review.SeverityCritical &&
		known(f.Severity) && !strings.HasPrefix(f.RuleID, modelPrefix)
}

// approvedBy is the first approver, in approvers' order, who is an "@login"
// owner. A team owner ("@org/team") and an email owner never match.
func approvedBy(owners, approvers []string) (string, bool) {
	for _, a := range approvers {
		for _, o := range owners {
			login, ok := strings.CutPrefix(o, "@")
			if ok && ValidLogin(login) && strings.EqualFold(login, a) {
				return a, true
			}
		}
	}

	return "", false
}

// WithOverrides is WithModel over the deterministic findings that were not
// overridden, raised to Advise when any deterministic finding was: an
// overridden finding is still shown, so the change is not a pass.
func WithOverrides(det []review.Finding, overridden []bool, model []review.Finding, failOn review.Severity) Outcome {
	counted := make([]review.Finding, 0, len(det))

	for i, f := range det {
		if i >= len(overridden) || !overridden[i] {
			counted = append(counted, f)
		}
	}

	out := WithModel(counted, model, failOn)
	if out == Pass && len(det) > 0 {
		return Advise
	}

	return out
}
