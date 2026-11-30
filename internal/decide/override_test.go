package decide_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	head  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	stale = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func at(minutes int) time.Time {
	return time.Date(2026, 1, 1, 0, minutes, 0, 0, time.UTC)
}

func approval(id int64, login string, minute int) decide.Review {
	return decide.Review{
		ID: id, Login: login, Bot: false, State: decide.StateApproved, CommitID: head,
		SubmittedAt: at(minute), Association: "MEMBER",
	}
}

func with(r decide.Review, edit func(*decide.Review)) decide.Review {
	edit(&r)

	return r
}

func TestApprovers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		reviews []decide.Review
		author  string
		want    []string
	}{
		{name: "none", reviews: nil, author: "a", want: nil},
		{name: "approved", reviews: []decide.Review{approval(1, "Alice", 0)}, author: "bob", want: []string{"alice"}},
		{
			name: "latest review wins",
			reviews: []decide.Review{
				approval(1, "alice", 0),
				with(approval(2, "alice", 1), func(r *decide.Review) { r.State = decide.StateChangesRequested }),
			},
			author: "bob", want: nil,
		},
		{
			name: "approval after changes requested",
			reviews: []decide.Review{
				with(approval(1, "alice", 0), func(r *decide.Review) { r.State = decide.StateChangesRequested }),
				approval(2, "alice", 1),
			},
			author: "bob", want: []string{"alice"},
		},
		{
			name: "order by time, not by position",
			reviews: []decide.Review{
				approval(2, "alice", 1),
				with(approval(1, "alice", 0), func(r *decide.Review) { r.State = decide.StateDismissed }),
			},
			author: "bob", want: []string{"alice"},
		},
		{
			name: "same time, higher ID wins",
			reviews: []decide.Review{
				with(approval(2, "alice", 0), func(r *decide.Review) { r.State = decide.StateDismissed }),
				approval(1, "alice", 0),
			},
			author: "bob", want: nil,
		},
		{
			name: "same time, higher ID approves",
			reviews: []decide.Review{
				approval(3, "alice", 0),
				with(approval(1, "alice", 0), func(r *decide.Review) { r.State = decide.StateDismissed }),
			},
			author: "bob", want: []string{"alice"},
		},
		{
			// The same review listed twice: the first copy stands.
			name: "same time and ID",
			reviews: []decide.Review{
				approval(1, "alice", 0),
				with(approval(1, "alice", 0), func(r *decide.Review) { r.State = decide.StateDismissed }),
			},
			author: "bob", want: []string{"alice"},
		},
		{
			name: "dismissed",
			reviews: []decide.Review{
				approval(1, "alice", 0),
				with(approval(2, "alice", 1), func(r *decide.Review) { r.State = decide.StateDismissed }),
			},
			author: "bob", want: nil,
		},
		{
			name: "a later comment keeps the approval",
			reviews: []decide.Review{
				approval(1, "alice", 0),
				with(approval(2, "alice", 1), func(r *decide.Review) { r.State = "COMMENTED" }),
				with(approval(3, "alice", 2), func(r *decide.Review) { r.State = "PENDING" }),
				with(approval(4, "alice", 3), func(r *decide.Review) { r.State = "SOMETHING_NEW" }),
			},
			author: "bob", want: []string{"alice"},
		},
		{
			name:    "stale commit",
			reviews: []decide.Review{with(approval(1, "alice", 0), func(r *decide.Review) { r.CommitID = stale })},
			author:  "bob", want: nil,
		},
		{
			name:    "bot",
			reviews: []decide.Review{with(approval(1, "alice", 0), func(r *decide.Review) { r.Bot = true })},
			author:  "bob", want: nil,
		},
		{
			name:    "contributor",
			reviews: []decide.Review{with(approval(1, "alice", 0), func(r *decide.Review) { r.Association = "CONTRIBUTOR" })},
			author:  "bob", want: nil,
		},
		{
			name:    "owner",
			reviews: []decide.Review{with(approval(1, "alice", 0), func(r *decide.Review) { r.Association = "OWNER" })},
			author:  "bob", want: []string{"alice"},
		},
		{
			name:    "collaborator",
			reviews: []decide.Review{with(approval(1, "alice", 0), func(r *decide.Review) { r.Association = "COLLABORATOR" })},
			author:  "bob", want: []string{"alice"},
		},
		{name: "author self-review", reviews: []decide.Review{approval(1, "Alice", 0)}, author: "aLICE", want: nil},
		{name: "bad login", reviews: []decide.Review{approval(1, "al ice", 0)}, author: "bob", want: nil},
		{name: "empty author", reviews: []decide.Review{approval(1, "alice", 0)}, author: "", want: nil},
		{name: "author not a login", reviews: []decide.Review{approval(1, "alice", 0)}, author: "b b", want: nil},
		{name: "managed user", reviews: []decide.Review{approval(1, "alice_corp", 0)}, author: "bob_corp", want: []string{"alice_corp"}},
		{
			name:    "sorted, one per login",
			reviews: []decide.Review{approval(1, "zed", 0), approval(2, "Amy", 0), approval(3, "amy", 1)},
			author:  "bob", want: []string{"amy", "zed"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, decide.Approvers(tc.reviews, head, tc.author)); diff != "" {
				t.Errorf("Approvers() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestApproversEmptyHead(t *testing.T) {
	t.Parallel()

	r := with(approval(1, "alice", 0), func(r *decide.Review) { r.CommitID = "" })
	if got := decide.Approvers([]decide.Review{r}, "", "bob"); got != nil {
		t.Errorf("Approvers() with no head = %v, want none", got)
	}
}

func TestValidLogin(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want bool
	}{
		{"a", true},
		{"A-9", true},
		{"zZ09", true},
		{strings.Repeat("a", 39), true},
		{strings.Repeat("a", 40), false},
		{"", false},
		{"-a", false},
		{"a_b", true},
		{"mona_octo", true},
		{"_a", false},
		{"a/b", false},
		{"a@b", false},
		{"a b", false},
		{"`", false},
		{"{", false},
		{"[", false},
		{"@", false},
		{"/", false},
		{":", false},
		{"é", false},
	}

	for _, tc := range tests {
		if got := decide.ValidLogin(tc.in); got != tc.want {
			t.Errorf("ValidLogin(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func finding(rule string, sev review.Severity, path string) review.Finding {
	return review.Finding{
		RuleID: rule, Severity: sev, Path: review.NewUntrusted(path), Line: 1, Message: "Changed.",
		Evidence: review.NewUntrusted(""), Reviewers: nil,
	}
}

func TestOverrides(t *testing.T) {
	t.Parallel()

	owners := func(p review.Untrusted) []string {
		// The empty path has an owner here, so only Overrides' own check
		// keeps a finding with no path from being overridden.
		if p.Raw() == "AGENTS.md" || p.Raw() == "" {
			return []string{"@org/team", "Alice@example.com", "@Alice"}
		}

		return []string{"@org/team", "alice@example.com"}
	}

	high := finding("AGT-002", review.SeverityHigh, "AGENTS.md")
	marked := high
	marked.Message = "Changed. Approved by code owner @alice at aaaaaaa."

	tests := []struct {
		name      string
		findings  []review.Finding
		failOn    review.Severity
		approvers []string
		head      string
		want      []review.Finding
		over      []bool
	}{
		{
			name: "owner approved", findings: []review.Finding{high}, failOn: review.SeverityHigh,
			approvers: []string{"alice"}, head: head, want: []review.Finding{marked}, over: []bool{true},
		},
		{
			name: "not an owner", findings: []review.Finding{high}, failOn: review.SeverityHigh,
			approvers: []string{"bob"}, head: head, want: []review.Finding{high}, over: []bool{false},
		},
		{
			// Only a team and an email own this path.
			name: "team and email owners", findings: []review.Finding{finding("AGT-002", review.SeverityHigh, "x.md")},
			failOn: review.SeverityHigh, approvers: []string{"org", "team", "alice"}, head: head,
			want: []review.Finding{finding("AGT-002", review.SeverityHigh, "x.md")}, over: []bool{false},
		},
		{
			name: "critical", findings: []review.Finding{finding("AGT-002", review.SeverityCritical, "AGENTS.md")},
			failOn: review.SeverityHigh, approvers: []string{"alice"}, head: head,
			want: []review.Finding{finding("AGT-002", review.SeverityCritical, "AGENTS.md")}, over: []bool{false},
		},
		{
			name: "unknown severity", findings: []review.Finding{finding("AGT-002", 9, "AGENTS.md")},
			failOn: review.SeverityHigh, approvers: []string{"alice"}, head: head,
			want: []review.Finding{finding("AGT-002", 9, "AGENTS.md")}, over: []bool{false},
		},
		{
			name: "below fail_on", findings: []review.Finding{finding("AGT-002", review.SeverityMedium, "AGENTS.md")},
			failOn: review.SeverityHigh, approvers: []string{"alice"}, head: head,
			want: []review.Finding{finding("AGT-002", review.SeverityMedium, "AGENTS.md")}, over: []bool{false},
		},
		{
			name: "model", findings: []review.Finding{finding("model/x", review.SeverityHigh, "AGENTS.md")},
			failOn: review.SeverityHigh, approvers: []string{"alice"}, head: head,
			want: []review.Finding{finding("model/x", review.SeverityHigh, "AGENTS.md")}, over: []bool{false},
		},
		{
			name: "no path", findings: []review.Finding{finding("AGT-002", review.SeverityHigh, "")},
			failOn: review.SeverityHigh, approvers: []string{"alice"}, head: head,
			want: []review.Finding{finding("AGT-002", review.SeverityHigh, "")}, over: []bool{false},
		},
		{
			name: "advise mode", findings: []review.Finding{high}, failOn: 0,
			approvers: []string{"alice"}, head: head, want: []review.Finding{high}, over: []bool{false},
		},
		{
			name: "unknown fail_on", findings: []review.Finding{high}, failOn: 9,
			approvers: []string{"alice"}, head: head, want: []review.Finding{high}, over: []bool{false},
		},
		{
			name: "short head", findings: []review.Finding{high}, failOn: review.SeverityHigh,
			approvers: []string{"alice"}, head: "aaaaaa", want: []review.Finding{high}, over: []bool{false},
		},
		{
			name: "seven-digit head", findings: []review.Finding{high}, failOn: review.SeverityHigh,
			approvers: []string{"alice"}, head: "aaaaaaa", want: []review.Finding{marked}, over: []bool{true},
		},
		{
			name: "no approvers", findings: []review.Finding{high}, failOn: review.SeverityHigh,
			approvers: nil, head: head, want: []review.Finding{high}, over: []bool{false},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, over := decide.Overrides(tc.findings, tc.failOn, owners, tc.approvers, tc.head)
			if diff := cmp.Diff(tc.want, got, cmp.Comparer(sameUntrusted)); diff != "" {
				t.Errorf("Overrides() findings mismatch (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.over, over); diff != "" {
				t.Errorf("Overrides() overridden mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestOverridesNilOwners(t *testing.T) {
	t.Parallel()

	f := []review.Finding{finding("AGT-002", review.SeverityHigh, "AGENTS.md")}

	_, over := decide.Overrides(f, review.SeverityHigh, nil, []string{"alice"}, head)
	if over[0] {
		t.Error("Overrides() with no owner lookup overrode a finding")
	}
}

func sameUntrusted(a, b review.Untrusted) bool { return a.Raw() == b.Raw() }

func TestWithOverrides(t *testing.T) {
	t.Parallel()

	high := finding("AGT-002", review.SeverityHigh, "AGENTS.md")
	model := []review.Finding{finding("model/x", review.SeverityHigh, "AGENTS.md")}

	tests := []struct {
		name  string
		det   []review.Finding
		over  []bool
		model []review.Finding
		want  decide.Outcome
	}{
		{name: "none", det: nil, over: nil, model: nil, want: decide.Pass},
		{name: "failing", det: []review.Finding{high}, over: []bool{false}, model: nil, want: decide.Fail},
		{name: "all overridden", det: []review.Finding{high}, over: []bool{true}, model: nil, want: decide.Advise},
		{name: "one left", det: []review.Finding{high, high}, over: []bool{true, false}, model: nil, want: decide.Fail},
		{name: "short mask counts the rest", det: []review.Finding{high, high}, over: []bool{true}, model: nil, want: decide.Fail},
		{name: "model only", det: nil, over: nil, model: model, want: decide.Advise},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := decide.WithOverrides(tc.det, tc.over, tc.model, review.SeverityHigh); got != tc.want {
				t.Errorf("WithOverrides() = %v, want %v", got, tc.want)
			}
		})
	}
}
