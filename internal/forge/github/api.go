package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/MarselOtska/cerberus/internal/review"
)

// shaPattern is a full commit SHA in the form GitHub returns it.
var shaPattern = regexp.MustCompile(`^[0-9a-f]{40}$`) //nolint:gochecknoglobals // compiled once, never written.

// Pull is the part of a pull request the poster checks before it writes.
type Pull struct {
	Number int
	// State is open or closed.
	State   string
	HeadSHA string
	// HeadRepo is the owner/name the head branch lives in, or "" when that
	// repository was deleted.
	HeadRepo string
	BaseRepo string
	// Author is the login of the account that opened the pull request, or
	// "" for a deleted account. Its own approval never overrides (ADR 0009).
	Author string
}

// Review is a pull request review: only the fields the code owner override
// reads (ADR 0009). The body is not read.
type Review struct {
	ID    int64
	Login string
	// Bot is true when the account's type is Bot.
	Bot bool
	// State is APPROVED, CHANGES_REQUESTED, COMMENTED, DISMISSED or PENDING;
	// any other value is passed on and ignored by the override.
	State string
	// CommitID is the commit the review was submitted on.
	CommitID    string
	SubmittedAt time.Time
	// Association is the reviewer's author_association, such as MEMBER.
	Association string
}

// Comment is an issue comment on a pull request.
type Comment struct {
	ID int64
	// Author is the REST login, such as github-actions[bot]; "" for a
	// deleted account.
	Author string
	// Body is Untrusted: anyone who can comment wrote it.
	Body review.Untrusted
}

// Thread is a review thread and its first comment, the one that opened it.
type Thread struct {
	// ID is the GraphQL node ID, which ResolveThread takes.
	ID        string
	Resolved  bool
	CommentID int64
	// Author is the login in REST form: a bot's login ends in [bot], so it
	// compares equal to the author of the same account's issue comments.
	Author string
	Body   review.Untrusted
}

// CheckRun is a completed check run with its output.
type CheckRun struct {
	Name    string
	HeadSHA string
	// Conclusion is success, neutral or failure.
	Conclusion  string
	Title       string
	Summary     string
	Annotations []Annotation
}

// Annotation marks lines of a file in a check run.
type Annotation struct {
	Path      string
	StartLine int
	EndLine   int
	// Level is notice, warning or failure.
	Level   string
	Title   string
	Message string
}

// untrustedText decodes a JSON string straight into review.Untrusted, so a
// comment body never exists as a plain string in this package.
type untrustedText struct{ review.Untrusted }

func (u *untrustedText) UnmarshalJSON(data []byte) error {
	var s *string
	if err := json.Unmarshal(data, &s); err != nil {
		return err //nolint:wrapcheck // list and do wrap it with the call.
	}

	if s != nil {
		u.Untrusted = review.NewUntrusted(*s)
	}

	return nil
}

type login struct {
	Login string `json:"login"`
}

type repoRef struct {
	FullName string `json:"full_name"`
}

// PullRequest reads pull request n.
func (c *Client) PullRequest(ctx context.Context, n int) (Pull, error) {
	k := call{http.MethodGet, "/repos/{repo}/pulls/{n}"}
	if n < 1 {
		return Pull{}, k.errorf(ErrArgument)
	}

	var raw struct {
		Number int    `json:"number"`
		State  string `json:"state"`
		User   *login `json:"user"`
		Head   struct {
			SHA  string   `json:"sha"`
			Repo *repoRef `json:"repo"`
		} `json:"head"`
		Base struct {
			Repo *repoRef `json:"repo"`
		} `json:"base"`
	}

	if err := c.do(ctx, k, fmt.Sprintf("/repos/%s/%s/pulls/%d", c.owner, c.name, n), nil, &raw, http.StatusOK); err != nil {
		return Pull{}, err
	}

	if raw.Number != n || raw.Base.Repo == nil || !shaPattern.MatchString(raw.Head.SHA) {
		return Pull{}, k.errorf(ErrResponse)
	}

	p := Pull{Number: raw.Number, State: raw.State, HeadSHA: raw.Head.SHA, HeadRepo: "", BaseRepo: raw.Base.Repo.FullName, Author: ""}
	if raw.Head.Repo != nil {
		p.HeadRepo = raw.Head.Repo.FullName
	}

	if raw.User != nil {
		p.Author = raw.User.Login
	}

	return p, nil
}

// IssueComments reads every issue comment on pull request n, oldest first.
func (c *Client) IssueComments(ctx context.Context, n int) ([]Comment, error) {
	k := call{http.MethodGet, "/repos/{repo}/issues/{n}/comments"}
	if n < 1 {
		return nil, k.errorf(ErrArgument)
	}

	var out []Comment

	err := c.list(ctx, k, fmt.Sprintf("/repos/%s/%s/issues/%d/comments", c.owner, c.name, n), func(data []byte) error {
		var page []struct {
			ID   int64         `json:"id"`
			User *login        `json:"user"`
			Body untrustedText `json:"body"`
		}

		if err := json.Unmarshal(data, &page); err != nil {
			return err //nolint:wrapcheck // list maps it to ErrResponse.
		}

		for _, p := range page {
			cm := Comment{ID: p.ID, Author: "", Body: p.Body.Untrusted}
			if p.User != nil {
				cm.Author = p.User.Login
			}

			out = append(out, cm)
		}

		return nil
	})

	return out, err
}

// Reviews reads the reviews of pull request n, perPage at a time, under the
// page and body caps every list has. A review whose account was deleted is
// left out. A submitted_at that does not parse refuses the whole list, so
// no review is read out of order.
func (c *Client) Reviews(ctx context.Context, n int) ([]Review, error) {
	k := call{http.MethodGet, "/repos/{repo}/pulls/{n}/reviews"}
	if n < 1 {
		return nil, k.errorf(ErrArgument)
	}

	var out []Review

	err := c.list(ctx, k, fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews", c.owner, c.name, n), func(data []byte) error {
		var page []struct {
			ID   int64 `json:"id"`
			User *struct {
				Login string `json:"login"`
				Type  string `json:"type"`
			} `json:"user"`
			State       string     `json:"state"`
			CommitID    string     `json:"commit_id"`
			SubmittedAt *time.Time `json:"submitted_at"`
			Association string     `json:"author_association"`
		}

		if err := json.Unmarshal(data, &page); err != nil {
			return err //nolint:wrapcheck // list maps it to ErrResponse.
		}

		for _, p := range page {
			if p.User == nil {
				continue
			}

			r := Review{
				ID: p.ID, Login: p.User.Login, Bot: p.User.Type == "Bot", State: p.State, CommitID: p.CommitID,
				SubmittedAt: time.Time{}, Association: p.Association,
			}
			if p.SubmittedAt != nil {
				r.SubmittedAt = *p.SubmittedAt
			}

			out = append(out, r)
		}

		return nil
	})

	return out, err
}

// threadsQuery reads review threads 25 at a time, perPage, with the first
// comment of each; the page size keeps a page under maxBodyBytes. __typename tells a bot apart: GraphQL gives a bot's login without the
// [bot] suffix that REST shows.
const threadsQuery = `query($owner: String!, $name: String!, $number: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      reviewThreads(first: 25, after: $cursor) {
        pageInfo { hasNextPage endCursor }
        nodes {
          id
          isResolved
          comments(first: 1) { nodes { databaseId body author { __typename login } } }
        }
      }
    }
  }
}`

type threadComment struct {
	DatabaseID int64         `json:"databaseId"`
	Body       untrustedText `json:"body"`
	Author     *struct {
		Typename string `json:"__typename"`
		Login    string `json:"login"`
	} `json:"author"`
}

type threadsPage struct {
	Repository *struct {
		PullRequest *struct {
			ReviewThreads struct {
				PageInfo struct {
					HasNextPage bool   `json:"hasNextPage"`
					EndCursor   string `json:"endCursor"`
				} `json:"pageInfo"`
				Nodes []struct {
					ID         string `json:"id"`
					IsResolved bool   `json:"isResolved"`
					Comments   struct {
						Nodes []threadComment `json:"nodes"`
					} `json:"comments"`
				} `json:"nodes"`
			} `json:"reviewThreads"`
		} `json:"pullRequest"`
	} `json:"repository"`
}

// ReviewThreads reads every review thread on pull request n.
func (c *Client) ReviewThreads(ctx context.Context, n int) ([]Thread, error) {
	k := call{http.MethodPost, "graphql reviewThreads"}
	if n < 1 {
		return nil, k.errorf(ErrArgument)
	}

	var (
		out    []Thread
		cursor *string
	)

	for page := 1; ; page++ {
		var data threadsPage

		vars := map[string]any{"owner": c.owner, "name": c.name, "number": n, "cursor": cursor}
		if err := c.graphQL(ctx, k, threadsQuery, vars, &data); err != nil {
			return nil, err
		}

		if data.Repository == nil || data.Repository.PullRequest == nil {
			return nil, k.errorf(ErrResponse)
		}

		threads := data.Repository.PullRequest.ReviewThreads
		for _, t := range threads.Nodes {
			out = append(out, newThread(t.ID, t.IsResolved, t.Comments.Nodes))
		}

		if !threads.PageInfo.HasNextPage {
			return out, nil
		}

		if page == maxPages {
			return nil, k.errorf(ErrTooManyPages)
		}

		end := threads.PageInfo.EndCursor
		if end == "" {
			return nil, k.errorf(ErrResponse)
		}

		cursor = &end
	}
}

func newThread(id string, resolved bool, first []threadComment) Thread {
	t := Thread{ID: id, Resolved: resolved, CommentID: 0, Author: "", Body: review.NewUntrusted("")}
	if len(first) == 0 {
		return t
	}

	t.CommentID, t.Body = first[0].DatabaseID, first[0].Body.Untrusted

	if a := first[0].Author; a != nil {
		t.Author = a.Login
		// A user login cannot hold brackets, so the suffix cannot make a
		// person's comment pass as the bot's.
		if a.Typename == "Bot" {
			t.Author += "[bot]"
		}
	}

	return t
}

// graphQL posts one query and decodes its data into out. A response with
// errors fails as a whole, without their messages.
func (c *Client) graphQL(ctx context.Context, k call, query string, vars map[string]any, out any) error {
	payload := map[string]any{"query": query, "variables": vars}

	status, _, data, err := c.send(ctx, k, c.graphql, payload)
	if err != nil {
		return err
	}

	if status != http.StatusOK {
		return &StatusError{Method: k.method, Path: k.tmpl, Status: status}
	}

	var resp struct {
		Data   json.RawMessage   `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}

	if err := json.Unmarshal(data, &resp); err != nil {
		return k.errorf(ErrResponse)
	}

	if len(resp.Errors) > 0 {
		return k.errorf(ErrGraphQL)
	}

	if len(resp.Data) == 0 || string(resp.Data) == "null" {
		return k.errorf(ErrResponse)
	}

	if err := json.Unmarshal(resp.Data, out); err != nil {
		return k.errorf(ErrResponse)
	}

	return nil
}

// CreateIssueComment posts body on pull request n and returns its ID.
func (c *Client) CreateIssueComment(ctx context.Context, n int, body string) (int64, error) {
	k := call{http.MethodPost, "/repos/{repo}/issues/{n}/comments"}
	if n < 1 {
		return 0, k.errorf(ErrArgument)
	}

	var out struct {
		ID int64 `json:"id"`
	}

	path := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", c.owner, c.name, n)
	if err := c.do(ctx, k, path, map[string]string{"body": body}, &out, http.StatusCreated); err != nil {
		return 0, err
	}

	return out.ID, nil
}

// UpdateIssueComment replaces the body of issue comment id.
func (c *Client) UpdateIssueComment(ctx context.Context, id int64, body string) error {
	k := call{http.MethodPatch, "/repos/{repo}/issues/comments/{id}"}
	if id < 1 {
		return k.errorf(ErrArgument)
	}

	path := fmt.Sprintf("/repos/%s/%s/issues/comments/%d", c.owner, c.name, id)

	return c.do(ctx, k, path, map[string]string{"body": body}, nil, http.StatusOK)
}

// DeleteIssueComment deletes issue comment id.
func (c *Client) DeleteIssueComment(ctx context.Context, id int64) error {
	k := call{http.MethodDelete, "/repos/{repo}/issues/comments/{id}"}
	if id < 1 {
		return k.errorf(ErrArgument)
	}

	path := fmt.Sprintf("/repos/%s/%s/issues/comments/%d", c.owner, c.name, id)

	return c.do(ctx, k, path, nil, nil, http.StatusNoContent)
}

// CreateReviewComment posts body on line of path in pull request n, on the
// new side of the diff at commit. It returns ErrNotInDiff when GitHub answers
// 422, which it does for a line outside the diff.
func (c *Client) CreateReviewComment(ctx context.Context, n int, commit, path string, line int, body string) error {
	k := call{http.MethodPost, "/repos/{repo}/pulls/{n}/comments"}
	if n < 1 || line < 1 || path == "" || !shaPattern.MatchString(commit) {
		return k.errorf(ErrArgument)
	}

	payload := map[string]any{"body": body, "commit_id": commit, "path": path, "line": line, "side": "RIGHT"}

	err := c.do(ctx, k, fmt.Sprintf("/repos/%s/%s/pulls/%d/comments", c.owner, c.name, n), payload, nil, http.StatusCreated)

	var se *StatusError
	if errors.As(err, &se) && se.Status == http.StatusUnprocessableEntity {
		return k.errorf(ErrNotInDiff)
	}

	return err
}

const resolveMutation = `mutation($id: ID!) {
  resolveReviewThread(input: {threadId: $id}) { thread { id } }
}`

// ResolveThread marks review thread id resolved.
func (c *Client) ResolveThread(ctx context.Context, id string) error {
	k := call{http.MethodPost, "graphql resolveReviewThread"}
	if id == "" {
		return k.errorf(ErrArgument)
	}

	var out struct {
		ResolveReviewThread *struct {
			Thread *struct {
				ID string `json:"id"`
			} `json:"thread"`
		} `json:"resolveReviewThread"`
	}

	if err := c.graphQL(ctx, k, resolveMutation, map[string]any{"id": id}, &out); err != nil {
		return err
	}

	if out.ResolveReviewThread == nil || out.ResolveReviewThread.Thread == nil {
		return k.errorf(ErrResponse)
	}

	return nil
}

// CreateCheckRun creates run as a completed check run. More than
// MaxAnnotations annotations is an error rather than a silent cut: the caller
// picks which to keep.
func (c *Client) CreateCheckRun(ctx context.Context, run CheckRun) error {
	k := call{http.MethodPost, "/repos/{repo}/check-runs"}
	if run.Name == "" || !shaPattern.MatchString(run.HeadSHA) || len(run.Annotations) > MaxAnnotations {
		return k.errorf(ErrArgument)
	}

	type annotation struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
		Level     string `json:"annotation_level"`
		Title     string `json:"title,omitempty"`
		Message   string `json:"message"`
	}

	notes := make([]annotation, 0, len(run.Annotations))
	for _, a := range run.Annotations {
		notes = append(notes, annotation(a))
	}

	payload := map[string]any{
		"name":       run.Name,
		"head_sha":   run.HeadSHA,
		"status":     "completed",
		"conclusion": run.Conclusion,
		"output": map[string]any{
			"title":       run.Title,
			"summary":     run.Summary,
			"annotations": notes,
		},
	}

	return c.do(ctx, k, fmt.Sprintf("/repos/%s/%s/check-runs", c.owner, c.name), payload, nil, http.StatusCreated)
}
