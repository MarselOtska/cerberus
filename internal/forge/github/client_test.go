package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	testToken = "ghs_testtoken0123456789"
	testRepo  = "octo/cerberus"
	testSHA   = "0123456789abcdef0123456789abcdef01234567"
	// quotedText stands in for text a response body carries that must never
	// reach an error: GitHub quotes the request in its messages.
	quotedText = "BODY-TEXT-THAT-MUST-NOT-LEAK"
)

var untrustedCmp = cmp.Comparer(func(a, b review.Untrusted) bool { return a.Raw() == b.Raw() }) //nolint:gochecknoglobals // a cmp option, never written.

// testClient serves h on a loopback httptest server, with the GraphQL
// endpoint on the same server at /graphql.
func testClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()

	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	c, err := New(Options{APIURL: srv.URL, GraphQLURL: srv.URL + "/graphql", Token: testToken, Repo: testRepo, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}

	return c
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Error(err)
	}
}

func pullJSON(n int) map[string]any {
	return map[string]any{
		"number": n, "state": "open",
		"head": map[string]any{"sha": testSHA, "repo": map[string]any{"full_name": "fork/cerberus"}},
		"base": map[string]any{"repo": map[string]any{"full_name": testRepo}},
	}
}

func TestNewRefuses(t *testing.T) {
	t.Parallel()

	ok := Options{APIURL: "https://api.github.com", GraphQLURL: "https://api.github.com/graphql", Token: "t", Repo: testRepo}

	tests := []struct {
		name string
		edit func(*Options)
	}{
		{"no token", func(o *Options) { o.Token = "" }},
		{"plain http", func(o *Options) { o.APIURL = "http://api.github.com" }},
		{"plain http graphql", func(o *Options) { o.GraphQLURL = "http://api.github.com/graphql" }},
		{"user info", func(o *Options) { o.APIURL = "https://user:pass@api.github.com" }},
		{"query", func(o *Options) { o.APIURL = "https://api.github.com/?x=1" }},
		{"no host", func(o *Options) { o.APIURL = "https:///repos" }},
		{"other scheme", func(o *Options) { o.APIURL = "file:///etc" }},
		{"empty repo", func(o *Options) { o.Repo = "" }},
		{"no owner", func(o *Options) { o.Repo = "/cerberus" }},
		{"three parts", func(o *Options) { o.Repo = "a/b/c" }},
		{"dot dot", func(o *Options) { o.Repo = "octo/.." }},
		{"dot dot inside", func(o *Options) { o.Repo = "octo/a..b" }},
		{"dot", func(o *Options) { o.Repo = "octo/." }},
		{"space", func(o *Options) { o.Repo = "octo/a b" }},
		{"percent", func(o *Options) { o.Repo = "octo/%2e%2e" }},
		{"query in repo", func(o *Options) { o.Repo = "octo/a?x" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			opt := ok
			tt.edit(&opt)

			if _, err := New(opt); !errors.Is(err, ErrOptions) {
				t.Fatalf("New = %v, want ErrOptions", err)
			}
		})
	}

	if _, err := New(ok); err != nil {
		t.Fatalf("New(valid) = %v", err)
	}

	for _, loop := range []string{"http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"} {
		opt := ok
		opt.APIURL = loop

		if _, err := New(opt); err != nil {
			t.Errorf("New(%s) = %v, want loopback http accepted", loop, err)
		}
	}
}

func TestHeaders(t *testing.T) {
	t.Parallel()

	var got http.Header

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()

		if r.URL.Path != "/repos/octo/cerberus/pulls/7" {
			t.Errorf("path = %q", r.URL.Path)
		}

		writeJSON(t, w, http.StatusOK, pullJSON(7))
	})

	p, err := c.PullRequest(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}

	want := Pull{Number: 7, State: "open", HeadSHA: testSHA, HeadRepo: "fork/cerberus", BaseRepo: testRepo}
	if diff := cmp.Diff(want, p); diff != "" {
		t.Errorf("PullRequest (-want +got):\n%s", diff)
	}

	for k, v := range map[string]string{
		"Authorization":        "Bearer " + testToken,
		"Accept":               "application/vnd.github+json",
		"X-Github-Api-Version": "2022-11-28",
		"User-Agent":           "cerberus",
	} {
		if g := got.Get(k); g != v {
			t.Errorf("%s = %q, want %q", k, g, v)
		}
	}
}

func TestPullRequestDeletedFork(t *testing.T) {
	t.Parallel()

	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		p := pullJSON(3)
		p["head"] = map[string]any{"sha": testSHA, "repo": nil}
		writeJSON(t, w, http.StatusOK, p)
	})

	p, err := c.PullRequest(context.Background(), 3)
	if err != nil || p.HeadRepo != "" {
		t.Fatalf("PullRequest = %+v, %v; want empty HeadRepo", p, err)
	}
}

func TestRedirectRefused(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32

	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hits.Add(1)

		if r.Header.Get("Authorization") != "" {
			t.Error("token followed the redirect")
		}
	}))
	t.Cleanup(other.Close)

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	})

	_, err := c.PullRequest(context.Background(), 1)
	if !errors.Is(err, ErrRedirect) {
		t.Fatalf("err = %v, want ErrRedirect", err)
	}

	if strings.Contains(err.Error(), other.URL) || strings.Contains(err.Error(), testToken) {
		t.Errorf("error names the target or the token: %v", err)
	}

	if hits.Load() != 0 {
		t.Errorf("redirect target got %d requests", hits.Load())
	}
}

// commentsServer serves pages of issue comments. Page i links to page i+1
// until last; link builds the Link header for a page.
func commentsServer(t *testing.T, last int, link func(base string, page int) string) (*Client, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)

		page := 1
		if p := r.URL.Query().Get("page"); p != "" {
			if _, err := fmt.Sscan(p, &page); err != nil {
				t.Error(err)
			}
		}

		if r.URL.Query().Get("per_page") != "25" {
			t.Errorf("per_page = %q", r.URL.Query().Get("per_page"))
		}

		if page < last {
			w.Header().Set("Link", link("http://"+r.Host, page))
		}

		writeJSON(t, w, http.StatusOK, []map[string]any{
			{"id": page, "user": map[string]any{"login": "github-actions[bot]"}, "body": fmt.Sprintf("page %d", page)},
		})
	})

	return c, &hits
}

func nextOnSameHost(base string, page int) string {
	u := fmt.Sprintf("%s/repos/octo/cerberus/issues/5/comments?per_page=25&page=", base)

	return fmt.Sprintf(`<%s%d>; rel="next", <%s99>; rel="last"`, u, page+1, u)
}

func TestIssueCommentsPaginates(t *testing.T) {
	t.Parallel()

	c, hits := commentsServer(t, 3, nextOnSameHost)

	got, err := c.IssueComments(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}

	var want []Comment
	for i := 1; i <= 3; i++ {
		want = append(want, Comment{ID: int64(i), Author: "github-actions[bot]", Body: review.NewUntrusted(fmt.Sprintf("page %d", i))})
	}

	if diff := cmp.Diff(want, got, untrustedCmp); diff != "" {
		t.Errorf("IssueComments (-want +got):\n%s", diff)
	}

	if hits.Load() != 3 {
		t.Errorf("requests = %d, want 3", hits.Load())
	}
}

func TestIssueCommentsPageCap(t *testing.T) {
	t.Parallel()

	c, hits := commentsServer(t, 1000, nextOnSameHost)

	if _, err := c.IssueComments(context.Background(), 5); !errors.Is(err, ErrTooManyPages) {
		t.Fatalf("err = %v, want ErrTooManyPages", err)
	}

	if hits.Load() != maxPages {
		t.Errorf("requests = %d, want %d", hits.Load(), maxPages)
	}
}

func TestIssueCommentsForeignLink(t *testing.T) {
	t.Parallel()

	var otherHits atomic.Int32

	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherHits.Add(1) }))
	t.Cleanup(other.Close)

	tests := []struct {
		name string
		link func(base string, page int) string
	}{
		{"other host", func(string, int) string { return "<" + other.URL + `/x>; rel="next"` }},
		{"other scheme", func(base string, _ int) string {
			return "<" + strings.Replace(base, "http://", "https://", 1) + `/x>; rel="next"`
		}},
		{"user info", func(base string, _ int) string {
			return "<" + strings.Replace(base, "http://", "http://u:p@", 1) + `/x>; rel="next"`
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, hits := commentsServer(t, 2, tt.link)

			if _, err := c.IssueComments(context.Background(), 5); !errors.Is(err, ErrForeignLink) {
				t.Fatalf("err = %v, want ErrForeignLink", err)
			}

			if hits.Load() != 1 {
				t.Errorf("requests = %d, want 1", hits.Load())
			}
		})
	}

	t.Cleanup(func() {
		if otherHits.Load() != 0 {
			t.Errorf("other host got %d requests", otherHits.Load())
		}
	})
}

func TestStatusErrorsHoldNoBody(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError, http.StatusBadGateway} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()

			c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(t, w, status, map[string]string{"message": quotedText})
			})

			err := c.UpdateIssueComment(context.Background(), 9, "body")

			var se *StatusError
			if !errors.As(err, &se) || se.Status != status {
				t.Fatalf("err = %v, want StatusError %d", err, status)
			}

			want := fmt.Sprintf("github: PATCH /repos/{repo}/issues/comments/{id}: status %d", status)
			if err.Error() != want {
				t.Errorf("err = %q, want %q", err, want)
			}
		})
	}
}

func TestReviewCommentNotInDiff(t *testing.T) {
	t.Parallel()

	var got map[string]any

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}

		writeJSON(t, w, http.StatusUnprocessableEntity, map[string]string{"message": quotedText})
	})

	err := c.CreateReviewComment(context.Background(), 4, testSHA, "AGENTS.md", 12, "finding")
	if !errors.Is(err, ErrNotInDiff) || strings.Contains(err.Error(), quotedText) {
		t.Fatalf("err = %v, want ErrNotInDiff without the body", err)
	}

	want := map[string]any{"body": "finding", "commit_id": testSHA, "path": "AGENTS.md", "line": float64(12), "side": "RIGHT"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("payload (-want +got):\n%s", diff)
	}
}

func TestOversizedBody(t *testing.T) {
	t.Parallel()

	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)

		chunk := strings.Repeat("x", 1<<20)
		for range 9 {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
	})

	if _, err := c.IssueComments(context.Background(), 1); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestBadJSON(t *testing.T) {
	t.Parallel()

	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"number": "`+quotedText)
	})

	_, err := c.PullRequest(context.Background(), 1)
	if !errors.Is(err, ErrResponse) || strings.Contains(err.Error(), quotedText) {
		t.Fatalf("err = %v, want ErrResponse without the body", err)
	}
}

func threadNode(id string, resolved bool, typename, author, body string) map[string]any {
	return map[string]any{
		"id": id, "isResolved": resolved,
		"comments": map[string]any{"nodes": []any{map[string]any{
			"databaseId": 100, "body": body,
			"author": map[string]any{"__typename": typename, "login": author},
		}}},
	}
}

func threadsData(next bool, cursor string, nodes ...any) map[string]any {
	return map[string]any{"data": map[string]any{"repository": map[string]any{"pullRequest": map[string]any{
		"reviewThreads": map[string]any{
			"pageInfo": map[string]any{"hasNextPage": next, "endCursor": cursor},
			"nodes":    nodes,
		},
	}}}}
}

func TestReviewThreads(t *testing.T) {
	t.Parallel()

	var cursors []any

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" || r.Method != http.MethodPost {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}

		var req struct {
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}

		cursors = append(cursors, req.Variables["cursor"])

		if req.Variables["cursor"] == nil {
			writeJSON(t, w, http.StatusOK, threadsData(true, "C1", threadNode("T1", false, "Bot", "github-actions", "one")))

			return
		}

		writeJSON(t, w, http.StatusOK, threadsData(false, "", threadNode("T2", true, "User", "mallory", "two")))
	})

	got, err := c.ReviewThreads(context.Background(), 8)
	if err != nil {
		t.Fatal(err)
	}

	want := []Thread{
		{ID: "T1", Resolved: false, CommentID: 100, Author: "github-actions[bot]", Body: review.NewUntrusted("one")},
		{ID: "T2", Resolved: true, CommentID: 100, Author: "mallory", Body: review.NewUntrusted("two")},
	}
	if diff := cmp.Diff(want, got, untrustedCmp); diff != "" {
		t.Errorf("ReviewThreads (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([]any{nil, "C1"}, cursors); diff != "" {
		t.Errorf("cursors (-want +got):\n%s", diff)
	}
}

func TestReviewThreadsPageCap(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32

	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeJSON(t, w, http.StatusOK, threadsData(true, "C"))
	})

	if _, err := c.ReviewThreads(context.Background(), 8); !errors.Is(err, ErrTooManyPages) {
		t.Fatalf("err = %v, want ErrTooManyPages", err)
	}

	if hits.Load() != maxPages {
		t.Errorf("requests = %d, want %d", hits.Load(), maxPages)
	}
}

func TestGraphQLFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		resp map[string]any
		want error
	}{
		{"errors", map[string]any{"data": nil, "errors": []any{map[string]any{"message": quotedText}}}, ErrGraphQL},
		{"errors with data", map[string]any{"data": map[string]any{}, "errors": []any{map[string]any{"message": quotedText}}}, ErrGraphQL},
		{"no data", map[string]any{"data": nil}, ErrResponse},
		{"no pull request", map[string]any{"data": map[string]any{"repository": map[string]any{"pullRequest": nil}}}, ErrResponse},
		{"no next cursor", threadsData(true, ""), ErrResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(t, w, http.StatusOK, tt.resp)
			})

			_, err := c.ReviewThreads(context.Background(), 8)
			if !errors.Is(err, tt.want) || strings.Contains(err.Error(), quotedText) {
				t.Fatalf("err = %v, want %v without the message", err, tt.want)
			}
		})
	}
}

func TestResolveThread(t *testing.T) {
	t.Parallel()

	var vars map[string]any

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}

		if !strings.Contains(req.Query, "resolveReviewThread") {
			t.Errorf("query = %q", req.Query)
		}

		vars = req.Variables
		writeJSON(t, w, http.StatusOK, map[string]any{"data": map[string]any{"resolveReviewThread": map[string]any{"thread": map[string]any{"id": "T9"}}}})
	})

	if err := c.ResolveThread(context.Background(), "T9"); err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(map[string]any{"id": "T9"}, vars); diff != "" {
		t.Errorf("variables (-want +got):\n%s", diff)
	}
}

// seen is the request a recordingClient's server received.
type seen struct {
	Method, Path string
	Body         map[string]any
}

// recordingClient answers every request with status and resp, or an empty
// body when resp is nil, and records the request.
func recordingClient(t *testing.T, status int, resp any) (*Client, *seen) {
	t.Helper()

	var got seen

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		got.Method, got.Path = r.Method, r.URL.Path

		if r.ContentLength > 0 {
			if err := json.NewDecoder(r.Body).Decode(&got.Body); err != nil {
				t.Error(err)
			}
		}

		if resp == nil {
			w.WriteHeader(status)

			return
		}

		writeJSON(t, w, status, resp)
	})

	return c, &got
}

func TestWrites(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		status int
		resp   any
		run    func(*Client) error
		want   seen
	}{
		{
			"create issue comment", http.StatusCreated,
			map[string]any{"id": 77},
			func(c *Client) error {
				id, err := c.CreateIssueComment(context.Background(), 5, "summary")
				if err == nil && id != 77 {
					err = fmt.Errorf("id = %d", id)
				}

				return err
			},
			seen{http.MethodPost, "/repos/octo/cerberus/issues/5/comments", map[string]any{"body": "summary"}},
		},
		{
			"update issue comment", http.StatusOK,
			map[string]any{"id": 77},
			func(c *Client) error { return c.UpdateIssueComment(context.Background(), 77, "new") },
			seen{http.MethodPatch, "/repos/octo/cerberus/issues/comments/77", map[string]any{"body": "new"}},
		},
		{
			"delete issue comment", http.StatusNoContent, nil,
			func(c *Client) error { return c.DeleteIssueComment(context.Background(), 78) },
			seen{http.MethodDelete, "/repos/octo/cerberus/issues/comments/78", nil},
		},
		{
			"create check run", http.StatusCreated,
			map[string]any{"id": 1},
			func(c *Client) error {
				return c.CreateCheckRun(context.Background(), CheckRun{
					Name: "cerberus", HeadSHA: testSHA, Conclusion: "failure", Title: "t", Summary: "s",
					Annotations: []Annotation{{Path: "a.md", StartLine: 2, EndLine: 2, Level: "failure", Title: "AGT-001", Message: "m"}},
				})
			},
			seen{http.MethodPost, "/repos/octo/cerberus/check-runs", map[string]any{
				"name": "cerberus", "head_sha": testSHA, "status": "completed", "conclusion": "failure",
				"output": map[string]any{"title": "t", "summary": "s", "annotations": []any{map[string]any{
					"path": "a.md", "start_line": float64(2), "end_line": float64(2),
					"annotation_level": "failure", "title": "AGT-001", "message": "m",
				}}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, got := recordingClient(t, tt.status, tt.resp)

			if err := tt.run(c); err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tt.want, *got); diff != "" {
				t.Errorf("request (-want +got):\n%s", diff)
			}
		})
	}
}

func TestArgumentsRefusedBeforeSending(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32

	c := testClient(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	ctx := context.Background()

	many := make([]Annotation, MaxAnnotations+1)

	calls := map[string]func() error{
		"pull 0":         func() error { _, err := c.PullRequest(ctx, 0); return err },
		"comments 0":     func() error { _, err := c.IssueComments(ctx, 0); return err },
		"threads 0":      func() error { _, err := c.ReviewThreads(ctx, -1); return err },
		"create 0":       func() error { _, err := c.CreateIssueComment(ctx, 0, "b"); return err },
		"update 0":       func() error { return c.UpdateIssueComment(ctx, 0, "b") },
		"delete 0":       func() error { return c.DeleteIssueComment(ctx, 0) },
		"review bad sha": func() error { return c.CreateReviewComment(ctx, 1, "HEAD", "a", 1, "b") },
		"review line 0":  func() error { return c.CreateReviewComment(ctx, 1, testSHA, "a", 0, "b") },
		"review no path": func() error { return c.CreateReviewComment(ctx, 1, testSHA, "", 1, "b") },
		"resolve empty":  func() error { return c.ResolveThread(ctx, "") },
		"check bad sha":  func() error { return c.CreateCheckRun(ctx, CheckRun{Name: "c", HeadSHA: "x"}) },
		"check no name":  func() error { return c.CreateCheckRun(ctx, CheckRun{HeadSHA: testSHA}) },
		"check too many": func() error { return c.CreateCheckRun(ctx, CheckRun{Name: "c", HeadSHA: testSHA, Annotations: many}) },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, ErrArgument) {
			t.Errorf("%s: err = %v, want ErrArgument", name, err)
		}
	}

	if hits.Load() != 0 {
		t.Errorf("server got %d requests", hits.Load())
	}
}

func TestRateLimitRetry(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// first is the first response's status and headers; the second
		// response is always 201.
		status    int
		header    map[string]string
		wantSlept []time.Duration
		wantHits  int32
		wantErr   int // the StatusError status, or 0 for success
	}{
		{
			name: "429 with Retry-After", status: http.StatusTooManyRequests,
			header: map[string]string{"Retry-After": "7"}, wantSlept: []time.Duration{7 * time.Second}, wantHits: 2,
		},
		{
			name: "429 without Retry-After waits the default", status: http.StatusTooManyRequests,
			wantSlept: []time.Duration{retryDefault}, wantHits: 2,
		},
		{
			name: "403 with Retry-After", status: http.StatusForbidden,
			header: map[string]string{"Retry-After": "3"}, wantSlept: []time.Duration{3 * time.Second}, wantHits: 2,
		},
		{
			name: "403 with the primary limit spent", status: http.StatusForbidden,
			header: map[string]string{"X-Ratelimit-Remaining": "0"}, wantSlept: []time.Duration{retryDefault}, wantHits: 2,
		},
		{
			name: "a long Retry-After is capped", status: http.StatusTooManyRequests,
			header: map[string]string{"Retry-After": "99999999999999999999"}, wantSlept: []time.Duration{retryMax}, wantHits: 2,
		},
		{
			name: "403 without rate limit headers is a permission error", status: http.StatusForbidden,
			header: map[string]string{"X-Ratelimit-Remaining": "4999"}, wantHits: 1, wantErr: http.StatusForbidden,
		},
		{
			name: "a server error is not retried", status: http.StatusBadGateway,
			header: map[string]string{"Retry-After": "1"}, wantHits: 1, wantErr: http.StatusBadGateway,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c, hits := limitedOnce(t, tt.status, tt.header)

			var slept []time.Duration

			c.sleep = func(_ context.Context, d time.Duration) error {
				slept = append(slept, d)

				return nil
			}

			_, err := c.CreateIssueComment(context.Background(), 5, "summary")

			if got := errStatus(err); got != tt.wantErr {
				t.Fatalf("err = %v, want status %d", err, tt.wantErr)
			}

			if diff := cmp.Diff(tt.wantSlept, slept); diff != "" {
				t.Errorf("slept (-want +got):\n%s", diff)
			}

			if hits.Load() != tt.wantHits {
				t.Errorf("requests = %d, want %d", hits.Load(), tt.wantHits)
			}
		})
	}
}

// errStatus is the status of a StatusError, 0 for no error and -1 for any
// other error.
func errStatus(err error) int {
	var se *StatusError

	switch {
	case err == nil:
		return 0
	case errors.As(err, &se):
		return se.Status
	default:
		return -1
	}
}

// limitedOnce answers the first request with status and header, and every
// later one with 201. Each request must carry the same comment payload.
func limitedOnce(t *testing.T, status int, header map[string]string) (*Client, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var got map[string]any
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil || got["body"] != "summary" {
			t.Errorf("request body = %v, %v; want the payload on every attempt", got, err)
		}

		if hits.Add(1) > 1 {
			writeJSON(t, w, http.StatusCreated, map[string]any{"id": 9})

			return
		}

		for k, v := range header {
			w.Header().Set(k, v)
		}

		w.WriteHeader(status)
	})

	return c, &hits
}

func TestRateLimitRetriesOnce(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32

	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	c.sleep = func(context.Context, time.Duration) error { return nil }

	var se *StatusError
	if err := c.DeleteIssueComment(context.Background(), 3); !errors.As(err, &se) || se.Status != http.StatusTooManyRequests {
		t.Fatalf("err = %v, want status 429", err)
	}

	if hits.Load() != 2 {
		t.Errorf("requests = %d, want 2", hits.Load())
	}
}

func TestRateLimitWaitHonoursContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
