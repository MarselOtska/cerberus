package github

import (
	"context"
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
)

func TestPullRequestAuthor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		user any
		want string
	}{
		{name: "author", user: map[string]any{"login": "octocat"}, want: "octocat"},
		{name: "deleted account", user: nil, want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				p := pullJSON(2)
				p["user"] = tc.user
				writeJSON(t, w, http.StatusOK, p)
			})

			p, err := c.PullRequest(context.Background(), 2)
			if err != nil || p.Author != tc.want {
				t.Fatalf("PullRequest = %+v, %v; want Author %q", p, err, tc.want)
			}
		})
	}
}

// reviewsServer serves pages of reviews, one review per page, page i linking
// to page i+1 until last.
func reviewsServer(t *testing.T, last int) (*Client, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32

	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)

		if r.URL.Path != "/repos/octo/cerberus/pulls/5/reviews" || r.URL.Query().Get("per_page") != "25" {
			t.Errorf("request = %q", r.URL.String())
		}

		page := 1
		if p := r.URL.Query().Get("page"); p != "" {
			if _, err := fmt.Sscan(p, &page); err != nil {
				t.Error(err)
			}
		}

		if page < last {
			u := fmt.Sprintf("http://%s/repos/octo/cerberus/pulls/5/reviews?per_page=25&page=%d", r.Host, page+1)
			w.Header().Set("Link", "<"+u+`>; rel="next"`)
		}

		writeJSON(t, w, http.StatusOK, []map[string]any{{
			"id": page, "user": map[string]any{"login": "alice", "type": "User"}, "state": "APPROVED",
			"commit_id": testSHA, "submitted_at": "2026-01-02T03:04:05Z", "author_association": "MEMBER",
			"body": quotedText,
		}})
	})

	return c, &hits
}

func TestReviewsPaginates(t *testing.T) {
	t.Parallel()

	c, hits := reviewsServer(t, 3)

	got, err := c.Reviews(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	var want []Review
	for i := 1; i <= 3; i++ {
		want = append(want, Review{
			ID: int64(i), Login: "alice", Bot: false, State: "APPROVED", CommitID: testSHA, SubmittedAt: at, Association: "MEMBER",
		})
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Reviews (-want +got):\n%s", diff)
	}

	if hits.Load() != 3 {
		t.Errorf("requests = %d, want 3", hits.Load())
	}
}

func TestReviewsPageCap(t *testing.T) {
	t.Parallel()

	c, hits := reviewsServer(t, 1000)

	if _, err := c.Reviews(context.Background(), 5); !errors.Is(err, ErrTooManyPages) {
		t.Fatalf("err = %v, want ErrTooManyPages", err)
	}

	if hits.Load() != maxPages {
		t.Errorf("requests = %d, want %d", hits.Load(), maxPages)
	}
}

func TestReviewsDecode(t *testing.T) {
	t.Parallel()

	c := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, http.StatusOK, []map[string]any{
			{"id": 1, "user": nil, "state": "APPROVED"},
			{"id": 2, "user": map[string]any{"login": "dependabot[bot]", "type": "Bot"}, "state": "APPROVED"},
			{"id": 3, "user": map[string]any{"login": "bob", "type": "User"}, "state": "PENDING", "submitted_at": nil},
			{"id": 4, "user": map[string]any{"login": "eve", "type": "User"}, "state": "SOMETHING_NEW", "commit_id": nil},
		})
	})

	got, err := c.Reviews(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}

	want := []Review{
		{ID: 2, Login: "dependabot[bot]", Bot: true, State: "APPROVED", CommitID: "", SubmittedAt: time.Time{}, Association: ""},
		{ID: 3, Login: "bob", Bot: false, State: "PENDING", CommitID: "", SubmittedAt: time.Time{}, Association: ""},
		{ID: 4, Login: "eve", Bot: false, State: "SOMETHING_NEW", CommitID: "", SubmittedAt: time.Time{}, Association: ""},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Reviews (-want +got):\n%s", diff)
	}
}

func TestReviewsRefused(t *testing.T) {
	t.Parallel()

	var otherHits atomic.Int32

	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherHits.Add(1) }))
	t.Cleanup(other.Close)

	tests := []struct {
		name    string
		n       int
		handler http.HandlerFunc
		want    error
	}{
		{name: "bad number", n: 0, handler: func(http.ResponseWriter, *http.Request) {}, want: ErrArgument},
		{
			name: "redirect", n: 1, want: ErrRedirect,
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
			},
		},
		{
			name: "over-cap page", n: 1, want: ErrTooLarge,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)

				chunk := strings.Repeat("x", 1<<20)
				for range 9 {
					if _, err := io.WriteString(w, chunk); err != nil {
						return
					}
				}
			},
		},
		{
			name: "bad time", n: 1, want: ErrResponse,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `[{"id":1,"user":{"login":"a","type":"User"},"submitted_at":"`+quotedText+`"}]`)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := testClient(t, tc.handler)

			_, err := c.Reviews(context.Background(), tc.n)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}

			if strings.Contains(err.Error(), quotedText) || strings.Contains(err.Error(), testToken) {
				t.Errorf("error quotes the response or the token: %v", err)
			}
		})
	}

	t.Cleanup(func() {
		if otherHits.Load() != 0 {
			t.Errorf("redirect target got %d requests", otherHits.Load())
		}
	})
}
