// Package github is the GitHub client of the Report job: the REST and GraphQL
// calls Cerberus needs to post its sticky summary, inline comments and check
// run, and nothing else. It is the only code that holds the write token.
//
// It is written on net/http instead of go-github so that the job holding the
// token links no third-party code for it (ADR 0008, threat T7). It imports the
// standard library and internal/review only; depguard enforces that.
//
// What it refuses, so the token cannot travel and a hostile pull request
// cannot make it read without bound (T2, T8):
//   - every redirect, so the Authorization header never follows one;
//   - a URL that is not https, except on a loopback host for tests;
//   - a pagination link to any scheme or host other than the API's;
//   - more than maxPages pages of a list, and a response body over
//     maxBodyBytes.
//
// Errors name the method, the path template and the status code. They never
// hold a response body, the token or a URL GitHub sent back.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// apiVersion is the REST API version every request asks for, so a change
	// of GitHub's default does not change the shapes decoded here.
	apiVersion = "2022-11-28"
	userAgent  = "cerberus"

	// defaultTimeout bounds one request, connection to last body byte.
	defaultTimeout = 30 * time.Second
	// maxBodyBytes caps a response body. The largest response Cerberus reads
	// is a page of perPage comments. A comment body is at most 65536
	// characters, and a character is at most 4 bytes of UTF-8, so a page of
	// 25 is at most 25 * 65536 * 4 = 6.25 MiB of body text, which leaves
	// room for JSON escaping and the other fields under 8 MiB. A page of 100
	// could reach 25 MiB, so a pull request with a few long comments would
	// fail every run (T8).
	maxBodyBytes = 8 << 20
	// perPage is the page size of both lists, the issue comments and the
	// review threads, chosen so a page of maximum-length comments fits
	// maxBodyBytes.
	perPage = 25
	// maxPages bounds every list at 40 * 25 = 1000 items. A pull request
	// flooded with comments fails the run instead of being planned against a
	// partial list, which would miss the existing summary and post a second
	// one (T8).
	maxPages = 40

	// retryDefault is the wait after a 429 that names no Retry-After.
	retryDefault = 5 * time.Second
	// retryMax caps the wait before the one retry. A longer limit, such as a
	// primary rate limit that resets within the hour, fails the run instead
	// of holding the job.
	retryMax = 60 * time.Second

	// MaxAnnotations is the most annotations GitHub accepts in one check run
	// request.
	MaxAnnotations = 50
)

// The errors callers check for.
var (
	// ErrNotInDiff means GitHub refused a review comment with 422, which it
	// does when the line is not part of the pull request's diff. The caller
	// counts it and goes on: the summary still lists the finding.
	ErrNotInDiff = errors.New("line is not part of the diff")
	// ErrRedirect means GitHub answered with a redirect, which is never
	// followed, so the token is not sent anywhere else.
	ErrRedirect = errors.New("redirect refused")
	// ErrTooLarge means a response body was over 8 MiB.
	ErrTooLarge = errors.New("response body is larger than 8 MiB")
	// ErrTooManyPages means a list had more than 40 pages of 25.
	ErrTooManyPages = errors.New("more than 1000 items")
	// ErrForeignLink means a pagination link pointed to another scheme or
	// host than the API's.
	ErrForeignLink = errors.New("pagination link to another host refused")
	// ErrGraphQL means a GraphQL response held errors. Their messages are
	// left out: GitHub echoes parts of the request in them.
	ErrGraphQL = errors.New("GraphQL request failed")
	// ErrResponse means a response did not have the expected shape.
	ErrResponse = errors.New("unexpected response")
	// ErrOptions means New was given options it cannot use.
	ErrOptions = errors.New("invalid client options")
	// ErrArgument means a method was called with a value it cannot send.
	ErrArgument = errors.New("invalid argument")
)

// StatusError is a response with a status other than the one expected. It
// holds no body: GitHub's error messages can quote the request, and the
// request holds pull request text.
type StatusError struct {
	Method string
	// Path is the path template, such as /repos/{repo}/pulls/{n}, never the
	// path that was sent.
	Path   string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("github: %s %s: status %d", e.Method, e.Path, e.Status)
}

// repoPattern is GitHub's owner and repository name alphabet. ".." is
// refused on top, so the name cannot step out of /repos/{owner}/.
var repoPattern = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`) //nolint:gochecknoglobals // compiled once, never written.

// Options configures New.
type Options struct {
	// APIURL is the REST root, https://api.github.com or a GitHub Enterprise
	// Server's https://HOST/api/v3.
	APIURL string
	// GraphQLURL is the GraphQL endpoint, https://api.github.com/graphql.
	GraphQLURL string
	// Token is sent as a bearer token on every request.
	Token string
	// Repo is owner/name, the repository every call acts on.
	Repo string
	// HTTPClient is copied, never changed. Its transport is used; New sets
	// its own redirect policy, and a 30 s timeout when it has none. Nil uses
	// http.DefaultTransport.
	HTTPClient *http.Client
}

// Client calls the GitHub API for one repository.
type Client struct {
	api     *url.URL
	graphql *url.URL
	token   string
	repo    string
	owner   string
	name    string
	http    *http.Client
	// sleep waits before the one retry of a rate-limited request; tests
	// replace it so they do not wait.
	sleep func(context.Context, time.Duration) error
}

// New checks opt and returns a client. It makes no request.
func New(opt Options) (*Client, error) {
	if opt.Token == "" {
		return nil, fmt.Errorf("%w: no token", ErrOptions)
	}

	owner, name, ok := splitRepo(opt.Repo)
	if !ok {
		return nil, fmt.Errorf("%w: repository must be owner/name", ErrOptions)
	}

	api, err := endpoint(opt.APIURL)
	if err != nil {
		return nil, fmt.Errorf("%w: API URL: %w", ErrOptions, err)
	}

	gql, err := endpoint(opt.GraphQLURL)
	if err != nil {
		return nil, fmt.Errorf("%w: GraphQL URL: %w", ErrOptions, err)
	}

	hc := &http.Client{Transport: nil, CheckRedirect: nil, Jar: nil, Timeout: 0}
	if opt.HTTPClient != nil {
		*hc = *opt.HTTPClient
	}

	// No cookie jar either: nothing GitHub sets should ride on a later call.
	hc.Jar = nil
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirect }

	if hc.Timeout == 0 {
		hc.Timeout = defaultTimeout
	}

	return &Client{
		api: api, graphql: gql, token: opt.Token, repo: opt.Repo, owner: owner, name: name, http: hc,
		sleep: sleepContext,
	}, nil
}

// Repo is the owner/name the client acts on.
func (c *Client) Repo() string {
	return c.repo
}

func splitRepo(repo string) (owner, name string, ok bool) {
	if !repoPattern.MatchString(repo) || strings.Contains(repo, "..") {
		return "", "", false
	}

	owner, name, _ = strings.Cut(repo, "/")
	if name == "." {
		return "", "", false
	}

	return owner, name, true
}

// endpoint parses an API root. Only https is accepted, except on a loopback
// host, where httptest serves plain http. User info, a query and a fragment
// are refused: none has a place in an API root, and user info would be a
// second credential.
func endpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("does not parse")
	}

	switch {
	case u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return nil, errors.New("must be a plain URL")
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return nil, errors.New("must use https")
	}

	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""

	return u, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// call names a request in errors: the method and the path template.
type call struct {
	method string
	tmpl   string
}

func (k call) errorf(err error) error {
	return fmt.Errorf("github: %s %s: %w", k.method, k.tmpl, err)
}

// restURL is the API root joined with path, which the caller built from
// validated parts only.
func (c *Client) restURL(path string, query url.Values) *url.URL {
	u := *c.api
	u.Path += path
	u.RawQuery = query.Encode()

	return &u
}

// send makes one request and returns the status, the headers and the body,
// read under the cap. A response that says the token is rate limited is
// retried once after the wait it names. Nothing else is retried, so a write
// GitHub may have applied is never sent twice: a rate-limited request was
// refused before it was applied.
func (c *Client) send(ctx context.Context, k call, u *url.URL, payload any) (int, http.Header, []byte, error) {
	var data []byte

	if payload != nil {
		var err error
		if data, err = json.Marshal(payload); err != nil {
			return 0, nil, nil, k.errorf(err)
		}
	}

	status, header, body, err := c.sendOnce(ctx, k, u, data)
	if err != nil {
		return 0, nil, nil, err
	}

	wait, limited := rateLimitWait(status, header)
	if !limited {
		return status, header, body, nil
	}

	if err := c.sleep(ctx, wait); err != nil {
		return 0, nil, nil, k.errorf(err)
	}

	return c.sendOnce(ctx, k, u, data)
}

// rateLimitWait reports whether a response is GitHub's rate limit and how
// long to wait before retrying it. GitHub answers a secondary rate limit
// with 403 or 429 and a Retry-After header, and a spent primary limit with
// 403 and x-ratelimit-remaining 0. A 403 with neither is a permission error.
func rateLimitWait(status int, h http.Header) (time.Duration, bool) {
	switch {
	case status == http.StatusTooManyRequests:
	case status == http.StatusForbidden && (h.Get("Retry-After") != "" || h.Get("X-Ratelimit-Remaining") == "0"):
	default:
		return 0, false
	}

	secs, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))

	switch {
	case errors.Is(err, strconv.ErrRange):
		return retryMax, true
	case err != nil || secs < 0:
		return retryDefault, true
	case secs >= int(retryMax/time.Second):
		// Compared in seconds, so a large header cannot overflow.
		return retryMax, true
	}

	return time.Duration(secs) * time.Second, true
}

// sleepContext waits d, or until ctx is done.
func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("waiting out a rate limit: %w", ctx.Err())
	case <-t.C:
		return nil
	}
}

// sendOnce makes one request with data as its JSON body, or no body when
// data is nil. The response body is closed before it returns.
func (c *Client) sendOnce(ctx context.Context, k call, u *url.URL, data []byte) (int, http.Header, []byte, error) {
	var body io.Reader
	if data != nil {
		body = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, k.method, u.String(), body)
	if err != nil {
		return 0, nil, nil, k.errorf(errors.New("cannot build request"))
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("User-Agent", userAgent)

	if data != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		// url.Error holds the URL, which for a later page is one GitHub
		// chose; only the cause is kept.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}

		return 0, nil, nil, k.errorf(err)
	}
	defer func() { _ = resp.Body.Close() }()

	got, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return 0, nil, nil, k.errorf(errors.New("reading the response failed"))
	}

	if len(got) > maxBodyBytes {
		return 0, nil, nil, k.errorf(ErrTooLarge)
	}

	return resp.StatusCode, resp.Header, got, nil
}

// do sends one request, expects want and decodes the body into out unless
// out is nil.
func (c *Client) do(ctx context.Context, k call, path string, payload, out any, want int) error {
	status, _, data, err := c.send(ctx, k, c.restURL(path, nil), payload)
	if err != nil {
		return err
	}

	if status != want {
		return &StatusError{Method: k.method, Path: k.tmpl, Status: status}
	}

	if out == nil {
		return nil
	}

	if err := json.Unmarshal(data, out); err != nil {
		return k.errorf(ErrResponse)
	}

	return nil
}

// list reads every page of a REST list, handing each page's body to add.
func (c *Client) list(ctx context.Context, k call, path string, add func([]byte) error) error {
	next := c.restURL(path, url.Values{"per_page": {fmt.Sprint(perPage)}})

	for page := 1; ; page++ {
		status, header, data, err := c.send(ctx, k, next, nil)
		if err != nil {
			return err
		}

		if status != http.StatusOK {
			return &StatusError{Method: k.method, Path: k.tmpl, Status: status}
		}

		if err := add(data); err != nil {
			return k.errorf(ErrResponse)
		}

		link, err := nextLink(strings.Join(header.Values("Link"), ","))
		if err != nil {
			return k.errorf(err)
		}

		if link == "" {
			return nil
		}

		if page == maxPages {
			return k.errorf(ErrTooManyPages)
		}

		if next, err = c.sameHost(link); err != nil {
			return k.errorf(err)
		}
	}
}

// sameHost parses a pagination link and accepts it only on the API's own
// scheme and host, so the token goes nowhere GitHub's response points to.
func (c *Client) sameHost(link string) (*url.URL, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != c.api.Scheme || u.Host != c.api.Host || u.User != nil {
		return nil, ErrForeignLink
	}

	return u, nil
}
