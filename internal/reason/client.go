package reason

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// What every provider shares: one attempt is bounded in time and in bytes,
// and a rate limit or an overload is tried at most three times.
const (
	attemptTimeout = 5 * time.Minute
	maxResponse    = 4 << 20
	maxAttempts    = 3
	dialTimeout    = 30 * time.Second

	defaultRetryAfter = 5 * time.Second
	maxRetryAfter     = 60 * time.Second

	// maxCount is the largest token count model.json may carry; Verify
	// refuses a larger one, and a negative one, as malformed.
	maxCount = 1 << 30
)

// backoff is the wait before the second and the third attempt after an
// overload.
var backoff = [...]time.Duration{2 * time.Second, 8 * time.Second} //nolint:gochecknoglobals // fixed table, never written.

// tokenPattern bounds what the API's error type and request ID may be before
// they go into an error or a log line.
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`) //nolint:gochecknoglobals // compiled once, never written.

// errRedirect refuses every redirect, so the key goes nowhere a response
// points to.
var errRedirect = errors.New("redirect refused")

// errNotLoopback refuses a connection from an http client to an address
// that is not loopback (ADR 0010).
var errNotLoopback = errors.New("reason: an http base_url may only reach a loopback address")

// client is the transport both providers use: a direct connection to one
// URL, no proxy, no redirect, no cookie jar, a bounded body, the retry loop
// and one log line per call with no content.
type client struct {
	model string
	url   string
	http  *http.Client
	log   *slog.Logger
	sleep func(context.Context, time.Duration) error
	now   func() time.Time
}

func newClient(model, url string, log *slog.Logger) client {
	tr := directTransport()

	// An http URL is allowed only to a loopback name (pack.ValidBaseURL),
	// but localhost goes through the resolver, which a hosts file or a DNS
	// search rule could point elsewhere. The dialer checks the address it
	// connects to, so plain http never leaves the machine.
	if strings.HasPrefix(url, "http://") {
		d := &net.Dialer{Timeout: dialTimeout, KeepAlive: dialTimeout, Control: loopbackOnly}
		tr.DialContext = d.DialContext
	}

	return client{
		model: model, url: url, log: log,
		http: &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
			Jar:           nil,
			Timeout:       attemptTimeout,
		},
		sleep: sleepContext,
		now:   time.Now,
	}
}

// loopbackOnly is a net.Dialer Control: it refuses, before the connection is
// made, any address that is not a loopback IP.
func loopbackOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errNotLoopback
	}

	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return errNotLoopback
	}

	return nil
}

// directTransport is the default transport without a proxy: HTTPS_PROXY on a
// runner would otherwise route the key through that proxy.
func directTransport() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}
	}

	c := t.Clone()
	c.Proxy = nil

	return c
}

// wire is how one API is spoken: the headers a request carries, the header
// that names the request, and how an error status and a 200 are read. status
// and success return a wait as attempt does.
type wire struct {
	header   func(http.Header)
	idHeader string
	status   func(resp *http.Response, data []byte, id string, now time.Time) (Response, time.Duration, error)
	success  func(data []byte, id string) (Response, time.Duration, error)
}

// call sends body, retrying as w says, and logs the call once.
func (c *client) call(ctx context.Context, w wire, body []byte) (Response, error) {
	start := c.now()

	resp, attempts, err := c.retry(ctx, w, body)

	c.logCall(resp, err, attempts, c.now().Sub(start))

	return resp, err
}

func (c *client) retry(ctx context.Context, w wire, body []byte) (Response, int, error) {
	for attempt := 1; ; attempt++ {
		resp, wait, err := c.attempt(ctx, w, body)
		if err == nil || wait < 0 || attempt == maxAttempts {
			return resp, attempt, err
		}

		if wait == 0 {
			wait = backoff[attempt-1]
		}

		if err := c.sleep(ctx, wait); err != nil {
			return Response{}, attempt, &Error{Class: ClassTimeout, Status: 0, Type: "", RequestID: ""}
		}
	}
}

// attempt sends one request. wait says what to do on failure: below zero do
// not retry, zero back off, above zero wait that long.
func (c *client) attempt(ctx context.Context, w wire, body []byte) (Response, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return Response{}, -1, &Error{Class: ClassBadRequest, Status: 0, Type: "", RequestID: ""}
	}

	w.header(req.Header)
	req.Header.Set("content-type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return Response{}, -1, transportError(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	id := token(resp.Header.Get(w.idHeader))

	switch {
	case err != nil:
		return Response{}, -1, &Error{Class: classOfReadError(ctx), Status: resp.StatusCode, Type: "", RequestID: id}
	case len(data) > maxResponse:
		return Response{}, -1, &Error{Class: ClassInvalidOutput, Status: resp.StatusCode, Type: "", RequestID: id}
	case resp.StatusCode != http.StatusOK:
		return w.status(resp, data, id, c.now())
	}

	return w.success(data, id)
}

// retryAfter reads retry-after as seconds or as an HTTP date, capped at a
// minute; a missing or unreadable value waits five seconds.
func retryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)

	var d time.Duration

	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = max(t.Sub(now), 0)
	} else {
		return defaultRetryAfter
	}

	if d > maxRetryAfter {
		return maxRetryAfter
	}

	if d < time.Millisecond {
		return time.Millisecond
	}

	return d
}

func transportError(ctx context.Context, err error) error {
	if ctx.Err() != nil || isTimeout(err) {
		return &Error{Class: ClassTimeout, Status: 0, Type: "", RequestID: ""}
	}

	return &Error{Class: ClassNetwork, Status: 0, Type: "", RequestID: ""}
}

func classOfReadError(ctx context.Context) Class {
	if ctx.Err() != nil {
		return ClassTimeout
	}

	return ClassNetwork
}

func isTimeout(err error) bool {
	var ue *url.Error

	return errors.As(err, &ue) && ue.Timeout()
}

// count keeps a token count the API reports in 0..maxCount, so a hostile or
// buggy server cannot make model.json one that Verify refuses.
func count(n int) int {
	return min(max(n, 0), maxCount)
}

// token keeps s only if it is a short run of letters, digits, "-" and "_".
func token(s string) string {
	if tokenPattern.MatchString(s) {
		return s
	}

	return ""
}

func (c *client) logCall(resp Response, err error, attempts int, took time.Duration) {
	if c.log == nil {
		return
	}

	attrs := []any{
		slog.String("model", c.model),
		slog.String("request_id", resp.RequestID),
		slog.String("stop_reason", resp.StopReason),
		slog.Int("input_tokens", resp.Usage.InputTokens),
		slog.Int("output_tokens", resp.Usage.OutputTokens),
		slog.Int("cache_creation_input_tokens", resp.Usage.CacheCreationTokens),
		slog.Int("cache_read_input_tokens", resp.Usage.CacheReadTokens),
		slog.Int("attempts", attempts),
		slog.Duration("duration", took),
	}

	var me *Error
	if errors.As(err, &me) {
		if resp.RequestID == "" {
			attrs[1] = slog.String("request_id", me.RequestID)
		}

		c.log.Warn("reason: model call failed", append(attrs, slog.String("class", string(me.Class)))...)

		return
	}

	c.log.Info("reason: model call", attrs...)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("reason: %w", ctx.Err())
	case <-t.C:
		return nil
	}
}
