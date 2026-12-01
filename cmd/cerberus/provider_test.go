package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/app"
	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/reason"
)

// Both keys are planted, so a provider that read the wrong one would send it.
const (
	plantedAnthropicKey = "planted-anthropic-key-not-real"
	plantedOpenAIKey    = "planted-openai-key-not-real"
)

// seen is what a stub server was sent: the host, the path, the key headers,
// and whether the Anthropic key showed up anywhere in a header or the body.
type seen struct {
	Host, Path, APIKey, Authorization string
	HasAnthropicKey                   bool
}

type recorder struct {
	mu   sync.Mutex
	reqs []seen
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	leaked := strings.Contains(string(body), plantedAnthropicKey)
	for _, vs := range r.Header {
		for _, v := range vs {
			leaked = leaked || strings.Contains(v, plantedAnthropicKey)
		}
	}

	rec.mu.Lock()
	rec.reqs = append(rec.reqs, seen{
		Host: r.Host, Path: r.URL.Path,
		APIKey: r.Header.Get("X-Api-Key"), Authorization: r.Header.Get("Authorization"),
		HasAnthropicKey: leaked,
	})
	rec.mu.Unlock()

	// A 400 is not retried, so each provider sends exactly one request.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, `{"error":{"type":"invalid_request_error","message":"stub"}}`)
}

func (rec *recorder) got() []seen {
	rec.mu.Lock()
	defer rec.mu.Unlock()

	return append([]seen(nil), rec.reqs...)
}

func review(t *testing.T, p reason.Provider) {
	t.Helper()

	req := reason.Request{System: "s", User: "u", Schema: []byte(`{"type":"object"}`), MaxTokens: 16}
	_, _ = p.Review(context.Background(), req)
}

// TestNewProviderKeys plants ANTHROPIC_API_KEY and OPENAI_API_KEY and checks
// that each provider sends its own key to its own host, and that the
// Anthropic key never reaches an OpenAI-compatible base_url. It sets the
// environment and http.DefaultTransport, so it does not run in parallel.
func TestNewProviderKeys(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", plantedAnthropicKey)
	t.Setenv("OPENAI_API_KEY", plantedOpenAIKey)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	//nolint:paralleltest // the parent sets the environment; a parallel subtest may not
	t.Run("openai on loopback gets the OpenAI key only", func(t *testing.T) {
		rec := &recorder{}
		srv := httptest.NewServer(rec)
		t.Cleanup(srv.Close)

		base := srv.URL + "/v1"
		p, err := newProvider(app.Target{Provider: pack.ProviderOpenAI, BaseURL: base, Model: "llama3.1:8b"}, log)
		if err != nil {
			t.Fatalf("newProvider: %v", err)
		}
		review(t, p)

		want := []seen{{
			Host: strings.TrimPrefix(srv.URL, "http://"), Path: "/v1/chat/completions",
			Authorization: "Bearer " + plantedOpenAIKey,
		}}
		if diff := cmp.Diff(want, rec.got()); diff != "" {
			t.Errorf("requests (-want +got):\n%s", diff)
		}
	})

	//nolint:paralleltest // the parent sets the environment; a parallel subtest may not
	t.Run("anthropic gets the Anthropic key at the Messages API", func(t *testing.T) {
		rec := &recorder{}
		srv := httptest.NewTLSServer(rec)
		t.Cleanup(srv.Close)

		// Every dial goes to the stub, which presents its own certificate for
		// the real host name, so the request the provider builds for
		// api.anthropic.com is caught here and nothing leaves the machine.
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		addr := srv.Listener.Addr().String()
		dialer := &net.Dialer{}
		old := http.DefaultTransport
		http.DefaultTransport = &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12},
		}
		t.Cleanup(func() { http.DefaultTransport = old })

		p, err := newProvider(app.Target{Model: "claude-opus-5-5"}, log)
		if err != nil {
			t.Fatalf("newProvider: %v", err)
		}
		review(t, p)

		want := []seen{{
			Host: "api.anthropic.com", Path: "/v1/messages",
			APIKey: plantedAnthropicKey, HasAnthropicKey: true,
		}}
		if diff := cmp.Diff(want, rec.got()); diff != "" {
			t.Errorf("requests (-want +got):\n%s", diff)
		}
	})

	t.Run("openai off this machine never falls back to the Anthropic key", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", "")

		_, err := newProvider(app.Target{Provider: pack.ProviderOpenAI, BaseURL: "https://api.openai.invalid/v1", Model: "gpt-5-mini"}, log)
		if !errors.Is(err, config.ErrOpenAIEnv) {
			t.Errorf("newProvider = %v, want %v", err, config.ErrOpenAIEnv)
		}
	})

	t.Run("openai on loopback with no OpenAI key sends no key", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", "")

		rec := &recorder{}
		srv := httptest.NewServer(rec)
		t.Cleanup(srv.Close)

		p, err := newProvider(app.Target{Provider: pack.ProviderOpenAI, BaseURL: srv.URL + "/v1", Model: "llama3.1:8b"}, log)
		if err != nil {
			t.Fatalf("newProvider: %v", err)
		}
		review(t, p)

		want := []seen{{Host: strings.TrimPrefix(srv.URL, "http://"), Path: "/v1/chat/completions"}}
		if diff := cmp.Diff(want, rec.got()); diff != "" {
			t.Errorf("requests (-want +got):\n%s", diff)
		}
	})
}
