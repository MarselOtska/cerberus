package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/reason"
)

// ReasonOptions is one model review of a pack.
type ReasonOptions struct {
	// Pack is the pack.json Analyze wrote.
	Pack string
	// Out is a new file to write model.json to.
	Out string
	// Provider makes the client for Endpoint, with the pack's model. The CLI
	// reads the key of that provider; tests pass a fake, so no test reaches
	// the network. An error, such as a missing key, writes nothing.
	Provider func(Target) (reason.Provider, error)
	// Endpoint is where this run lets the key and the pack go. It comes from
	// the Reason invocation, never from the pack (ADR 0010).
	Endpoint Endpoint
}

// Endpoint is a model endpoint the caller trusts: Anthropic (Provider "")
// or an OpenAI-compatible server at BaseURL (pack.ProviderOpenAI). Build one
// with ParseEndpoint.
type Endpoint struct {
	Provider string
	BaseURL  string
}

// ErrEndpoint means the --provider and --base-url flags do not name an
// endpoint: anthropic with no base URL, or openai with a base URL
// pack.ValidBaseURL accepts.
var ErrEndpoint = errors.New("--provider must be anthropic with no --base-url, or openai with a --base-url that is https, or http to localhost, 127.0.0.1 or ::1")

// ErrEndpointMismatch means the pack names another provider or base URL
// than the run allows. Analyze wrote the pack and holds no secret; it does
// not choose where the key goes.
var ErrEndpointMismatch = errors.New("the pack names another model endpoint than --provider and --base-url")

// ParseEndpoint checks the Reason invocation's own endpoint flags.
func ParseEndpoint(provider, baseURL string) (Endpoint, error) {
	switch provider {
	case "anthropic":
		if baseURL == "" {
			return Endpoint{}, nil
		}
	case pack.ProviderOpenAI:
		if pack.ValidBaseURL(baseURL) {
			return Endpoint{Provider: pack.ProviderOpenAI, BaseURL: baseURL}, nil
		}
	}
	return Endpoint{}, ErrEndpoint
}

// Target is the model endpoint the run allows, with the pack's model:
// Anthropic (Provider "") or an OpenAI-compatible server at BaseURL
// (pack.ProviderOpenAI, ADR 0010). Reason builds it only for a pack that
// names the same endpoint.
type Target struct {
	Provider string
	BaseURL  string
	Model    string
}

// Reason reads the pack, asks the model and writes model.json. A model that
// does not answer is not an error: model.json then says it was unavailable
// and why, and the run goes on without it (D6). An error means nothing was
// written: the pack was unreadable, malformed, larger than the token budget
// or named another endpoint than opt.Endpoint, Out could not be created, or
// the message could not be built.
func Reason(ctx context.Context, opt ReasonOptions, stdout io.Writer) error {
	p, err := readPack(opt.Pack)
	if err != nil {
		return err
	}

	// The pack must name the endpoint this run allows, checked before any
	// key is read. The client is built from the run's endpoint, not the pack.
	if p.Provider != opt.Endpoint.Provider || p.BaseURL != opt.Endpoint.BaseURL {
		return fmt.Errorf("reason: %w", ErrEndpointMismatch)
	}
	prov, err := opt.Provider(Target{Provider: opt.Endpoint.Provider, BaseURL: opt.Endpoint.BaseURL, Model: p.Model})
	if err != nil {
		return fmt.Errorf("reason: %w", err)
	}

	// Created before the call, so a path that is taken costs no request.
	out, err := createNew(opt.Out)
	if err != nil {
		return fmt.Errorf("reason: output file: %w", err)
	}

	res, err := reason.Review(ctx, prov, p)
	if err == nil {
		var data []byte
		if data, err = res.Encode(); err == nil {
			err = writeAndClose(out, data)
			out = nil
		}
	}

	if err != nil {
		if out != nil {
			_ = out.Close()
		}

		_ = os.Remove(opt.Out)

		return fmt.Errorf("reason: %w", err)
	}

	// The status, the class and the count are Cerberus's own words, never
	// the model's or the pull request's.
	if res.Status == reason.StatusOK {
		_, err = fmt.Fprintf(stdout, "reason: %s, %d findings, %d dropped\n", res.Status, len(res.Output.Findings), res.Output.Dropped)
	} else {
		_, err = fmt.Fprintf(stdout, "reason: %s (%s)\n", res.Status, res.Class)
	}

	if err != nil {
		return fmt.Errorf("reason: %w", err)
	}

	return nil
}

// readPack opens and decodes pack.json, which Decode caps at pack.MaxInput.
func readPack(path string) (pack.Pack, error) {
	//nolint:gosec // G304: the path is the caller's flag.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return pack.Pack{}, fmt.Errorf("reason: pack: %w", pathless(err))
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return pack.Pack{}, fmt.Errorf("reason: pack: %w", pathless(err))
	}

	if !info.Mode().IsRegular() {
		return pack.Pack{}, fmt.Errorf("reason: %w", pack.ErrMalformed)
	}

	p, err := pack.Decode(f)
	if err != nil {
		return pack.Pack{}, fmt.Errorf("reason: %w", err)
	}

	return p, nil
}
