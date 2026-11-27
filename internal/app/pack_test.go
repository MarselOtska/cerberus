//go:build linux || darwin

package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
)

// TestScanWritesPack: the pack holds the change, the pull request's text and
// the configured model, with every secret gitleaks found masked, the body's
// copy too.
func TestScanWritesPack(t *testing.T) {
	t.Parallel()

	secret := fakeSecret(t)
	dir := t.TempDir()
	opt := scanOptions(secretRepo(t, secret, fakeSecret(t)), fakeTools(t, "zizmor", "actionlint"))
	opt.Pack = filepath.Join(dir, "pack.json")
	opt.PRTitleFile, opt.PRBodyFile = filepath.Join(dir, "title"), filepath.Join(dir, "body")
	writeTestFile(t, dir, "title", []byte("Edit the agents file"))
	writeTestFile(t, dir, "body", []byte("It sets "+secret+" for the agent."))

	if _, err := Scan(t.Context(), opt, &bytes.Buffer{}); err != nil {
		t.Fatalf("Scan: %v", err)
	}

	data, err := os.ReadFile(opt.Pack)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(data, []byte(secret)) {
		t.Errorf("pack.json holds a secret:\n%s", data)
	}

	p, err := pack.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if p.Model != config.DefaultModel || !pack.IsSHA(p.HeadSHA) || !pack.IsSHA(p.BaseSHA) ||
		p.Title.Raw() != "Edit the agents file" || !strings.HasPrefix(p.Body.Raw(), "It sets ") || !p.HasFile("AGENTS.md") {
		t.Errorf("pack lacks the change: %s", data)
	}

	if info, err := os.Stat(opt.Pack); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("pack.json mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}
}

// TestScanMasksPRText: a secret that is only in the title or the body, not in
// the change, is found by gitleaks and masked in the pack (T9).
func TestScanMasksPRText(t *testing.T) {
	t.Parallel()

	inTitle, inBody := fakeSecret(t), fakeSecret(t)
	dir := t.TempDir()
	opt := scanOptions(agentRepo(t), fakeTools(t, "zizmor", "actionlint"))
	opt.Pack = filepath.Join(dir, "pack.json")
	opt.PRTitleFile, opt.PRBodyFile = filepath.Join(dir, "title"), filepath.Join(dir, "body")
	writeTestFile(t, dir, "title", []byte("Use "+inTitle))
	writeTestFile(t, dir, "body", []byte("The key is "+inBody+" for now."))

	var out bytes.Buffer
	if _, err := Scan(t.Context(), opt, &out); err != nil {
		t.Fatalf("Scan: %v", err)
	}

	data, err := os.ReadFile(opt.Pack)
	if err != nil {
		t.Fatal(err)
	}

	for _, s := range []string{inTitle, inBody} {
		if bytes.Contains(data, []byte(s)) || strings.Contains(out.String(), s) {
			t.Errorf("a secret from the pull request's text was not masked:\n%s\n%s", data, out.String())
		}
	}

	p, err := pack.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if p.Title.Raw() != "Use "+review.Redacted || p.Body.Raw() != "The key is "+review.Redacted+" for now." {
		t.Errorf("title %q, body %q; want both masked", p.Title.Raw(), p.Body.Raw())
	}
}

func TestScanRefusesPack(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		setup func(t *testing.T, opt *ScanOptions, dir string)
		want  error
	}{
		{
			name:  "without scanners",
			setup: func(_ *testing.T, opt *ScanOptions, _ string) { opt.NoScanners = true },
			want:  ErrPackNeedsScanners,
		},
		{
			name: "body larger than GitHub allows",
			setup: func(t *testing.T, opt *ScanOptions, dir string) {
				t.Helper()
				opt.PRBodyFile = filepath.Join(dir, "body")
				writeTestFile(t, dir, "body", bytes.Repeat([]byte("x"), maxBodyFile+1))
			},
			want: ErrPRTextTooLarge,
		},
		{
			name: "title is a directory",
			setup: func(_ *testing.T, opt *ScanOptions, dir string) {
				opt.PRTitleFile = dir
			},
			want: ErrPRTextFile,
		},
		{
			name: "pack file taken",
			setup: func(t *testing.T, _ *ScanOptions, dir string) {
				t.Helper()
				writeTestFile(t, dir, "pack.json", []byte("theirs"))
			},
			want: os.ErrExist,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			opt := scanOptions(agentRepo(t), fakeTools(t, "zizmor", "actionlint"))
			opt.Pack = filepath.Join(dir, "pack.json")
			tc.setup(t, &opt, dir)

			if _, err := Scan(t.Context(), opt, &bytes.Buffer{}); !errors.Is(err, tc.want) {
				t.Fatalf("Scan = %v, want %v", err, tc.want)
			}

			if data, err := os.ReadFile(opt.Pack); err == nil && string(data) != "theirs" {
				t.Errorf("pack.json written on an error: %s", data)
			}
		})
	}
}
