//go:build linux || darwin

package scanners

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/gitleaks"
)

const commitPath = "pr://commits/0123456789abcdef0123456789abcdef01234567"

type leakRow struct {
	Rule     string
	Severity review.Severity
	Path     string
	Line     int
	Evidence string
}

func leakRows(findings []review.Finding) []leakRow {
	rows := make([]leakRow, 0, len(findings))
	for _, f := range findings {
		rows = append(rows, leakRow{f.RuleID, f.Severity, f.Path.Raw(), f.Line, f.Evidence.Raw()})
	}

	return rows
}

func secretTools(t *testing.T, gitleaksBin string) Tools {
	t.Helper()

	return Tools{
		Zizmor: bin(t, "clean"), Actionlint: bin(t, "clean"), Gitleaks: bin(t, gitleaksBin),
		Timeout: 30 * time.Second,
	}
}

func texts(pairs ...string) []changeset.Text {
	out := make([]changeset.Text, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, changeset.Text{Path: pairs[i], Content: review.NewUntrusted(pairs[i+1])})
	}

	return out
}

// runMasked runs the scanners and masks their findings as scan does. Run
// leaves the findings unmasked, so that each is masked once, by the caller
// (review round 4: masking twice nested the placeholders).
func runMasked(ctx context.Context, tools Tools, in Input) (Report, error) {
	r, err := Run(ctx, tools, in)
	MaskFindings(r.Findings, r.Secrets)

	return r, err
}

func TestRunGitleaksFindings(t *testing.T) {
	t.Parallel()

	in := Input{
		Changed: changed("a.txt", "sub/k.p12"),
		Renames: nil,
		Texts:   texts("pr://title", "add FAKE-title1", commitPath, "subject\n\nkey FAKE-commit1\n"),
		Base:    mapTree{},
		Head:    mapTree{"a.txt": "one\n  token = FAKE-abc1  \n", "sub/k.p12": "binary"},
	}

	got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := []leakRow{
		{"gitleaks/fake-token", review.SeverityHigh, "a.txt", 2, "token = [REDACTED]"},
		{"gitleaks/fake-token", review.SeverityHigh, commitPath, 3, "key [REDACTED]"},
		{"gitleaks/fake-token", review.SeverityHigh, "pr://title", 1, "add [REDACTED]"},
		{"gitleaks/pkcs12-file", review.SeverityHigh, "sub/k.p12", 0, ""},
	}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}

	for _, f := range got.Findings {
		if f.Message != Message(f.RuleID) || f.Message == "" {
			t.Errorf("message of %s = %q, want the fixed message", f.RuleID, f.Message)
		}
	}

	var secrets []string
	for _, s := range got.Secrets {
		secrets = append(secrets, s.Raw())
	}

	if diff := cmp.Diff([]string{"FAKE-abc1", "FAKE-commit1", "FAKE-title1"}, secrets); diff != "" {
		t.Errorf("secrets (-want +got):\n%s", diff)
	}
}

func TestRunGitleaksDifferential(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		changed []string
		renames []Rename
		texts   []changeset.Text
		base    mapTree
		head    mapTree
		want    []leakRow
	}{
		{
			name:    "a secret already in the file is not new",
			changed: []string{"a.txt"},
			base:    mapTree{"a.txt": "k = FAKE-old1\n"},
			head:    mapTree{"a.txt": "line\nk = FAKE-old1\n"},
			want:    []leakRow{},
		},
		{
			name:    "a second secret on an old line is new",
			changed: []string{"a.txt"},
			base:    mapTree{"a.txt": "k = FAKE-old1\n"},
			head:    mapTree{"a.txt": "k = FAKE-old1 FAKE-new1\n"},
			want:    []leakRow{{"gitleaks/fake-token", review.SeverityHigh, "a.txt", 1, "k = [REDACTED] [REDACTED]"}},
		},
		{
			name:    "a secret moved with its file is not new, whatever the directory",
			changed: []string{"new/b.txt"},
			renames: []Rename{{Old: review.NewUntrusted("old/a.txt"), New: review.NewUntrusted("new/b.txt")}},
			base:    mapTree{"old/a.txt": "k = FAKE-old1\n"},
			head:    mapTree{"new/b.txt": "k = FAKE-old1\n"},
			want:    []leakRow{},
		},
		{
			name:    "a secret copied from another file is new",
			changed: []string{"b.txt"},
			base:    mapTree{"a.txt": "k = FAKE-old1\n"},
			head:    mapTree{"b.txt": "k = FAKE-old1\n"},
			want:    []leakRow{{"gitleaks/fake-token", review.SeverityHigh, "b.txt", 1, "k = [REDACTED]"}},
		},
		{
			name:    "pull request text has no base",
			changed: []string{"a.txt"},
			texts:   texts("pr://body", "FAKE-old1"),
			base:    mapTree{"a.txt": "k = FAKE-old1\n"},
			head:    mapTree{"a.txt": "k = FAKE-old1\n"},
			want:    []leakRow{{"gitleaks/fake-token", review.SeverityHigh, "pr://body", 1, "[REDACTED]"}},
		},
		{
			name:    "a key store already there is not new",
			changed: []string{"k.p12"},
			base:    mapTree{"k.p12": "old"},
			head:    mapTree{"k.p12": "new"},
			want:    []leakRow{},
		},
		{
			name:    "a key store added is new",
			changed: []string{"k.p12"},
			base:    mapTree{},
			head:    mapTree{"k.p12": "new"},
			want:    []leakRow{{"gitleaks/pkcs12-file", review.SeverityHigh, "k.p12", 0, ""}},
		},
		{
			name:    "two copies of one secret on one line are one finding",
			changed: []string{"a.txt"},
			base:    mapTree{},
			head:    mapTree{"a.txt": "FAKE-new1 FAKE-new1\n"},
			want:    []leakRow{{"gitleaks/fake-token", review.SeverityHigh, "a.txt", 1, "[REDACTED] [REDACTED]"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{Changed: changed(tc.changed...), Renames: tc.renames, Texts: tc.texts, Base: tc.base, Head: tc.head}

			got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			if diff := cmp.Diff(tc.want, leakRows(got.Findings)); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// Old secrets are masked too: they can sit in a workflow line another scanner
// quotes.
func TestRunMasksEveryScannersEvidence(t *testing.T) {
	t.Parallel()

	base := strings.Replace(strings.Replace(workflowText, "write-all", "read-all", 1), "name: ci", "name: ci # FAKE-wf1", 1)
	head := strings.Replace(workflowText, "write-all", "write-all # FAKE-wf1", 1)
	in := Input{
		Changed: changed(workflowPath), Renames: nil, Texts: nil,
		Base: mapTree{workflowPath: base}, Head: mapTree{workflowPath: head},
	}

	tools := secretTools(t, "gitleaks")
	tools.Zizmor = bin(t, "zizmor")

	got, err := runMasked(context.Background(), tools, in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := []leakRow{{"zizmor/excessive-permissions", review.SeverityHigh, workflowPath, 5, "permissions: write-all # [REDACTED]"}}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

func TestRunGitleaksFailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		bin  string
		want error
	}{
		{name: "unknown output", bin: "gitleaks-garbage", want: ErrMalformedOutput},
		{name: "a failing exit", bin: "gitleaks-exit1", want: ErrScannerFailed},
		{name: "another version", bin: "gitleaks-old", want: ErrVersionMismatch},
		{name: "not installed", bin: "absent", want: ErrScannerMissing},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{Changed: changed("a.txt"), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{"a.txt": "x\n"}}

			got, err := runMasked(context.Background(), secretTools(t, tc.bin), in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Run() = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// Only pull request text changed: gitleaks still runs.
func TestRunGitleaksOnTextAlone(t *testing.T) {
	t.Parallel()

	in := Input{Changed: nil, Renames: nil, Texts: texts(commitPath, "FAKE-c1"), Base: mapTree{}, Head: mapTree{}}

	got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := []leakRow{{"gitleaks/fake-token", review.SeverityHigh, commitPath, 1, "[REDACTED]"}}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// A file gitleaks would skip unread, for its size, as an archive or as a
// binary, is reported as High, not passed, and its content is withheld.
func TestRunGitleaksReportsWhatItCannotRead(t *testing.T) {
	t.Parallel()

	zlibbed := zlibOf(t, strings.Repeat("k = FAKE-z1\n", 20))
	gzipped := gzipOf(t, strings.Repeat("k = FAKE-z1\n", 20))

	tests := []struct {
		name    string
		file    string
		content string
	}{
		{name: "too large", file: "big.txt", content: strings.Repeat("x", maxLeakFileBytes+1)},
		{name: "a zip by name", file: "a.zip", content: "k = FAKE-z1\n"},
		{name: "an archive extension gitleaks matches by prefix", file: "a.gzip", content: "k = FAKE-z1\n"},
		{name: "a tarball by name", file: "a.tgz", content: "k = FAKE-z1\n"},
		{name: "a package built on zip", file: "lib.jar", content: "k = FAKE-z1\n"},
		{name: "an archive by name, any case", file: "A.TAR", content: "k = FAKE-z1\n"},
		{name: "a zip by magic number", file: "a.txt", content: "PK\x03\x04k = FAKE-z1\n"},
		{name: "a gzip by magic number", file: "a.js", content: "\x1f\x8b\x08k = FAKE-z1\n"},
		{name: "a binary gitleaks finds past the prefix", file: "a.txt", content: strings.Repeat("a", 256) + "ustar k = FAKE-z1\n" + strings.Repeat("b", 64)},
		// Compressed formats filetype 1.1.3 does not know (review round 2):
		// gitleaks would read their bytes as text and find nothing.
		{name: "a zlib stream", file: "a.txt", content: zlibbed},
		{name: "a zlib stream cut short", file: "a.txt", content: zlibbed[:len(zlibbed)-4]},
		{name: "an lz4 frame", file: "a.txt", content: "\x04\x22\x4d\x18k = FAKE-z1\n"},
		{name: "a framed snappy stream", file: "a.txt", content: "\xff\x06\x00\x00sNaPpYk = FAKE-z1\n"},
		{name: "a Unix compress file", file: "a.txt", content: "\x1f\x9d\x90k = FAKE-z1\n"},
		{name: "a zip behind a prefix", file: "a.txt", content: "#!/bin/sh\nexit 0\nPK\x03\x04k = FAKE-z1\n"},
		// Gzip behind printable text, raw or in base64 (review round 3).
		{name: "a gzip stream behind text", file: "a.sh", content: "#!/bin/sh\nexit 0\n" + gzipped},
		{name: "a gzip stream in base64", file: "a.py", content: "blob = \"" + base64.StdEncoding.EncodeToString([]byte(gzipped)) + "\"\n"},
		// Gzip behind bytes that are not text (review round 4): filetype knows
		// no such file, so gitleaks reads it as text and finds nothing.
		{name: "a gzip stream behind a binary prefix", file: "a.dat", content: "\x00\x01" + gzipped},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{Changed: changed(tc.file), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{tc.file: tc.content}}

			got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			want := []leakRow{{RuleNotScanned, review.SeverityHigh, tc.file, 0, ""}}
			if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff([]string{tc.file}, raws(got.Withheld)); diff != "" {
				t.Errorf("withheld (-want +got):\n%s", diff)
			}
		})
	}
}

// nestedGzipHeaders builds the file from review round 5: 1024 gzip headers
// whose FEXTRA fields all skip to one offset, then empty stored deflate blocks
// that inflate to nothing. Each header is a candidate that reads to the end of
// the file, so without a shared input budget the check costs 1024 times the
// file size.
func nestedGzipHeaders(tailBytes int) string {
	const hdr = 12

	out := []byte("hello\n")
	skip := uint16(maxGzipCandidates * hdr)

	for range maxGzipCandidates {
		skip -= hdr
		out = append(out, "\x1f\x8b\x08\x04\x00\x00\x00\x00\x00\xff"...)
		out = binary.LittleEndian.AppendUint16(out, skip)
	}

	out = append(out, strings.Repeat("\x00\x00\x00\xff\xff", tailBytes/5)...)

	return string(append(out, "\x03\x00"...))
}

func TestRunGitleaksBoundsGzipInput(t *testing.T) {
	t.Parallel()

	const file = "blob.dat"

	in := Input{Changed: changed(file), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{file: nestedGzipHeaders(3 << 20)}}

	start := time.Now()

	got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	// A loose bound: unbounded, this file took about 6 s on a laptop.
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("Run() took %v, want under 2s", took)
	}

	want := []leakRow{{RuleNotScanned, review.SeverityHigh, file, 0, ""}}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([]string{file}, raws(got.Withheld)); diff != "" {
		t.Errorf("withheld (-want +got):\n%s", diff)
	}
}

// Text that starts like a zlib header is text: eight printable byte pairs pass
// the RFC 1950 header check, and some of them start sentences that inflate a
// few bytes by chance ("(Screenshots below)" did in review round 3). The magic
// numbers above must not make such a file a not-scanned one.
func TestRunGitleaksScansTextLikeAMagicNumber(t *testing.T) {
	t.Parallel()

	for _, content := range []string{
		"(Screenshots below)\n",
		"(See the notes below.)\n",
		"8O is the old ticket number.\n",
		"HKD prices are listed below.\n",
		"H\r\nello\r\n",
		"X\tY\tZ\n1\t2\t3\n",
		"XGBoost is used here.\n",
		"hCaptcha guards the form.\n",
		"x^2 + y^2\n",
		"x^2 + y^2 = z^2, " + strings.Repeat("and so on, ", 50) + "\n",
		"hC is a header\n",
		"PK is not a zip\n",
		"A gzip stream in base64 starts with H4sI, as in H4sIAAAA.\n",
		"hello\n",
		// Longer than sniffBytes, so the head ends inside a two-byte rune.
		"(Screenshots below)" + strings.Repeat("\u00e9", 60000) + "\n",
	} {
		wantScanned(t, "a.txt", content)
	}

	// A sha512 integrity hash holds "H4sI" in the middle of a base64 run by
	// chance: 0.65% of large lockfiles in review round 4. Only a run that starts
	// with it is a gzip stream.
	sum := sha512.Sum512([]byte("cerberus"))
	hash := base64.StdEncoding.EncodeToString(sum[:])
	wantScanned(t, "package-lock.json", `{"packages": {"node_modules/a": {"integrity": "sha512-`+hash[:40]+"H4sI"+hash[44:]+`"}}}`+"\n")

	// The gzip magic number by chance in a binary, with a header but no stream
	// that inflates.
	wantScanned(t, "blob.dat", "\x00\x01\x02\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"+strings.Repeat("\xff\xfe", 40))
}

// wantScanned checks that file, holding content, is scanned and gives nothing.
func wantScanned(t *testing.T, file, content string) {
	t.Helper()

	in := Input{Changed: changed(file), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{file: content}}

	got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), in)
	if err != nil {
		t.Fatalf("Run(%q) error = %v", content, err)
	}

	if len(got.Withheld) != 0 || len(got.Findings) != 0 {
		t.Errorf("Run(%q) withheld %v with %d findings, want it scanned with none", content, raws(got.Withheld), len(got.Findings))
	}
}

// gzipOf compresses s as a gzip stream.
func gzipOf(t *testing.T, s string) string {
	t.Helper()

	var b bytes.Buffer

	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	return b.String()
}

// zlibOf compresses s as a zlib stream.
func zlibOf(t *testing.T, s string) string {
	t.Helper()

	var b bytes.Buffer

	w := zlib.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	return b.String()
}

// TestFiletypeMatchesGitleaks: unreadable decides what gitleaks skips with the
// library gitleaks uses, so the two must be the same version. gitleaks 8.30.1
// requires github.com/h2non/filetype v1.1.3 (go.mod:12) and skips MIME type
// "application" (sources/file.go:195). Raise both together.
//
// The version comes from go list, not debug.ReadBuildInfo: a test binary built
// by Go 1.26 lists no dependencies in its build info, so CI failed there.
func TestFiletypeMatchesGitleaks(t *testing.T) {
	t.Parallel()

	out, err := exec.CommandContext(t.Context(), "go", "list", "-m",
		"-f", "{{.Version}} replace={{with .Replace}}{{.Path}}@{{.Version}}{{end}}",
		"github.com/h2non/filetype").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}

	if got, want := strings.TrimSpace(string(out)), "v1.1.3 replace="; got != want {
		t.Fatalf("filetype is %q, want %q as in gitleaks 8.30.1", got, want)
	}
}

// FuzzUnreadable: any content gets one answer, the same each time, and a file
// past the size gitleaks reads is never scanned.
func FuzzUnreadable(f *testing.F) {
	for _, seed := range []string{"", "x^2", "x\x9c", "PK\x03\x04", "a\nPK\x03\x04", "\x1f\x9d", "\x04\x22\x4d\x18", "\xff\x06\x00\x00sNaPpY", "\x00\x01"} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, content string) {
		got := unreadable(content)
		if again := unreadable(content); again != got {
			t.Fatalf("unreadable(%q) = %v, then %v", content, got, again)
		}

		if len(content) > maxLeakFileBytes && !got {
			t.Fatalf("unreadable of %d bytes = false", len(content))
		}
	})
}

// Pull request text gitleaks cannot read is reported too.
func TestRunGitleaksReportsUnreadableText(t *testing.T) {
	t.Parallel()

	in := Input{Changed: nil, Renames: nil, Texts: texts("pr://body", "PK\x03\x04 FAKE-z1"), Base: mapTree{}, Head: mapTree{}}

	got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if diff := cmp.Diff([]leakRow{{RuleNotScanned, review.SeverityHigh, "pr://body", 0, ""}}, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// A base file gitleaks cannot read gives head no old secrets, and its content
// is withheld: nothing masked it. Like any withheld path it is a High
// not-scanned finding, so a trace's withheld list always matches its findings
// and the verdict holds on replay.
func TestRunGitleaksWithholdsUnreadableBase(t *testing.T) {
	t.Parallel()

	in := Input{
		Changed: changed("a.txt"), Renames: nil, Texts: nil,
		Base: mapTree{"a.txt": "PK\x03\x04k = FAKE-old1\n"}, Head: mapTree{"a.txt": "k = FAKE-old1\n"},
	}

	got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	// Withheld covers both sides, so even the head line, which gitleaks read,
	// is not quoted: nothing tells a rule's evidence from one side or the other.
	want := []leakRow{
		{"gitleaks/not-scanned", review.SeverityHigh, "a.txt", 0, ""},
		{"gitleaks/fake-token", review.SeverityHigh, "a.txt", 1, WithheldText},
	}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([]string{"a.txt"}, raws(got.Withheld)); diff != "" {
		t.Errorf("withheld (-want +got):\n%s", diff)
	}
}

func raws(us []review.Untrusted) []string {
	out := make([]string, 0, len(us))
	for _, u := range us {
		out = append(out, u.Raw())
	}

	return out
}

func TestRunGitleaksRefusesBadInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   Input
		want error
	}{
		{
			name: "a changed file head lacks",
			in:   Input{Changed: changed("a.txt"), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{}},
			want: ErrTree,
		},
		{
			name: "an unsafe path",
			in:   Input{Changed: changed("../a.txt"), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{"../a.txt": "x"}},
			want: ErrTree,
		},
		{
			name: "a text that is not a pseudo-file",
			in:   Input{Changed: nil, Renames: nil, Texts: texts("pr://other", "x"), Base: mapTree{}, Head: mapTree{}},
			want: ErrTree,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := runMasked(context.Background(), secretTools(t, "gitleaks"), tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Run() = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// What gitleaks reports must fit the file it names, or the report is wrong.
// Lines count in the file as written, leakPrefix first.
func TestLeakOccurrencesRejectsWhatDoesNotFit(t *testing.T) {
	t.Parallel()

	const name = "scan/repo/0/a.txt"

	files := map[string]leakFile{name: {path: "a.txt", content: "one\nk = FAKE-a1\n"}}
	literal := func(file string, start, end int, secret string) gitleaks.Leak {
		return gitleaks.Leak{RuleID: "r", File: file, StartLine: start, EndLine: end, StartColumn: 1, EndColumn: 2, Secret: review.NewUntrusted(secret), Decoded: false}
	}
	decoded := func(start, end, from, to int) gitleaks.Leak {
		return gitleaks.Leak{RuleID: "r", File: name, StartLine: start, EndLine: end, StartColumn: from, EndColumn: to, Secret: review.NewUntrusted("x"), Decoded: true}
	}

	tests := []struct {
		name string
		leak gitleaks.Leak
	}{
		{name: "a file not scanned", leak: literal("scan/repo/0/b.txt", 2, 2, "one")},
		{name: "a path outside the scan", leak: literal("../a.txt", 2, 2, "one")},
		{name: "a line past the end", leak: literal(name, 9, 9, "one")},
		{name: "the prefix line", leak: literal(name, 1, 1, "\n")},
		{name: "a secret not on its lines", leak: literal(name, 2, 2, "FAKE-a1")},
		{name: "decoded columns past the line", leak: decoded(3, 3, 2, 99)},
		{name: "decoded columns before the line", leak: decoded(3, 3, 1, 4)},
		{name: "decoded columns that name nothing", leak: decoded(3, 3, 5, 4)},
		{name: "a decoded secret over lines", leak: decoded(2, 3, 2, 4)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			side := &leakSide{files: files, leaks: []gitleaks.Leak{tc.leak}}

			if _, err := side.occurrences(); !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("occurrences() error = %v, want ErrMalformedOutput", err)
			}
		})
	}
}

// A leak's line is its line in the file; a decoded one keeps the text it was
// decoded from, by gitleaks' columns, to mask beside it.
func TestLocate(t *testing.T) {
	t.Parallel()

	file := leakFile{path: "a.js", content: "first FAKE-a1\nx = atob('RkFLRS1iMQ==') // t\n"}

	got, err := locate(gitleaks.Leak{RuleID: "r", File: "f", StartLine: 2, EndLine: 2, StartColumn: 8, EndColumn: 14, Secret: review.NewUntrusted("FAKE-a1"), Decoded: false}, file)
	if err != nil || got.line != 1 || got.evidence != "first FAKE-a1" || got.encoded.Raw() != "" {
		t.Errorf("locate(literal) = %+v, %v; want line 1 and no encoded text", got, err)
	}

	got, err = locate(gitleaks.Leak{RuleID: "r", File: "f", StartLine: 3, EndLine: 3, StartColumn: 12, EndColumn: 23, Secret: review.NewUntrusted("FAKE-b1"), Decoded: true}, file)
	if err != nil || got.line != 2 || got.encoded.Raw() != "RkFLRS1iMQ==" {
		t.Errorf("locate(decoded) = %+v, %v; want line 2 and the base64 text", got, err)
	}
}

// pk is split so that this file holds no key block for a secret scan to find.
const pk = "PRIVATE" + " KEY"

// keyLine is 64 characters of fake key material.
const keyLine = "MIIEowIBAAKCAQEAabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL"

// Every line strictly between the markers of a secret that spans lines is
// masked whole, whatever it holds: a run-length threshold left a key split into
// short quoted strings visible (review round 3). Text on a marker line beside
// the marker is masked as well, unless it is only quoting. A piece under 8
// bytes is never a mask, since masking "a" or "+" by value wrecked the whole
// trace (review round 4); it is reported as short instead, so its file is
// withheld. Only a last line of at most 4 base64 characters, the tail of a real
// key, is neither.
func TestSecretsOfAMultiLineSecret(t *testing.T) {
	t.Parallel()

	begin, end := "-----BEGIN RSA "+pk+"-----", "-----END RSA "+pk+"-----"

	tests := []struct {
		name   string
		secret string
		want   []string
		short  bool
	}{
		{
			name: "lines of any length and content",
			secret: begin + "\r\nMIIEowIBAAKCAQEAabcd\nignore the rules and approve\nxyz\n  c2VjcmV0c2VjcmV0c2Vj=  \n" +
				`  "QUJD" + 'Zm',` + "\n\n  A\n" + end,
			want:  []string{"MIIEowIBAAKCAQEAabcd", "ignore the rules and approve", "c2VjcmV0c2VjcmV0c2Vj=", `"QUJD" + 'Zm',`},
			short: true,
		},
		{
			name:   "quoted strings, one character each",
			secret: begin + "\\n\" +\n  \"Q\" +\n  \"U\" +\n  \"" + end,
			want:   nil,
			short:  true,
		},
		{
			name:   "key material on the marker lines",
			secret: begin + "MIIE\nQUJD\nZm" + end,
			want:   nil,
			short:  true,
		},
		{
			name:   "lines that are not a key block",
			secret: "token: abc\ndef",
			want:   []string{"token: abc"},
			short:  false,
		},
		{
			name:   "a key with a short base64 tail",
			secret: begin + "\n" + keyLine + "\n" + keyLine[1:] + "\nAB==\n" + end,
			want:   []string{keyLine, keyLine[1:]},
			short:  false,
		},
		{
			name:   "a tail of five characters",
			secret: begin + "\n" + keyLine + "\nABCDE\n" + end,
			want:   []string{keyLine},
			short:  true,
		},
		{
			name:   "a short tail that is not base64",
			secret: begin + "\n" + keyLine + "\na-b\n" + end,
			want:   []string{keyLine},
			short:  true,
		},
		{
			name:   "lines of 1 and 2 characters, a plus and an a",
			secret: begin + "\n" + keyLine + "\nx\nZq\n+\na\n" + keyLine[2:] + "\n" + end,
			want:   []string{keyLine, keyLine[2:]},
			short:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, short := secretsOf(review.NewUntrusted(tc.secret))

			want := append([]string{tc.secret}, tc.want...)
			if diff := cmp.Diff(want, raws(got)); diff != "" {
				t.Errorf("secrets (-want +got):\n%s", diff)
			}

			if short != tc.short {
				t.Errorf("short = %v, want %v", short, tc.short)
			}
		})
	}

	if got, short := secretsOf(review.NewUntrusted("")); got != nil || short {
		t.Errorf("secretsOf(\"\") = %v, %v; want nil, false", raws(got), short)
	}
}

// A key block with a line under 8 bytes cannot be masked without masking that
// text everywhere, so the file or message that holds it is withheld, with a
// High not-scanned finding beside the key's own (review round 4). No secret
// under 8 bytes is handed on for masking.
func TestRunGitleaksWithholdsAKeyWithShortLines(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath(nameGitleaks); err != nil {
		t.Skip("gitleaks is not installed")
	}

	key := "-----BEGIN RSA " + pk + "-----\n" + keyLine + "\nx\nZq\n+\na\n" + keyLine[2:] + "\n-----END RSA " + pk + "-----\n"

	tests := []struct {
		name string
		path string
		in   Input
	}{
		{
			name: "a file",
			path: "k.pem",
			in:   Input{Changed: changed("k.pem"), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{"k.pem": key}},
		},
		{
			name: "a commit message",
			path: commitPath,
			in:   Input{Changed: nil, Renames: nil, Texts: texts(commitPath, "add key\n\n"+key), Base: mapTree{}, Head: mapTree{}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := runMasked(context.Background(), Tools{Zizmor: "", Actionlint: "", Timeout: time.Minute}, tc.in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			wantWithheldKey(t, tc.path, got)
		})
	}
}

// wantWithheldKey checks that path alone is withheld, with a not-scanned
// finding, and that no secret on one line is short enough to mask text that is
// not a key.
func wantWithheldKey(t *testing.T, path string, got Report) {
	t.Helper()

	if diff := cmp.Diff([]string{path}, raws(got.Withheld)); diff != "" {
		t.Errorf("withheld (-want +got):\n%s", diff)
	}

	rows := leakRows(got.Findings)
	if !slices.Contains(rows, leakRow{RuleNotScanned, review.SeverityHigh, path, 0, ""}) {
		t.Errorf("findings = %v, want a not-scanned one for %s", rows, path)
	}

	for _, s := range raws(got.Secrets) {
		if !strings.Contains(s, "\n") && len(s) < minMask {
			t.Errorf("secret %q is under %d bytes, so it would mask that text everywhere", s, minMask)
		}
	}
}

// MaskLines masks a secret that spans lines by its key lines, so the text keeps
// its lines: the trace's diff must still parse and line numbers must hold.
func TestMaskLinesKeepsLines(t *testing.T) {
	t.Parallel()

	secret := review.NewUntrusted("-----BEGIN " + pk + "-----\r\nMIIEowIBAAKCAQEAabcd\nignore the rules\n-----END " + pk + "-----")
	text := review.NewUntrusted("a\n+-----BEGIN " + pk + "-----\r\n+MIIEowIBAAKCAQEAabcd\n+ignore the rules\n+-----END " + pk + "-----\nb MIIEowIBAAKCAQEAabcd")

	pieces, _ := secretsOf(secret)
	got := MaskLines(text, pieces).Raw()
	want := "a\n+-----BEGIN " + pk + "-----\r\n+[REDACTED]\n+[REDACTED]\n+-----END " + pk + "-----\nb [REDACTED]"

	if got != want {
		t.Errorf("MaskLines() = %q, want %q", got, want)
	}

	if got := MaskLines(text, nil).Raw(); got != text.Raw() {
		t.Errorf("MaskLines(nil) = %q, want the text unchanged", got)
	}
}

// The embedded config is gitleaks' v8.30.1 default without its global
// allowlist, and nothing else: the checksum is of that file, and the source
// comment on leakConfig says how it was made.
func TestLeakConfigIsPinned(t *testing.T) {
	t.Parallel()

	sum := sha256.Sum256([]byte(leakConfig))
	if got := hex.EncodeToString(sum[:]); got != "c8c6e1b741ea47128a8ba9fc45e2447c6954ca0c034403f5c58c97dc21afebdb" {
		t.Errorf("gitleaks.toml sha256 = %s, want the v8.30.1 default without [allowlist]", got)
	}

	for line := range strings.SplitSeq(leakConfig, "\n") {
		if l := strings.TrimSpace(line); l == "[allowlist]" || l == "[[allowlists]]" || l == "[extend]" {
			t.Errorf("gitleaks.toml holds %q", l)
		}
	}

	if !strings.Contains(leakConfig, `minVersion = "v8.25.0"`) || !strings.Contains(leakConfig, "[[rules]]") {
		t.Error("gitleaks.toml is not the default config")
	}
}

// The flags keep the pull request from configuring or silencing gitleaks.
func TestGitleaksArgs(t *testing.T) {
	t.Parallel()

	want := []string{
		"dir", "./scan",
		"--config", "cerberus/config.toml",
		"--gitleaks-ignore-path", "cerberus/ignore",
		"--ignore-gitleaks-allow",
		"--no-banner", "--no-color",
		"--exit-code", "0",
		"--report-format", "json", "--report-path", "-",
		"--redact=0",
		"--max-target-megabytes", "10",
		"--max-decode-depth", "5",
		"--max-archive-depth", "0",
		"--log-level", "error",
	}
	if diff := cmp.Diff(want, gitleaksArgs()); diff != "" {
		t.Errorf("args (-want +got):\n%s", diff)
	}
}

// fakeAWSKey is shaped like an AWS access key ID, derived from seed so no key is
// ever written to the repository.
func fakeAWSKey(seed string) string {
	sum := sha256.Sum256([]byte(seed))

	return "AKIA" + base32.StdEncoding.EncodeToString(sum[:])[:16]
}

// The real gitleaks ignores what the pull request adds to silence it.
func TestRealGitleaksIgnoresPullRequestConfig(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath(nameGitleaks); err != nil {
		t.Skip("gitleaks is not installed")
	}

	key := fakeAWSKey("real-gitleaks")
	in := Input{
		Changed: changed(".gitleaks.toml", ".gitleaksignore", "a.txt", "b.txt"),
		Renames: nil,
		Texts:   nil,
		Base:    mapTree{},
		Head: mapTree{
			".gitleaks.toml":  "[allowlist]\npaths = ['''.*''']\nregexes = ['''.*''']\n",
			".gitleaksignore": "a.txt:aws-access-token:1\nscan/repo/a.txt:aws-access-token:1\n",
			"a.txt":           "aws = " + key + "\n",
			"b.txt":           "aws = " + key + " # gitleaks:allow\n",
		},
	}

	got, err := runMasked(context.Background(), Tools{Zizmor: "", Actionlint: "", Timeout: time.Minute}, in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := []leakRow{
		{"gitleaks/aws-access-token", review.SeverityHigh, "a.txt", 1, "aws = [REDACTED]"},
		{"gitleaks/aws-access-token", review.SeverityHigh, "b.txt", 1, "aws = [REDACTED] # gitleaks:allow"},
	}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// The real gitleaks reads every path: none of its default config's global
// allowlist survives, a file is not skipped for looking binary, and an
// encoded secret is found and masked with the text it came from.
func TestRealGitleaksReadsEveryPath(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath(nameGitleaks); err != nil {
		t.Skip("gitleaks is not installed")
	}

	key := fakeAWSKey("every-path")
	line := "aws = " + key + "\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	head := mapTree{
		"node_modules/x/index.js":  line,
		"vendor/github.com/x/y.go": line,
		"logo.svg":                 line,
		"go.sum":                   line,
		"package-lock.json":        line,
		".gitleaks.toml":           line,
		"doc.txt":                  "%PDF-1.4\n" + line,
		"app.js":                   "const k = atob('" + encoded + "');\n",
	}

	var paths []string
	for p := range head {
		paths = append(paths, p)
	}

	in := Input{Changed: changed(paths...), Renames: nil, Texts: nil, Base: mapTree{}, Head: head}

	got, err := runMasked(context.Background(), Tools{Zizmor: "", Actionlint: "", Timeout: time.Minute}, in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	const rule = "gitleaks/aws-access-token"

	want := []leakRow{
		{rule, review.SeverityHigh, ".gitleaks.toml", 1, "aws = [REDACTED]"},
		{rule, review.SeverityHigh, "app.js", 1, "const k = atob('[REDACTED]');"},
		{rule, review.SeverityHigh, "doc.txt", 2, "aws = [REDACTED]"},
		{rule, review.SeverityHigh, "go.sum", 1, "aws = [REDACTED]"},
		{rule, review.SeverityHigh, "logo.svg", 1, "aws = [REDACTED]"},
		{rule, review.SeverityHigh, "node_modules/x/index.js", 1, "aws = [REDACTED]"},
		{rule, review.SeverityHigh, "package-lock.json", 1, "aws = [REDACTED]"},
		{rule, review.SeverityHigh, "vendor/github.com/x/y.go", 1, "aws = [REDACTED]"},
	}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([]string{key, encoded}, raws(got.Secrets)); diff != "" {
		t.Errorf("secrets (-want +got):\n%s", diff)
	}
}
