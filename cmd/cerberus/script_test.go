package main

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/rogpeppe/go-internal/testscript"

	"github.com/MarselOtska/cerberus/internal/scanners"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

//nolint:gochecknoglobals // test flags are package variables by design.
var update = flag.Bool("update", false, "rewrite the golden files in testdata/script")

// TestMain lets the scripts run cerberus as a command: testscript re-runs
// this test binary under that name, so the scripts drive the real CLI with
// its real exit codes.
func TestMain(m *testing.M) {
	sandbox.HelperMain()
	testscript.Main(m, map[string]func(){"cerberus": main})
}

func TestScript(t *testing.T) {
	t.Parallel()

	testscript.Run(t, testscript.Params{
		Dir:   filepath.Join("testdata", "script"),
		Setup: isolateGit,
		Cmds: map[string]func(*testscript.TestScript, bool, []string){
			"unescape": cmdUnescape, "mkpng": cmdMkPNG, "exits": cmdExits, "cmpscan": cmdCmpScan,
			"fakesecret": cmdFakeSecret, "subst": cmdSubst, "mkosvdb": cmdMkOSVDB,
			"b64": cmdBase64, "pad": cmdPad, "randb64": cmdRandBase64,
			"splitkey": cmdSplitKey, "decodetrace": cmdDecodeTrace, "shortkey": cmdShortKey,
		},
		UpdateScripts:       *update,
		RequireExplicitExec: true,
		RequireUniqueNames:  true,
	})
}

// isolateGit keeps the machine's git config and any repository around $WORK
// out of the scripts, and fixes the commit identity and dates so object IDs
// in the golden files are stable.
func isolateGit(env *testscript.Env) error {
	empty := filepath.Join(env.WorkDir, ".gitconfig-empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		return err
	}

	for k, v := range map[string]string{
		"GIT_CONFIG_NOSYSTEM":     "1",
		"GIT_CONFIG_GLOBAL":       empty,
		"GIT_AUTHOR_NAME":         "Cerberus Test",
		"GIT_AUTHOR_EMAIL":        "test@example.com",
		"GIT_AUTHOR_DATE":         "1700000000 +0000",
		"GIT_COMMITTER_NAME":      "Cerberus Test",
		"GIT_COMMITTER_EMAIL":     "test@example.com",
		"GIT_COMMITTER_DATE":      "1700000000 +0000",
		"GIT_CEILING_DIRECTORIES": env.WorkDir,
	} {
		env.Setenv(k, v)
	}

	return nil
}

// cmdUnescape copies a file and decodes each \U followed by eight hex digits
// into that rune, so hostile bytes are made at test time and the txtar files
// stay ASCII. The out name is decoded too, and its directories are made, so a
// script can create a non-ASCII path.
//
//	unescape in out
func cmdUnescape(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: unescape in out")
	}

	out := ts.MkAbs(unescape(args[1]))
	ts.Check(os.MkdirAll(filepath.Dir(out), 0o750))
	ts.Check(os.WriteFile(out, []byte(unescape(ts.ReadFile(args[0]))), 0o600))
}

func unescape(in string) string {
	var out []byte

	for i := 0; i < len(in); i++ {
		if r, ok := escapedRune(in[i:]); ok {
			out = utf8.AppendRune(out, r)
			i += 9

			continue
		}

		out = append(out, in[i])
	}

	return string(out)
}

func escapedRune(s string) (rune, bool) {
	const n = len(`\U0000XXXX`)
	if len(s) < n || s[0] != '\\' || s[1] != 'U' {
		return 0, false
	}

	v, err := strconv.ParseUint(s[2:n], 16, 32)
	r := rune(v) //nolint:gosec // G115: a value that wraps is negative, and ValidRune rejects it.

	return r, err == nil && utf8.ValidRune(r)
}

// cmdMkPNG writes a 1x1 grey PNG with one tEXt chunk. The checksums are
// right, so the file is a real image to any decoder, not only to ours.
//
//	mkpng out key value
func cmdMkPNG(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 3 {
		ts.Fatalf("usage: mkpng out key value")
	}

	var pixels bytes.Buffer

	z := zlib.NewWriter(&pixels)
	_, err := z.Write([]byte{0, 0}) // filter byte, one grey pixel
	ts.Check(err)
	ts.Check(z.Close())

	ihdr := binary.BigEndian.AppendUint32(nil, 1)
	ihdr = binary.BigEndian.AppendUint32(ihdr, 1)
	ihdr = append(ihdr, 8, 0, 0, 0, 0) // depth 8, greyscale, no interlace

	img := []byte("\x89PNG\r\n\x1a\n")
	img = pngChunk(img, "IHDR", ihdr)
	img = pngChunk(img, "tEXt", []byte(args[1]+"\x00"+args[2]))
	img = pngChunk(img, "IDAT", pixels.Bytes())
	img = pngChunk(img, "IEND", nil)

	ts.Check(os.WriteFile(ts.MkAbs(args[0]), img, 0o600))
}

func pngChunk(b []byte, typ string, data []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(data))) //nolint:gosec // G115: test chunks are tiny.
	start := len(b)
	b = append(b, typ...)
	b = append(b, data...)

	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b[start:]))
}

// cmdExits runs a command and checks its exit code. "! exec" only says the
// code was not 0, and the CLI's contract tells 1 (blocked) from 2 (error).
//
//	exits N command [args...]
func cmdExits(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) < 2 {
		ts.Fatalf("usage: exits N command [args...]")
	}

	want, err := strconv.Atoi(args[0])
	ts.Check(err)

	got := 0

	var exitErr *exec.ExitError

	switch err := ts.Exec(args[1], args[2:]...); {
	case err == nil:
	case errors.As(err, &exitErr):
		got = exitErr.ExitCode()
	default:
		ts.Fatalf("%s: %v", args[1], err)
	}

	if got != want {
		ts.Fatalf("%s exited %d, want %d", args[1], got, want)
	}
}

// noteDegraded is the line a scan prints when the scanners ran without full
// isolation, as app writes it.
const noteDegraded = "note: scanners ran without full sandbox isolation (run cerberus doctor for details)\n"

// cmdCmpScan compares a scan's stdout with a golden file. Every change now
// goes to gitleaks, so every scan prints the isolation note where Landlock is
// missing, as on macOS; that one line is dropped there and only there. On
// Linux CI, with Landlock, the output must match the file exactly.
//
//	cmpscan stdout want
func cmdCmpScan(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 || args[0] != "stdout" {
		ts.Fatalf("usage: cmpscan stdout want")
	}

	got := ts.ReadFile("stdout")
	if scanners.RequireIsolation() != nil {
		got = strings.Replace(got, noteDegraded, "", 1)
	}

	if want := ts.ReadFile(args[1]); got != want {
		ts.Fatalf("stdout differs from %s:\n--- stdout\n%s--- %s\n%s", args[1], got, args[1], want)
	}
}

// cmdFakeSecret sets an environment variable to a GitHub token gitleaks
// detects, random for each run, so no secret-shaped string sits in the
// repository and a test cannot pass by matching a fixed one.
//
//	fakesecret NAME
func cmdFakeSecret(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 1 {
		ts.Fatalf("usage: fakesecret NAME")
	}

	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

	b := make([]byte, 36)
	_, err := rand.Read(b)
	ts.Check(err)

	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}

	ts.Setenv(args[0], "ghp_"+string(b))
}

// cmdBase64 sets NAME to the standard base64 of VALUE, so a script can hide a
// secret made at test time the way a pull request would, and NAME_RE as
// setQuoted does.
//
//	b64 NAME VALUE
func cmdBase64(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: b64 NAME VALUE")
	}

	setQuoted(ts, args[0], base64.StdEncoding.EncodeToString([]byte(args[1])))
}

// cmdRandBase64 sets NAME to the standard base64 of N random bytes, a line of
// fake key material made at test time, and NAME_RE as setQuoted does.
//
//	randb64 NAME N
func cmdRandBase64(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: randb64 NAME N")
	}

	n, err := strconv.Atoi(args[1])
	ts.Check(err)

	b := make([]byte, n)
	_, err = rand.Read(b)
	ts.Check(err)

	setQuoted(ts, args[0], base64.StdEncoding.EncodeToString(b))
}

// cmdSplitKey writes FILE as JavaScript that builds a private key from quoted
// strings of N characters of fake key material each, the spelling that leaked
// in review round 3. It sets QCHUNK_RE to a pattern for any of those quoted
// strings with its "+", and CHUNK_RE to one for any chunk alone. The markers
// are built here, so no file in the repository holds a key block.
//
//	splitkey FILE N
func cmdSplitKey(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: splitkey FILE N")
	}

	n, err := strconv.Atoi(args[1])
	if err != nil || n < 1 {
		ts.Fatalf("splitkey: N must be a positive number")
	}

	b := make([]byte, 192)
	_, err = rand.Read(b)
	ts.Check(err)

	material := base64.StdEncoding.EncodeToString(b)
	label := "RSA PRIVATE" + " KEY"

	var src strings.Builder

	src.WriteString("const key =\n  \"-----BEGIN " + label + "-----\\n\" +\n")

	var chunks []string

	for len(material) > 0 {
		c := material[:min(n, len(material))]
		material = material[len(c):]
		chunks = append(chunks, regexp.QuoteMeta(c))
		src.WriteString("  \"" + c + "\" +\n")
	}

	src.WriteString("  \"-----END " + label + "-----\\n\";\nmodule.exports = key;\n")
	ts.Check(os.WriteFile(ts.MkAbs(args[0]), []byte(src.String()), 0o600))

	alt := "(?:" + strings.Join(chunks, "|") + ")"
	ts.Setenv("QCHUNK_RE", `"`+alt+`" \+`)
	ts.Setenv("CHUNK_RE", alt)
}

// cmdShortKey writes FILE as a private key block whose lines are random key
// material and, in modes raw and quoted, lines too short to mask by value: x,
// Zq, a plus and an a, and in raw a lone dash too (review round 4). raw writes
// the block as it is and quoted as JavaScript strings joined with "+". trailer
// writes only long lines, with "REDACTED]" beside the BEGIN marker, so a second
// masking pass would nest the placeholder. It appends to LONG_RE a pattern for
// any line of key material, so that several keys can be checked at once. The
// markers are built here, so no file in the repository holds a key block.
//
//	shortkey FILE raw|quoted|trailer
func cmdShortKey(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: shortkey FILE raw|quoted|trailer")
	}

	long := make([]string, 3)
	for i := range long {
		b := make([]byte, 48)
		_, err := rand.Read(b)
		ts.Check(err)

		long[i] = base64.StdEncoding.EncodeToString(b)
	}

	label := "RSA PRIVATE" + " KEY"
	begin, end := "-----BEGIN "+label+"-----", "-----END "+label+"-----"

	var src string

	switch args[1] {
	case "raw":
		src = begin + "\n" + long[0] + "\nx\nZq\n+\na\n-\n" + long[1] + "\n" + long[2] + "\n" + end + "\n"
	case "quoted":
		src = "const key =\n  \"" + begin + "\\n\" +\n"
		for _, line := range []string{long[0], "x", "Zq", "+", "a", long[1], long[2]} {
			src += "  \"" + line + "\" +\n"
		}

		src += "  \"" + end + "\\n\";\nmodule.exports = key;\n"
	case "trailer":
		src = begin + "REDACTED]\n" + strings.Join(long, "\n") + "\n" + end + "\n"
	default:
		ts.Fatalf("shortkey: MODE must be raw, quoted or trailer")
	}

	ts.Check(os.WriteFile(ts.MkAbs(args[0]), []byte(src), 0o600))

	alt := make([]string, 0, len(long)+1)
	if prev := ts.Getenv("LONG_RE"); prev != "" {
		alt = append(alt, prev)
	}

	for _, l := range long {
		alt = append(alt, regexp.QuoteMeta(l))
	}

	ts.Setenv("LONG_RE", strings.Join(alt, "|"))
}

// cmdDecodeTrace writes OUT as every string in the trace JSON file IN, one per
// line, each followed by its base64 decoding when it decodes. A trace stores
// paths, messages, evidence and content as base64, so a "! grep" on the JSON
// itself passes whatever the text holds (review round 3); run it on OUT.
//
//	decodetrace IN OUT
func cmdDecodeTrace(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: decodetrace IN OUT")
	}

	data, err := os.ReadFile(ts.MkAbs(args[0]))
	ts.Check(err)

	var doc any
	ts.Check(json.Unmarshal(data, &doc))

	var out strings.Builder

	writeStrings(&out, doc)
	ts.Check(os.WriteFile(ts.MkAbs(args[1]), []byte(out.String()), 0o600))
}

// writeStrings writes each string in v, and its base64 decoding if it has one.
func writeStrings(out *strings.Builder, v any) {
	switch v := v.(type) {
	case string:
		out.WriteString(v + "\n")

		if b, err := base64.StdEncoding.DecodeString(v); err == nil {
			out.Write(b)
			out.WriteString("\n")
		}
	case []any:
		for _, e := range v {
			writeStrings(out, e)
		}
	case map[string]any:
		for _, e := range v {
			writeStrings(out, e)
		}
	}
}

// setQuoted sets NAME to value and NAME_RE to value as a regular expression
// that matches only itself. stdout and grep take a pattern, and base64 holds
// "+", so "! grep $NAME" would pass on a value that is there.
func setQuoted(ts *testscript.TestScript, name, value string) {
	ts.Setenv(name, value)
	ts.Setenv(name+"_RE", regexp.QuoteMeta(value))
}

// cmdPad appends x bytes to a file until it holds SIZE bytes. Not newlines:
// the diff parser keeps one value per line, and 8 MiB of newlines took the
// scan to 4.9 GB under -race and ran CI out of memory.
//
//	pad file SIZE
func cmdPad(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: pad file SIZE")
	}

	size, err := strconv.Atoi(args[1])
	ts.Check(err)

	name := ts.MkAbs(args[0])
	data, err := os.ReadFile(name)
	ts.Check(err)

	if n := size - len(data); n > 0 {
		data = append(data, bytes.Repeat([]byte("x"), n)...)
	}

	ts.Check(os.WriteFile(name, data, 0o600)) //nolint:gosec // G703: the path is a script argument under $WORK.
}

// cmdSubst copies a file and expands each $NAME or ${NAME} in it from the
// script's environment, so a file can hold a secret made at test time.
//
//	subst in out
func cmdSubst(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 2 {
		ts.Fatalf("usage: subst in out")
	}

	out := ts.MkAbs(args[1])
	ts.Check(os.MkdirAll(filepath.Dir(out), 0o750))
	ts.Check(os.WriteFile(out, []byte(os.Expand(ts.ReadFile(args[0]), ts.Getenv)), 0o600))
}

// cmdMkOSVDB builds an offline OSV database the way osv-scanner reads one:
// osv-scalibr/<ecosystem>/all.zip holding one JSON file per advisory. It runs
// at test time, so no test downloads anything.
//
//	mkosvdb dir ecosystem advisory.json...
func cmdMkOSVDB(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) < 3 {
		ts.Fatalf("usage: mkosvdb dir ecosystem advisory.json...")
	}

	dir := filepath.Join(ts.MkAbs(args[0]), "osv-scalibr", args[1])
	ts.Check(os.MkdirAll(dir, 0o750))

	var b bytes.Buffer

	w := zip.NewWriter(&b)

	for _, name := range args[2:] {
		e, err := w.Create(filepath.Base(name))
		ts.Check(err)

		_, err = e.Write([]byte(ts.ReadFile(name)))
		ts.Check(err)
	}

	ts.Check(w.Close())
	ts.Check(os.WriteFile(filepath.Join(dir, "all.zip"), b.Bytes(), 0o600))
}
