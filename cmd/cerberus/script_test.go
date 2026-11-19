package main

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"flag"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"unicode/utf8"

	"github.com/rogpeppe/go-internal/testscript"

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
		Dir:                 filepath.Join("testdata", "script"),
		Setup:               isolateGit,
		Cmds:                map[string]func(*testscript.TestScript, bool, []string){"unescape": cmdUnescape, "mkpng": cmdMkPNG, "exits": cmdExits},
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
