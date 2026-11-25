package gitrepo

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// TestMain isolates every git call in this package, the test helpers' and
// the code under test's, from the machine's config, and fixes identities and
// dates so object IDs are stable.
func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	f, err := os.CreateTemp("", "gitrepo-gitconfig")
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "create empty git config:", err)

		return 1
	}

	_ = f.Close()

	defer func() { _ = os.Remove(f.Name()) }()

	env := map[string]string{
		"GIT_CONFIG_NOSYSTEM":     "1",
		"GIT_CONFIG_GLOBAL":       f.Name(),
		"GIT_AUTHOR_NAME":         "Cerberus Test",
		"GIT_AUTHOR_EMAIL":        "test@example.com",
		"GIT_AUTHOR_DATE":         "1700000000 +0000",
		"GIT_COMMITTER_NAME":      "Cerberus Test",
		"GIT_COMMITTER_EMAIL":     "test@example.com",
		"GIT_COMMITTER_DATE":      "1700000000 +0000",
		"GIT_CEILING_DIRECTORIES": os.TempDir(),
	}
	for k, v := range env {
		if err := os.Setenv(k, v); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "set", k, err)

			return 1
		}
	}

	return m.Run()
}

func requireGit(t *testing.T) {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
}

func gitRun(t *testing.T, dir string, stdin []byte, args ...string) string {
	t.Helper()

	cmd := exec.Command("git", args...) //nolint:gosec // G204: tests run git with fixture arguments.
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(stdin)

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}

	return strings.TrimSpace(string(out))
}

func newRepo(t *testing.T) string {
	t.Helper()
	requireGit(t)

	dir := t.TempDir()
	gitRun(t, dir, nil, "init", "-q", "-b", "main")

	return dir
}

func writeFile(t *testing.T, dir, name string, content []byte) {
	t.Helper()

	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func commitAll(t *testing.T, dir, msg string) string {
	t.Helper()

	gitRun(t, dir, nil, "add", "-A")
	gitRun(t, dir, nil, "commit", "-q", "--allow-empty", "-m", msg)

	return gitRun(t, dir, nil, "rev-parse", "HEAD")
}

func openRepo(t *testing.T, dir string) *Repo {
	t.Helper()

	r, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	return r
}

// fastImport adds one commit per message on branch, starting from parent, in
// one git process: building hundreds of commits one by one is too slow.
func fastImport(t *testing.T, dir, branch, parent string, msgs [][]byte) string {
	t.Helper()

	var b bytes.Buffer
	for i, m := range msgs {
		_, _ = fmt.Fprintf(&b, "commit refs/heads/%s\ncommitter T <t@example.com> 1700000000 +0000\ndata %d\n%s\n",
			branch, len(m), m)
		if i == 0 {
			_, _ = fmt.Fprintf(&b, "from %s\n", parent)
		}

		b.WriteString("\n")
	}

	gitRun(t, dir, b.Bytes(), "fast-import", "--quiet")

	return gitRun(t, dir, nil, "rev-parse", "refs/heads/"+branch)
}

func TestOpen(t *testing.T) {
	t.Parallel()

	work := newRepo(t)
	bare := t.TempDir()
	gitRun(t, bare, nil, "init", "-q", "--bare")

	tests := []struct {
		name string
		dir  string
		want error
	}{
		{name: "work tree", dir: work, want: nil},
		{name: "bare", dir: bare, want: nil},
		{name: "not a repository", dir: t.TempDir(), want: ErrNotRepo},
		{name: "missing directory", dir: filepath.Join(t.TempDir(), "nope"), want: ErrNotRepo},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := Open(t.Context(), tc.dir)
			if diff := cmp.Diff(tc.want, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("Open() error mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	writeFile(t, dir, "a.txt", []byte("a\n"))
	oid := commitAll(t, dir, "base")
	r := openRepo(t, dir)

	tests := []struct {
		ref     string
		want    string
		wantErr error
	}{
		{ref: "main", want: oid, wantErr: nil},
		{ref: "HEAD", want: oid, wantErr: nil},
		{ref: oid, want: oid, wantErr: nil},
		{ref: "", want: "", wantErr: ErrBadRef},
		{ref: "-x", want: "", wantErr: ErrBadRef},
		{ref: "--output=x", want: "", wantErr: ErrBadRef},
		{ref: "main\nHEAD", want: "", wantErr: ErrBadRef},
		{ref: "main\x00", want: "", wantErr: ErrBadRef},
		{ref: "nosuch", want: "", wantErr: ErrUnknownRef},
		{ref: "HEAD^{tree}", want: "", wantErr: ErrUnknownRef},
		{ref: "HEAD:a.txt", want: "", wantErr: ErrUnknownRef},
	}

	for _, tc := range tests {
		t.Run(fmt.Sprintf("%q", tc.ref), func(t *testing.T) {
			t.Parallel()

			got, err := r.Resolve(t.Context(), tc.ref)
			if diff := cmp.Diff(tc.wantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Fatalf("Resolve() error mismatch (-want +got):\n%s", diff)
			}

			if got != tc.want {
				t.Errorf("Resolve() = %q, want %q", got, tc.want)
			}
		})
	}

	if _, err := os.Stat(filepath.Join(dir, "x")); !os.IsNotExist(err) {
		t.Errorf("a ref was read as an option: file x exists (stat error %v)", err)
	}
}

// TestRejectsNonOIDs checks that the methods taking object IDs never pass a
// ref name, or anything shaped like an option, to git.
func TestRejectsNonOIDs(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	oid := commitAll(t, dir, "base")
	r := openRepo(t, dir)
	ctx := t.Context()

	for _, bad := range []string{"main", "--output=x", "", strings.ToUpper(oid)} {
		_, errDiff := r.Diff(ctx, bad, oid)
		_, errCommits := r.Commits(ctx, oid, bad)
		_, errTree := r.Tree(ctx, bad)

		for _, err := range []error{errDiff, errCommits, errTree} {
			if diff := cmp.Diff(ErrBadRef, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("%q: error mismatch (-want +got):\n%s", bad, diff)
			}
		}
	}
}

// consumeMarker fails unless the hostile driver left marker, then removes it
// so a later check sees only what Diff ran.
func consumeMarker(t *testing.T, marker string) {
	t.Helper()

	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("positive control: %s not created: %v", filepath.Base(marker), err)
	}

	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
}

func addedLines(f changeset.File) []string {
	var added []string

	for _, h := range f.Hunks {
		for _, l := range h.Lines {
			if l.Kind == changeset.KindAdded {
				added = append(added, l.Text.Raw())
			}
		}
	}

	return added
}

// TestDiffHostileConfig runs Diff in a repository whose config and
// .gitattributes would run programs and change the output format. Plain git
// shows the config is live; Diff must ignore all of it.
func TestDiffHostileConfig(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("the hostile drivers are sh scripts")
	}

	dir := newRepo(t)
	markers := t.TempDir()
	extRan := filepath.Join(markers, "ext-ran")
	convRan := filepath.Join(markers, "conv-ran")
	writeFile(t, markers, "ext.sh", []byte("touch '"+extRan+"'\n"))
	writeFile(t, markers, "conv.sh", []byte("touch '"+convRan+"'\ncat \"$1\"\n"))

	accented := "docs/caf\U000000e9.md"
	writeFile(t, dir, ".gitattributes", []byte("*.md diff=evil\n"))
	writeFile(t, dir, "docs/AGENTS.md", []byte("base\n"))
	writeFile(t, dir, accented, []byte("one\n"))
	writeFile(t, dir, "sub/keep.txt", []byte("keep\n"))
	base := commitAll(t, dir, "base")

	writeFile(t, dir, "docs/AGENTS.md", []byte("base\nadded\n"))
	writeFile(t, dir, accented, []byte("one\ntwo\n"))
	head := commitAll(t, dir, "head")

	for _, kv := range [][2]string{
		{"diff.external", "sh '" + filepath.Join(markers, "ext.sh") + "'"},
		{"diff.evil.textconv", "sh '" + filepath.Join(markers, "conv.sh") + "'"},
		{"diff.noprefix", "true"},
		{"diff.mnemonicPrefix", "true"},
		{"diff.relative", "true"},
		{"color.ui", "always"},
		{"color.diff", "always"},
		{"core.quotepath", "false"},
	} {
		gitRun(t, dir, nil, "config", kv[0], kv[1])
	}

	// Positive control: plain git obeys the config.
	gitRun(t, dir, nil, "diff", base+"..."+head)
	gitRun(t, dir, nil, "diff", "--no-ext-diff", base+"..."+head)

	for _, m := range []string{extRan, convRan} {
		consumeMarker(t, m)
	}

	// From a subdirectory, diff.relative would drop every file outside it.
	r := openRepo(t, filepath.Join(dir, "sub"))

	out, err := r.Diff(t.Context(), base, head)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}

	if bytes.IndexByte(out, 0x1b) >= 0 {
		t.Error("diff output holds an escape sequence")
	}

	d, err := changeset.Parse(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	type file struct {
		Path  string
		Added []string
	}

	got := make([]file, 0, len(d.Files))
	for _, f := range d.Files {
		got = append(got, file{Path: f.NewPath.Raw(), Added: addedLines(f)})
	}

	want := []file{
		{Path: "docs/AGENTS.md", Added: []string{"added"}},
		{Path: accented, Added: []string{"two"}},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("parsed diff mismatch (-want +got):\n%s", diff)
	}

	for _, m := range []string{extRan, convRan} {
		if _, err := os.Stat(m); !os.IsNotExist(err) {
			t.Errorf("%s ran under Diff (stat error %v)", filepath.Base(m), err)
		}
	}
}

func TestDiffNoMergeBase(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	writeFile(t, dir, "a.txt", []byte("a\n"))
	base := commitAll(t, dir, "base")

	gitRun(t, dir, nil, "checkout", "-q", "--orphan", "other")
	gitRun(t, dir, nil, "rm", "-q", "-r", "--cached", ".")
	head := commitAll(t, dir, "unrelated")

	_, err := openRepo(t, dir).Diff(t.Context(), base, head)
	if diff := cmp.Diff(ErrNoMergeBase, err, cmpopts.EquateErrors()); diff != "" {
		t.Errorf("Diff() error mismatch (-want +got):\n%s", diff)
	}
}

func TestMergeBase(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	start := commitAll(t, dir, "start")
	tip := commitAll(t, dir, "main moves on")

	gitRun(t, dir, nil, "checkout", "-q", "-b", "feature", start)
	head := commitAll(t, dir, "feature")

	got, err := openRepo(t, dir).MergeBase(t.Context(), tip, head)
	if err != nil {
		t.Fatalf("MergeBase() error = %v", err)
	}

	if got != start {
		t.Errorf("MergeBase() = %s, want the fork point %s", got, start)
	}
}

func TestMergeBaseFailures(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	writeFile(t, dir, "a.txt", []byte("a\n"))
	base := commitAll(t, dir, "base")

	gitRun(t, dir, nil, "checkout", "-q", "--orphan", "other")
	gitRun(t, dir, nil, "rm", "-q", "-r", "--cached", ".")
	unrelated := commitAll(t, dir, "unrelated")

	tests := []struct {
		name       string
		base, head string
		want       error
	}{
		{name: "unrelated histories", base: base, head: unrelated, want: ErrNoMergeBase},
		{name: "base is not an object id", base: "main", head: unrelated, want: ErrBadRef},
		{name: "head is not an object id", base: base, head: "--all", want: ErrBadRef},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := openRepo(t, dir).MergeBase(t.Context(), tc.base, tc.head)
			if diff := cmp.Diff(tc.want, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("MergeBase() error mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCommits(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	base := commitAll(t, dir, "base")
	first := commitAll(t, dir, "first\n\nbody one")
	second := commitAll(t, dir, "second")
	r := openRepo(t, dir)

	got, err := r.Commits(t.Context(), base, second)
	if err != nil {
		t.Fatalf("Commits: %v", err)
	}

	type commit struct{ SHA, Message string }

	var gotPlain []commit
	for _, c := range got {
		gotPlain = append(gotPlain, commit{SHA: c.SHA, Message: c.Message.Raw()})
	}

	want := []commit{
		{SHA: first, Message: "first\n\nbody one\n"},
		{SHA: second, Message: "second\n"},
	}
	if diff := cmp.Diff(want, gotPlain); diff != "" {
		t.Errorf("Commits() mismatch (-want +got):\n%s", diff)
	}

	none, err := r.Commits(t.Context(), second, second)
	if err != nil || len(none) != 0 {
		t.Errorf("Commits(head, head) = %d commits, %v; want none", len(none), err)
	}
}

func TestCommitsEncoding(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	base := commitAll(t, dir, "base")
	gitRun(t, dir, nil, "-c", "i18n.commitEncoding=ISO-8859-1", "commit", "-q", "--allow-empty", "-m", "latin")
	head := gitRun(t, dir, nil, "rev-parse", "HEAD")

	_, err := openRepo(t, dir).Commits(t.Context(), base, head)
	if diff := cmp.Diff(ErrEncoding, err, cmpopts.EquateErrors()); diff != "" {
		t.Errorf("Commits() error mismatch (-want +got):\n%s", diff)
	}
}

func TestCommitsCaps(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	base := commitAll(t, dir, "base")
	r := openRepo(t, dir)

	many := func(n int) [][]byte {
		msgs := make([][]byte, n)
		for i := range msgs {
			msgs[i] = []byte("m")
		}

		return msgs
	}

	tests := []struct {
		name string
		msgs [][]byte
		want error
	}{
		{name: "commit count at cap", msgs: many(MaxCommits), want: nil},
		{name: "commit count over cap", msgs: many(MaxCommits + 1), want: ErrTooManyCommits},
		{name: "message bytes at cap", msgs: [][]byte{bytes.Repeat([]byte("x"), MaxMessageBytes)}, want: nil},
		{name: "message bytes over cap", msgs: [][]byte{bytes.Repeat([]byte("x"), MaxMessageBytes+1)}, want: ErrTooLarge},
		{
			name: "message bytes over cap across commits",
			msgs: [][]byte{bytes.Repeat([]byte("x"), MaxMessageBytes/2), bytes.Repeat([]byte("y"), MaxMessageBytes/2+1)},
			want: ErrTooLarge,
		},
	}

	for i, tc := range tests {
		// Each branch is written before the subtests run in parallel, since
		// fast-import takes a lock on the repository.
		head := fastImport(t, dir, fmt.Sprintf("caps%d", i), base, tc.msgs)

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := r.Commits(t.Context(), base, head)
			if diff := cmp.Diff(tc.want, err, cmpopts.EquateErrors()); diff != "" {
				t.Fatalf("Commits() error mismatch (-want +got):\n%s", diff)
			}

			if err == nil && len(got) != len(tc.msgs) {
				t.Errorf("Commits() = %d commits, want %d", len(got), len(tc.msgs))
			}
		})
	}
}

// TestTreePaths serves files by exact path, including one whose name holds a
// newline and would split a line protocol into two queries.
func TestTreePaths(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("Windows file names cannot hold a newline")
	}

	dir := newRepo(t)
	writeFile(t, dir, "a\nb.md", []byte("target\n"))
	writeFile(t, dir, "a", []byte("decoy a\n"))
	writeFile(t, dir, "b.md", []byte("decoy b\n"))
	writeFile(t, dir, "sub/c.txt", []byte("c\n"))
	first := commitAll(t, dir, "files")

	// A submodule entry is a commit, not a blob: it has no content to serve.
	gitRun(t, dir, nil, "update-index", "--add", "--cacheinfo", "160000,"+first+",module")
	gitRun(t, dir, nil, "commit", "-q", "-m", "module")
	oid := gitRun(t, dir, nil, "rev-parse", "HEAD")

	tree, err := openRepo(t, dir).Tree(t.Context(), oid)
	if err != nil {
		t.Fatalf("Tree: %v", err)
	}
	defer tree.Close()

	type result struct {
		Content string
		Found   bool
	}

	tests := []struct {
		path string
		want result
	}{
		{path: "a\nb.md", want: result{Content: "target\n", Found: true}},
		{path: "a", want: result{Content: "decoy a\n", Found: true}},
		{path: "b.md", want: result{Content: "decoy b\n", Found: true}},
		{path: "sub/c.txt", want: result{Content: "c\n", Found: true}},
		{path: "a\nb.md", want: result{Content: "target\n", Found: true}},
		{path: "sub", want: result{Content: "", Found: false}},
		{path: "module", want: result{Content: "", Found: false}},
		{path: "missing", want: result{Content: "", Found: false}},
		{path: "a\nb.md\n", want: result{Content: "", Found: false}},
	}

	for _, tc := range tests {
		content, found := tree.File(review.NewUntrusted(tc.path))
		if diff := cmp.Diff(tc.want, result{Content: content.Raw(), Found: found}); diff != "" {
			t.Errorf("File(%q) mismatch (-want +got):\n%s", tc.path, diff)
		}
	}

	if err := tree.Err(); err != nil {
		t.Errorf("Err() = %v, want nil", err)
	}
}

// TestTreeBlobOverCap checks that a file over MaxBlobBytes fails the tree
// instead of reading as missing, and that the tree serves nothing after.
func TestTreeListsPaths(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	writeFile(t, dir, "z.txt", []byte("z\n"))
	writeFile(t, dir, "a/b.txt", []byte("b\n"))
	writeFile(t, dir, ".github/workflows/ci.yml", []byte("on: push\n"))
	oid := commitAll(t, dir, "files")

	tree, err := openRepo(t, dir).Tree(t.Context(), oid)
	if err != nil {
		t.Fatalf("Tree: %v", err)
	}
	defer tree.Close()

	var got []string
	for _, p := range tree.Paths() {
		got = append(got, p.Raw())
	}

	want := []string{".github/workflows/ci.yml", "a/b.txt", "z.txt"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Paths() mismatch (-want +got):\n%s", diff)
	}
}

func TestTreeBlobOverCap(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	writeFile(t, dir, "big.bin", bytes.Repeat([]byte("a"), MaxBlobBytes+1))
	writeFile(t, dir, "small.txt", []byte("s\n"))
	oid := commitAll(t, dir, "big")

	tree, err := openRepo(t, dir).Tree(t.Context(), oid)
	if err != nil {
		t.Fatalf("Tree: %v", err)
	}
	defer tree.Close()

	if _, ok := tree.File(review.NewUntrusted("big.bin")); ok {
		t.Error("File(big.bin) found, want a failed read")
	}

	if _, ok := tree.File(review.NewUntrusted("small.txt")); ok {
		t.Error("File(small.txt) found after a failed read")
	}

	if diff := cmp.Diff(ErrTooLarge, tree.Err(), cmpopts.EquateErrors()); diff != "" {
		t.Errorf("Err() mismatch (-want +got):\n%s", diff)
	}
}

// TestTreeRegularFile checks that RegularFile serves only regular files, never
// follows a symlink or a submodule, and reports a failed read as the error it
// is rather than as a missing file.
func TestTreeRegularFile(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	writeFile(t, dir, "plain.yaml", []byte("version: 1\n"))
	writeFile(t, dir, "big.bin", bytes.Repeat([]byte("a"), MaxBlobBytes+1))
	writeFile(t, dir, ".cerberus.yaml/inner", []byte("version: 1\n"))
	first := commitAll(t, dir, "files")

	target := gitRun(t, dir, []byte("plain.yaml"), "hash-object", "-w", "--stdin")
	gitRun(t, dir, nil, "update-index", "--add", "--cacheinfo", "120000,"+target+",link.yaml")
	gitRun(t, dir, nil, "update-index", "--add", "--cacheinfo", "100755,"+target+",exec.yaml")
	gitRun(t, dir, nil, "update-index", "--add", "--cacheinfo", "160000,"+first+",module")
	gitRun(t, dir, nil, "commit", "-q", "-m", "special entries")
	oid := gitRun(t, dir, nil, "rev-parse", "HEAD")

	type result struct {
		Content string
		Err     error
	}

	tests := []struct {
		path string
		want result
	}{
		{path: "plain.yaml", want: result{Content: "version: 1\n", Err: nil}},
		{path: "exec.yaml", want: result{Content: "plain.yaml", Err: nil}},
		{path: "link.yaml", want: result{Content: "", Err: ErrNotRegular}},
		{path: "module", want: result{Content: "", Err: ErrNotRegular}},
		{path: "missing.yaml", want: result{Content: "", Err: fs.ErrNotExist}},
		// ls-tree -r lists no entry for a directory, so it reads as missing.
		{path: ".cerberus.yaml", want: result{Content: "", Err: fs.ErrNotExist}},
		{path: "big.bin", want: result{Content: "", Err: ErrTooLarge}},
		// The tree has failed: the missing file is not reported as missing.
		{path: "missing.yaml", want: result{Content: "", Err: ErrTooLarge}},
	}

	tree, err := openRepo(t, dir).Tree(t.Context(), oid)
	if err != nil {
		t.Fatalf("Tree: %v", err)
	}
	defer tree.Close()

	for _, tc := range tests {
		data, err := tree.RegularFile(tc.path)
		if diff := cmp.Diff(tc.want, result{Content: data.Raw(), Err: err}, cmpopts.EquateErrors()); diff != "" {
			t.Errorf("RegularFile(%q) mismatch (-want +got):\n%s", tc.path, diff)
		}
	}
}

// TestTreeCaps lowers the caps so the boundaries can be tested without
// hundreds of megabytes.
func TestTreeCaps(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	writeFile(t, dir, "f1", bytes.Repeat([]byte("1"), 10))
	writeFile(t, dir, "f2", bytes.Repeat([]byte("2"), 10))
	writeFile(t, dir, "f3", bytes.Repeat([]byte("3"), 10))
	writeFile(t, dir, "f11", bytes.Repeat([]byte("x"), 11))
	oid := commitAll(t, dir, "files")
	r := openRepo(t, dir)

	tests := []struct {
		name  string
		reads []string
		want  []bool
		err   error
	}{
		{name: "blob at cap", reads: []string{"f1"}, want: []bool{true}, err: nil},
		{name: "blob over cap", reads: []string{"f11"}, want: []bool{false}, err: ErrTooLarge},
		{name: "cached reads do not count", reads: []string{"f1", "f1", "f1", "f2"}, want: []bool{true, true, true, true}, err: nil},
		{name: "total over cap", reads: []string{"f1", "f2", "f3"}, want: []bool{true, true, false}, err: ErrTooLarge},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tree, err := r.Tree(t.Context(), oid)
			if err != nil {
				t.Fatalf("Tree: %v", err)
			}
			defer tree.Close()

			tree.maxBlob, tree.maxTotal = 10, 25

			var got []bool

			for _, p := range tc.reads {
				_, ok := tree.File(review.NewUntrusted(p))
				got = append(got, ok)
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("found mismatch (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.err, tree.Err(), cmpopts.EquateErrors()); diff != "" {
				t.Errorf("Err() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestTreeClosed(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	writeFile(t, dir, "a", []byte("a"))
	writeFile(t, dir, "b", []byte("b"))
	oid := commitAll(t, dir, "files")

	tree, err := openRepo(t, dir).Tree(t.Context(), oid)
	if err != nil {
		t.Fatalf("Tree: %v", err)
	}

	if _, ok := tree.File(review.NewUntrusted("a")); !ok {
		t.Fatal("File(a) not found")
	}

	tree.Close()
	tree.Close()

	if c, ok := tree.File(review.NewUntrusted("a")); !ok || c.Raw() != "a" {
		t.Errorf("cached File(a) after Close = %v, want the content", ok)
	}

	if _, ok := tree.File(review.NewUntrusted("b")); ok {
		t.Error("File(b) after Close found")
	}

	if diff := cmp.Diff(ErrClosed, tree.Err(), cmpopts.EquateErrors()); diff != "" {
		t.Errorf("Err() mismatch (-want +got):\n%s", diff)
	}
}

func TestOutputCap(t *testing.T) {
	t.Parallel()
	requireGit(t)

	_, err := output(t.Context(), "", 4, "version")
	if diff := cmp.Diff(ErrTooLarge, err, cmpopts.EquateErrors()); diff != "" {
		t.Errorf("output() error mismatch (-want +got):\n%s", diff)
	}
}

func TestContextCanceled(t *testing.T) {
	t.Parallel()

	dir := newRepo(t)
	r := openRepo(t, dir)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := r.Resolve(ctx, "HEAD")
	if diff := cmp.Diff(context.Canceled, err, cmpopts.EquateErrors()); diff != "" {
		t.Errorf("Resolve() error mismatch (-want +got):\n%s", diff)
	}
}

func TestParseVersion(t *testing.T) {
	t.Parallel()

	type result struct {
		V         Version
		Supported bool
		Err       error
	}

	tests := []struct {
		in   string
		want result
	}{
		{in: "git version 2.54.0 (Apple Git-157)\n", want: result{V: Version{2, 54, 0}, Supported: true, Err: nil}},
		{in: "git version 2.39.2.windows.1\n", want: result{V: Version{2, 39, 2}, Supported: true, Err: nil}},
		{in: "git version 2.30.0", want: result{V: Version{2, 30, 0}, Supported: true, Err: nil}},
		{in: "git version 2.30", want: result{V: Version{2, 30, 0}, Supported: true, Err: nil}},
		{in: "git version 2.29.3", want: result{V: Version{2, 29, 3}, Supported: false, Err: nil}},
		{in: "git version 3.0.0", want: result{V: Version{3, 0, 0}, Supported: true, Err: nil}},
		{in: "git version 2.45.rc1", want: result{V: Version{2, 45, 0}, Supported: true, Err: nil}},
		{in: "git version 1.9.5", want: result{V: Version{1, 9, 5}, Supported: false, Err: nil}},
		{in: "git version x.y", want: result{V: Version{}, Supported: false, Err: ErrMalformed}},
		{in: "git version 2", want: result{V: Version{}, Supported: false, Err: ErrMalformed}},
		{in: "hub version 2.30.0", want: result{V: Version{}, Supported: false, Err: ErrMalformed}},
		{in: "", want: result{V: Version{}, Supported: false, Err: ErrMalformed}},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()

			v, err := parseVersion(tc.in)

			got := result{V: v, Supported: err == nil && v.Supported(), Err: err}
			if diff := cmp.Diff(tc.want, got, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("parseVersion(%q) mismatch (-want +got):\n%s", tc.in, diff)
			}
		})
	}

	if got := (Version{2, 30, 1}).String(); got != "2.30.1" {
		t.Errorf("String() = %q, want 2.30.1", got)
	}
}

func TestParseList(t *testing.T) {
	t.Parallel()

	oid := strings.Repeat("a", 40)
	blob := func(p string) string { return "100644 blob " + oid + "\t" + p + "\x00" }

	type result struct {
		Blobs     map[string]string
		Irregular map[string]bool
	}

	none := map[string]bool{}

	tests := []struct {
		name    string
		in      string
		want    result
		wantErr error
	}{
		{name: "empty", in: "", want: result{Blobs: map[string]string{}, Irregular: none}, wantErr: nil},
		{
			name:    "blobs and a submodule",
			in:      blob("a") + "160000 commit " + oid + "\tmod\x00" + blob("dir/b\nc"),
			want:    result{Blobs: map[string]string{"a": oid, "dir/b\nc": oid}, Irregular: map[string]bool{"mod": true}},
			wantErr: nil,
		},
		{
			name:    "executable and symlink",
			in:      "100755 blob " + oid + "\tx\x00" + "120000 blob " + oid + "\tlink\x00",
			want:    result{Blobs: map[string]string{"x": oid, "link": oid}, Irregular: map[string]bool{"link": true}},
			wantErr: nil,
		},
		{
			// git cannot write this mode (it canonicalizes 100664 to 100644,
			// even through mktree and hash-object --literally), so only the
			// listing parser can be shown a group-writable file.
			name:    "group-writable mode",
			in:      "100664 blob " + oid + "\tg.yaml\x00",
			want:    result{Blobs: map[string]string{"g.yaml": oid}, Irregular: map[string]bool{"g.yaml": true}},
			wantErr: nil,
		},
		{name: "unterminated", in: strings.TrimSuffix(blob("a"), "\x00"), want: result{}, wantErr: ErrMalformed},
		{name: "no tab", in: "100644 blob " + oid + " a\x00", want: result{}, wantErr: ErrMalformed},
		{name: "empty path", in: blob(""), want: result{}, wantErr: ErrMalformed},
		{name: "short id", in: "100644 blob abc\ta\x00", want: result{}, wantErr: ErrMalformed},
		{name: "duplicate path", in: blob("a") + blob("a"), want: result{}, wantErr: ErrMalformed},
		{name: "duplicate submodule", in: "160000 commit " + oid + "\ta\x00" + blob("a"), want: result{}, wantErr: ErrMalformed},
		{name: "extra field", in: "100644 blob " + oid + " x\ta\x00", want: result{}, wantErr: ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			blobs, irregular, err := parseList([]byte(tc.in))
			if diff := cmp.Diff(tc.wantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Fatalf("parseList() error mismatch (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.want, result{Blobs: blobs, Irregular: irregular}); diff != "" {
				t.Errorf("parseList() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestValidOID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want bool
	}{
		{in: strings.Repeat("0", 40), want: true},
		{in: strings.Repeat("f", 64), want: true},
		{in: strings.Repeat("a", 39), want: false},
		{in: strings.Repeat("a", 41), want: false},
		{in: strings.Repeat("A", 40), want: false},
		{in: strings.Repeat("g", 40), want: false},
		{in: "-" + strings.Repeat("a", 39), want: false},
		{in: "", want: false},
	}

	for _, tc := range tests {
		if got := ValidOID(tc.in); got != tc.want {
			t.Errorf("ValidOID(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestRoot(t *testing.T) {
	t.Parallel()
	requireGit(t)

	tests := []struct {
		name  string
		build func(t *testing.T) (open, want string)
	}{
		{
			name: "the top of a work tree",
			build: func(t *testing.T) (string, string) {
				t.Helper()

				dir := newRepo(t)

				return dir, dir
			},
		},
		{
			name: "a subdirectory of a work tree",
			build: func(t *testing.T) (string, string) {
				t.Helper()

				dir := newRepo(t)
				writeFile(t, dir, "sub/deep/file.txt", []byte("x\n"))

				return filepath.Join(dir, "sub", "deep"), dir
			},
		},
		{
			name: "a bare repository",
			build: func(t *testing.T) (string, string) {
				t.Helper()

				dir := t.TempDir()
				gitRun(t, dir, nil, "init", "-q", "--bare")

				return dir, dir
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			open, want := tc.build(t)

			got, err := openRepo(t, open).Root(context.Background())
			if err != nil {
				t.Fatalf("Root() error = %v", err)
			}

			wantInfo, err := os.Stat(want)
			if err != nil {
				t.Fatal(err)
			}

			gotInfo, err := os.Stat(got)
			if err != nil {
				t.Fatalf("Root() = %q: %v", got, err)
			}

			if !os.SameFile(wantInfo, gotInfo) {
				t.Errorf("Root() = %q, want %q", got, want)
			}
		})
	}
}
