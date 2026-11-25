package gitrepo

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/MarselOtska/cerberus/internal/review"
)

// Tree is the files of one commit, read lazily by object ID. It implements
// rules.Tree, whose File has no error result, so a read that fails or hits a
// cap is recorded instead and the tree serves nothing from then on. The
// caller must check Err after the rules have run: a rule cannot tell a
// failed read from a missing file, and treating the two alike would fail
// open (threat T1). A Tree is safe for concurrent use.
type Tree struct {
	mu sync.Mutex
	// blobs maps each path, byte-exact, to its blob's object ID. Paths stay
	// map keys and never enter the cat-file protocol, so a path holding a
	// newline cannot inject a query.
	blobs map[string]string
	// irregular holds the paths whose entry is not a regular file: symlinks,
	// submodules and any mode git does not write for a plain file.
	irregular map[string]bool
	cache     map[string]review.Untrusted
	cat       *catFile
	// total is the content served so far, held under maxTotal.
	total    int64
	maxBlob  int64
	maxTotal int64
	err      error
}

// Tree lists the files of commit, which must be an object ID from Resolve,
// and starts the git process that reads their content. The process lives
// until Close or until ctx ends.
func (r *Repo) Tree(ctx context.Context, commit string) (*Tree, error) {
	if !ValidOID(commit) {
		return nil, ErrBadRef
	}

	list, err := output(ctx, r.dir, MaxListBytes, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}

	blobs, irregular, err := parseList(list)
	if err != nil {
		return nil, err
	}

	cat, err := startCatFile(ctx, r.dir)
	if err != nil {
		return nil, err
	}

	return &Tree{
		blobs:     blobs,
		irregular: irregular,
		cache:     map[string]review.Untrusted{},
		cat:       cat,
		maxBlob:   MaxBlobBytes,
		maxTotal:  MaxTreeBytes,
	}, nil
}

// Paths lists every file of the commit, sorted bytewise.
func (t *Tree) Paths() []review.Untrusted {
	t.mu.Lock()
	defer t.mu.Unlock()

	names := slices.Sorted(maps.Keys(t.blobs))

	out := make([]review.Untrusted, 0, len(names))
	for _, name := range names {
		out = append(out, review.NewUntrusted(name))
	}

	return out
}

// parseList reads ls-tree -z output: "<mode> <type> <id>\t<path>\x00" per
// entry. Entries that are not blobs, such as submodule commits, have no
// content to serve and are left out of blobs. Every entry that is not a
// regular file, a symlink blob included, is also listed in irregular.
func parseList(data []byte) (blobs map[string]string, irregular map[string]bool, err error) {
	blobs = map[string]string{}
	irregular = map[string]bool{}

	for len(data) > 0 {
		rec, rest, found := bytes.Cut(data, []byte{0})
		if !found {
			return nil, nil, ErrMalformed
		}

		data = rest

		meta, p, ok := bytes.Cut(rec, []byte{'\t'})
		fields := strings.Split(string(meta), " ")

		if !ok || len(p) == 0 || len(fields) != 3 || !ValidOID(fields[2]) {
			return nil, nil, ErrMalformed
		}

		if _, dup := blobs[string(p)]; dup || irregular[string(p)] {
			return nil, nil, ErrMalformed
		}

		if fields[0] != "100644" && fields[0] != "100755" {
			irregular[string(p)] = true
		}

		if fields[1] == "blob" {
			blobs[string(p)] = fields[2]
		}
	}

	return blobs, irregular, nil
}

// File returns the content of the file at p, or false when the commit has
// no such file or the tree has failed.
func (t *Tree) File(p review.Untrusted) (review.Untrusted, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	none := review.NewUntrusted("")

	if t.err != nil {
		return none, false
	}

	// The path is only compared with the keys ls-tree gave, never printed.
	oid, ok := t.blobs[p.Raw()]
	if !ok {
		return none, false
	}

	if content, ok := t.cache[oid]; ok {
		return content, true
	}

	if t.cat == nil {
		t.err = ErrClosed

		return none, false
	}

	typ, data, err := t.cat.read(oid, min(t.maxBlob, t.maxTotal-t.total))
	if err == nil && typ != "blob" {
		err = ErrMalformed
	}

	if err != nil {
		t.err = err
		t.cat.close()
		t.cat = nil

		return none, false
	}

	t.total += int64(len(data))
	content := review.NewUntrusted(string(data))
	t.cache[oid] = content

	return content, true
}

// RegularFile returns the content of the regular file at p. It is for a file
// that steers the gate itself, such as .cerberus.yaml read from the base
// branch. The content stays review.Untrusted, so only a caller on the Raw
// allowlist in .golangci.yml can reach its bytes. A symlink or a submodule at
// p is ErrNotRegular and is never followed. No file at p, a directory
// included, is fs.ErrNotExist. A failed read returns the tree's error, so a
// failure is never taken for a missing file (T1).
func (t *Tree) RegularFile(p string) (review.Untrusted, error) {
	none := review.NewUntrusted("")

	t.mu.Lock()
	irregular := t.irregular[p]
	t.mu.Unlock()

	if irregular {
		return none, ErrNotRegular
	}

	content, ok := t.File(review.NewUntrusted(p))
	if !ok {
		if err := t.Err(); err != nil {
			return none, err
		}

		return none, fs.ErrNotExist
	}

	return content, nil
}

// Err returns the first read error, or nil if every read succeeded.
func (t *Tree) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.err
}

// Close stops the git process. It is safe to call more than once. Content
// already read stays available; a read that needs git fails with ErrClosed.
func (t *Tree) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.cat != nil {
		t.cat.close()
		t.cat = nil
	}
}

// catFile is one long-lived "git cat-file --batch". It is fed full object
// IDs only, one per line.
type catFile struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
	// broken is set once the stream is at an unknown position, after which
	// close kills git instead of waiting for it to drain.
	broken bool
}

func startCatFile(ctx context.Context, dir string) (*catFile, error) {
	cmd := command(ctx, dir, "cat-file", "--batch")

	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGit, err)
	}

	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()

		return nil, fmt.Errorf("%w: %w", ErrGit, err)
	}

	if err := cmd.Start(); err != nil {
		return nil, ctxOr(ctx, ErrGit)
	}

	return &catFile{cmd: cmd, in: in, out: bufio.NewReader(out), broken: false}, nil
}

// read returns the type and content of object oid, failing with
// ErrTooLarge when it is over limit bytes. After any error the stream is
// unusable and the caller must close.
func (c *catFile) read(oid string, limit int64) (string, []byte, error) {
	typ, data, err := c.readObject(oid, limit)
	if err != nil {
		c.broken = true
	}

	return typ, data, err
}

// readObject speaks the --batch protocol: the reply is "<id> <type>
// <size>\n<content>\n", or "<id> missing\n".
func (c *catFile) readObject(oid string, limit int64) (string, []byte, error) {
	if c.broken {
		return "", nil, ErrMalformed
	}

	if _, err := io.WriteString(c.in, oid+"\n"); err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrGit, err)
	}

	line, err := c.out.ReadSlice('\n')
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrGit, err)
	}

	fields := strings.Split(string(line[:len(line)-1]), " ")
	if len(fields) == 2 && fields[0] == oid && fields[1] == "missing" {
		return "", nil, ErrMissingObject
	}

	if len(fields) != 3 || fields[0] != oid {
		return "", nil, ErrMalformed
	}

	size, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || size < 0 {
		return "", nil, ErrMalformed
	}

	if size > limit {
		return "", nil, ErrTooLarge
	}

	data := make([]byte, size+1)
	if _, err := io.ReadFull(c.out, data); err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrGit, err)
	}

	if data[size] != '\n' {
		return "", nil, ErrMalformed
	}

	return fields[1], data[:size], nil
}

// close ends git: closing stdin lets an idle cat-file exit, and a broken
// stream is killed, since git may be blocked writing content nobody reads.
func (c *catFile) close() {
	if c.broken {
		_ = c.cmd.Process.Kill()
	}

	_ = c.in.Close()
	_ = c.cmd.Wait()
}
