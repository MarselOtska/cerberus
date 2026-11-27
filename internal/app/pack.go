package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
)

// The errors that stop a scan before it writes a pack.
var (
	// ErrPackNeedsScanners means --pack was given with --no-scanners. Without
	// gitleaks no secret is known, so none could be masked before the pack
	// leaves for the model (threat T8).
	ErrPackNeedsScanners = errors.New("--pack needs the scanners: without gitleaks no secret is masked")
	// ErrPRTextTooLarge means a title or body file is larger than GitHub
	// allows. It is refused, not cut: a cut here could split a secret the
	// pack would then fail to mask.
	ErrPRTextTooLarge = errors.New("pull request text file is larger than GitHub allows")
	// ErrPRTextFile means a title or body path is not a regular file.
	ErrPRTextFile = errors.New("pull request text file is not a regular file")
)

// The largest title and body files read: GitHub's limits in characters, at
// four bytes each. The pack cuts both to its own caps, after masking.
const (
	maxTitleFile = 256 * 4
	maxBodyFile  = 65536 * 4
)

// prText is the pull request's title and body, for the pack.
type prText struct {
	title, body review.Untrusted
}

// readPRText reads the title and body files. A path left empty is an empty
// string, as for a local scan.
func readPRText(titleFile, bodyFile string) (prText, error) {
	title, err := readPRFile(titleFile, maxTitleFile)
	if err != nil {
		return prText{}, fmt.Errorf("scan: title file: %w", err)
	}

	body, err := readPRFile(bodyFile, maxBodyFile)
	if err != nil {
		return prText{}, fmt.Errorf("scan: body file: %w", err)
	}

	return prText{title: title, body: body}, nil
}

func readPRFile(path string, limit int64) (review.Untrusted, error) {
	none := review.NewUntrusted("")
	if path == "" {
		return none, nil
	}

	// O_NONBLOCK so a FIFO at the path cannot hang the scan; it is refused
	// below as not a regular file.
	//nolint:gosec // G304: the path is the caller's flag.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return none, pathless(err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return none, pathless(err)
	}

	if !info.Mode().IsRegular() {
		return none, ErrPRTextFile
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return none, pathless(err)
	}

	if int64(len(data)) > limit {
		return none, ErrPRTextTooLarge
	}

	return review.NewUntrusted(string(data)), nil
}

// withPRText adds the pull request's title and body to the texts the scanners
// read, so gitleaks finds a secret there and the pack masks it before it
// leaves Analyze (T9). The rules do not read them: the trace does not hold the
// pull request's text, so replay would not take the path the scan took. A
// leak gitleaks finds there is in the scanners' trace like any other.
func withPRText(texts []changeset.Text, pr prText) []changeset.Text {
	out := make([]changeset.Text, 0, 2+len(texts))

	for _, t := range []changeset.Text{
		{Path: changeset.PathTitle, Content: pr.title},
		{Path: changeset.PathBody, Content: pr.body},
	} {
		if t.Content.Len() > 0 {
			out = append(out, t)
		}
	}

	return append(out, texts...)
}

// writePack writes the pack to path, a new file.
func writePack(path string, p pack.Pack) error {
	data, err := p.Encode()
	if err != nil {
		return fmt.Errorf("pack: %w", err)
	}

	if err := writeNewFile(path, data); err != nil {
		return fmt.Errorf("pack: %w", err)
	}

	return nil
}

// createNew creates path for writing. O_EXCL refuses a file or a symlink
// already there, so a run never writes through one another step planted.
func createNew(path string) (*os.File, error) {
	//nolint:gosec // G304: the path is the caller's flag.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, pathless(err)
	}

	return f, nil
}

// writeNewFile writes data to path, a new file, and removes it again if the
// write fails, so a later step never reads half a file.
func writeNewFile(path string, data []byte) error {
	f, err := createNew(path)
	if err != nil {
		return err
	}

	if err := writeAndClose(f, data); err != nil {
		_ = os.Remove(path)

		return err
	}

	return nil
}
