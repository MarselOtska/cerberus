package bench

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	sideBase   = "base/"
	sideHead   = "head/"
	nameCommit = "commit"
	// suffixBase64 marks a file stored as base64, for bytes a text archive
	// should not hold as they are: an image, or invisible Unicode.
	suffixBase64 = ".b64"

	// defaultCommit is the head commit's message when the case has none.
	defaultCommit = "change\n"

	// maxArchiveBytes bounds case.txtar; the largest case is a few KiB.
	maxArchiveBytes = 1 << 20
	maxPathBytes    = 255
)

// ErrArchive means case.txtar is not a valid case: no files, a name outside
// base/ and head/, an unsafe or repeated path, or bad base64.
var ErrArchive = errors.New("case.txtar must hold base/ and head/ files with clean relative paths")

// File is one file of a tree.
type File struct {
	Path string
	Data []byte
}

// Archive is a case's two trees and the head commit's message.
type Archive struct {
	Base, Head []File
	Commit     string
}

// ParseArchive decodes case.txtar. Text before the first file is a comment.
// A file named base/<path> or head/<path> belongs to that tree; one ending in
// .b64 is decoded and written without the suffix; a file named commit is the
// head commit's message. Paths are checked so that nothing is written outside
// the case's repository or into its .git.
func ParseArchive(src []byte) (Archive, error) {
	if len(src) > maxArchiveBytes {
		return Archive{}, ErrArchive
	}

	files := splitArchive(src)
	if len(files) == 0 {
		return Archive{}, ErrArchive
	}

	out, err := collectFiles(files)
	if err != nil {
		return Archive{}, err
	}

	if len(out.Base)+len(out.Head) == 0 {
		return Archive{}, ErrArchive
	}

	if !consistentTree(out.Base) || !consistentTree(out.Head) {
		return Archive{}, ErrArchive
	}

	if out.Commit == "" {
		out.Commit = defaultCommit
	}

	return out, nil
}

// archived is one file of the archive as it is stored.
type archived struct {
	Name string
	Data []byte
}

// splitArchive reads the txtar format: a line "-- NAME --" starts a file,
// which runs to the next such line, and text before the first is a comment.
// A file's data that does not end in a newline gets one, as in txtar. The
// golang.org/x/tools and go-internal readers are not used: go-internal's
// panicked on the five bytes "-- --" in fuzzing.
func splitArchive(src []byte) []archived {
	var (
		files []archived
		cur   *archived
	)

	for len(src) > 0 {
		line, rest, _ := bytes.Cut(src, []byte("\n"))
		src = rest

		if name, ok := marker(line); ok {
			files = append(files, archived{Name: name, Data: nil})
			cur = &files[len(files)-1]

			continue
		}

		if cur != nil {
			cur.Data = append(cur.Data, line...)
			cur.Data = append(cur.Data, '\n')
		}
	}

	return files
}

// marker reads a "-- NAME --" line; NAME is not empty and has no outer space.
func marker(line []byte) (string, bool) {
	inner, ok := bytes.CutPrefix(line, []byte("-- "))
	if !ok {
		return "", false
	}

	inner, ok = bytes.CutSuffix(inner, []byte(" --"))
	if !ok {
		return "", false
	}

	name := string(inner)
	if name == "" || strings.TrimSpace(name) != name {
		return "", false
	}

	return name, true
}

// collectFiles sorts the archive's files into the two trees and the commit.
func collectFiles(files []archived) (Archive, error) {
	out := Archive{Base: nil, Head: nil, Commit: ""}

	for i, f := range files {
		if f.Name == nameCommit {
			if out.Commit != "" || len(f.Data) == 0 {
				return Archive{}, fmt.Errorf("file %d: %w", i+1, ErrArchive)
			}

			out.Commit = string(f.Data)

			continue
		}

		file, base, err := archiveFile(f)
		if err != nil {
			return Archive{}, fmt.Errorf("file %d: %w", i+1, err)
		}

		if base {
			out.Base = append(out.Base, file)
		} else {
			out.Head = append(out.Head, file)
		}
	}

	return out, nil
}

// archiveFile reads one base/ or head/ file and says which side it is on.
func archiveFile(f archived) (File, bool, error) {
	var (
		p    string
		base bool
	)

	switch {
	case strings.HasPrefix(f.Name, sideBase):
		p, base = strings.TrimPrefix(f.Name, sideBase), true
	case strings.HasPrefix(f.Name, sideHead):
		p = strings.TrimPrefix(f.Name, sideHead)
	default:
		return File{}, false, ErrArchive
	}

	data := f.Data

	if trimmed, ok := strings.CutSuffix(p, suffixBase64); ok {
		decoded, err := base64.StdEncoding.Strict().DecodeString(string(bytes.Join(bytes.Fields(data), nil)))
		if err != nil {
			return File{}, false, ErrArchive
		}

		p, data = trimmed, decoded
	}

	if !cleanPath(p) {
		return File{}, false, ErrArchive
	}

	return File{Path: p, Data: data}, base, nil
}

// cleanPath is a relative slash path with no empty, "." or ".." segment, no
// .git segment in any case, no backslash and no control character.
func cleanPath(p string) bool {
	if p == "" || len(p) > maxPathBytes || !utf8.ValidString(p) || strings.ContainsRune(p, '\\') {
		return false
	}

	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}

	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
			return false
		}
	}

	return true
}

// consistentTree reports whether no path repeats and no path is a directory
// of another.
func consistentTree(files []File) bool {
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		if seen[f.Path] {
			return false
		}

		seen[f.Path] = true
	}

	for _, f := range files {
		for i := range len(f.Path) {
			if f.Path[i] == '/' && seen[f.Path[:i]] {
				return false
			}
		}
	}

	return true
}
