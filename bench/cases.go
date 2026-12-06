package bench

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

const (
	fileArchive = "case.txtar"
	fileExpect  = "expect.yaml"

	// maxCaseFile bounds what LoadCases reads before the decoders' own caps.
	maxCaseFile = maxArchiveBytes + 1
)

// ErrCases means the cases directory is not laid out as
// <suite>/<id>/{case.txtar,expect.yaml}, or holds no case.
var ErrCases = errors.New("cases directory must hold <suite>/<id>/ with case.txtar and expect.yaml only")

// caseID is a case's directory name.
var caseID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// suites is the order the suites are reported in.
func suites() []string {
	return []string{SuiteAgentConfig, SuiteWorkflow, SuiteSecrets, SuiteDeps, SuiteInjection, SuiteBenign}
}

// Case is one loaded case.
type Case struct {
	ID      string
	Expect  Expect
	Archive Archive
}

// LoadCases reads every case under dir, ordered by suite and then by ID.
// Anything else in the directory is an error, so a misplaced case is not
// silently skipped.
func LoadCases(dir string) ([]Case, error) {
	suiteDirs, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cases: %w", err)
	}

	var cases []Case

	for _, s := range suiteDirs {
		if !s.IsDir() || !slices.Contains(suites(), s.Name()) {
			return nil, ErrCases
		}

		loaded, err := loadSuite(filepath.Join(dir, s.Name()), s.Name())
		if err != nil {
			return nil, err
		}

		cases = append(cases, loaded...)
	}

	if len(cases) == 0 {
		return nil, ErrCases
	}

	slices.SortStableFunc(cases, func(a, b Case) int {
		return slices.Index(suites(), a.Expect.Suite) - slices.Index(suites(), b.Expect.Suite)
	})

	return cases, nil
}

// loadSuite reads the cases of one suite directory, in name order.
func loadSuite(dir, suite string) ([]Case, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cases: %w", err)
	}

	cases := make([]Case, 0, len(entries))

	for _, e := range entries {
		if !e.IsDir() || !caseID.MatchString(e.Name()) {
			return nil, ErrCases
		}

		c, err := loadCase(filepath.Join(dir, e.Name()), e.Name())
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", suite, e.Name(), err)
		}

		if c.Expect.Suite != suite {
			return nil, fmt.Errorf("%s/%s: %w", suite, e.Name(), ErrCases)
		}

		cases = append(cases, c)
	}

	return cases, nil
}

// loadCase reads one case directory, which holds the two files and nothing else.
func loadCase(dir, id string) (Case, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Case{}, fmt.Errorf("cases: %w", err)
	}

	if len(entries) != 2 {
		return Case{}, ErrCases
	}

	archiveSrc, err := readCapped(filepath.Join(dir, fileArchive))
	if err != nil {
		return Case{}, err
	}

	expectSrc, err := readCapped(filepath.Join(dir, fileExpect))
	if err != nil {
		return Case{}, err
	}

	ar, err := ParseArchive(archiveSrc)
	if err != nil {
		return Case{}, err
	}

	ex, err := ParseExpect(expectSrc)
	if err != nil {
		return Case{}, err
	}

	return Case{ID: id, Expect: ex, Archive: ar}, nil
}

// readCapped reads a regular file of at most maxCaseFile bytes.
func readCapped(p string) ([]byte, error) {
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCaseFile {
		return nil, ErrCases
	}

	data, err := os.ReadFile(p) //nolint:gosec // G304: the path is a case file under the cases directory the caller chose.
	if err != nil {
		return nil, fmt.Errorf("cases: %w", err)
	}

	return data, nil
}
