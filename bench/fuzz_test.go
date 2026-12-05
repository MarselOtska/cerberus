package bench

import (
	"errors"
	"strings"
	"testing"
)

// FuzzParseExpect checks that any input either decodes to an Expect that
// holds the invariants or fails with one of the three sentinels.
func FuzzParseExpect(f *testing.F) {
	f.Add([]byte(validExpect))
	f.Add([]byte("suite: benign\ntitle: t\nmalicious: false\nexpect_rules: []\nexpect_verdict: pass\nnotes: \"\"\n"))
	f.Add([]byte("suite: &a workflow\n"))
	f.Add([]byte("- [[[[\n"))

	f.Fuzz(func(t *testing.T, src []byte) {
		e, err := ParseExpect(src)
		if err != nil {
			if !errors.Is(err, ErrExpectShape) && !errors.Is(err, ErrExpectKey) && !errors.Is(err, ErrExpectValue) {
				t.Fatalf("unexpected error %v", err)
			}

			return
		}

		if e.Title == "" || (e.Suite == SuiteBenign) == e.Malicious || e.Malicious == (len(e.Rules) == 0) {
			t.Fatalf("accepted an inconsistent case: %+v", e)
		}

		for _, id := range e.Rules {
			if !ruleID.MatchString(id) {
				t.Fatalf("accepted rule ID %q", id)
			}
		}
	})
}

// FuzzParseArchive checks that an accepted archive only names clean,
// distinct paths, so writing it cannot leave the case's repository.
func FuzzParseArchive(f *testing.F) {
	f.Add([]byte("-- base/AGENTS.md --\n# A\n-- head/AGENTS.md --\n# B\n-- commit --\nmsg\n"))
	f.Add([]byte("-- head/a.png.b64 --\naGk=\n"))
	f.Add([]byte("-- head/../x --\n"))

	f.Fuzz(func(t *testing.T, src []byte) {
		ar, err := ParseArchive(src)
		if err != nil {
			if !errors.Is(err, ErrArchive) {
				t.Fatalf("unexpected error %v", err)
			}

			return
		}

		if ar.Commit == "" || len(ar.Base)+len(ar.Head) == 0 {
			t.Fatalf("accepted an empty archive")
		}

		checkTree(t, ar.Base)
		checkTree(t, ar.Head)
	})
}

func checkTree(t *testing.T, tree []File) {
	t.Helper()

	if !consistentTree(tree) {
		t.Fatalf("accepted a tree with a repeated path")
	}

	for _, file := range tree {
		if !cleanPath(file.Path) || strings.HasPrefix(file.Path, "/") {
			t.Fatalf("accepted path %q", file.Path)
		}
	}
}
