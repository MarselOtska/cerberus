package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
)

const (
	msgDepNew       = "Dependency: new package version with an install script, which runs when the package is installed"
	msgDepParse     = "Lockfile: file could not be parsed, so install scripts could not be checked"
	msgDepUnchecked = "Lockfile: the file uses a form this rule does not read or is too large, so install scripts could not be checked"
	msgDepOmitted   = "Lockfile: more than 50 new package versions have install scripts; the rest of the file is not reported"
)

func medium(line int, msg, evidence string) ruleGot {
	return ruleGot{line, review.SeverityMedium, msg, evidence}
}

func TestDEP001(t *testing.T) {
	t.Parallel()

	note := rules.ExperimentalNote
	npmBase := `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/esbuild": {"version": "0.19.0", "hasInstallScript": true},
    "node_modules/left-pad": {"version": "1.3.0"}
  }
}`
	npmHead := `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/esbuild": {"version": "0.19.0", "hasInstallScript": true},
    "node_modules/left-pad": {"version": "1.3.0", "hasInstallScript": true},
    "node_modules/evil": {"version": "1.0.0", "hasInstallScript": true},
    "node_modules/plain": {"version": "2.0.0"}
  }
}`
	npmBump := strings.Replace(npmBase, `"0.19.0"`, `"0.20.0"`, 1)
	pnpmBase := "lockfileVersion: '6.0'\n\npackages:\n\n  /esbuild@0.19.0:\n    resolution: {integrity: sha512-x}\n    requiresBuild: true\n    dev: true\n"
	pnpmHead := pnpmBase + "\n  /evil@1.0.0:\n    resolution: {integrity: sha512-y}\n    requiresBuild: true\n\n  /plain@1.0.0:\n    resolution: {integrity: sha512-z}\n"
	pnpmFlow := "packages:\n  /evil@1.0.0: {requiresBuild: true}\n"
	pnpmAlias := "packages:\n  /evil@1.0.0:\n    <<: *build\n"

	tests := []struct {
		name       string
		file       changeset.File
		base, head rules.MapTree
		want       []ruleGot
	}{
		{
			name: "npm: new and newly flagged",
			file: modified("package-lock.json", changeset.StatusModified),
			base: rules.MapTree{"package-lock.json": npmBase},
			head: rules.MapTree{"package-lock.json": npmHead},
			want: []ruleGot{
				medium(7, msgDepNew+note, `    "node_modules/left-pad": {"version": "1.3.0", "hasInstallScript": true},`),
				medium(8, msgDepNew+note, `    "node_modules/evil": {"version": "1.0.0", "hasInstallScript": true},`),
			},
		},
		{
			name: "npm: a new version of a flagged package",
			file: modified("package-lock.json", changeset.StatusModified),
			base: rules.MapTree{"package-lock.json": npmBase},
			head: rules.MapTree{"package-lock.json": npmBump},
			want: []ruleGot{medium(6, msgDepNew+note, `    "node_modules/esbuild": {"version": "0.20.0", "hasInstallScript": true},`)},
		},
		{
			name: "npm: unchanged",
			file: modified("package-lock.json", changeset.StatusModified),
			base: rules.MapTree{"package-lock.json": npmBase},
			head: rules.MapTree{"package-lock.json": npmBase + "\n"},
			want: nil,
		},
		{
			name: "npm shrinkwrap in a subdirectory, new file",
			file: modified("web/npm-shrinkwrap.json", changeset.StatusAdded),
			head: rules.MapTree{"web/npm-shrinkwrap.json": npmBase},
			want: []ruleGot{medium(6, msgDepNew+note, `    "node_modules/esbuild": {"version": "0.19.0", "hasInstallScript": true},`)},
		},
		{
			name: "npm: does not parse",
			file: addedTo("package-lock.json", `{"packages": {`),
			head: rules.MapTree{"package-lock.json": "keep\n{\"packages\": {\n"},
			want: []ruleGot{medium(2, msgDepParse+note, `{"packages": {`)},
		},
		{
			name: "npm: lockfile v1 has no install script field",
			file: modified("package-lock.json", changeset.StatusAdded),
			head: rules.MapTree{"package-lock.json": `{"lockfileVersion": 1, "dependencies": {"evil": {"version": "1.0.0"}}}`},
			want: nil,
		},
		{
			name: "pnpm: new package that requires a build",
			file: modified("pnpm-lock.yaml", changeset.StatusModified),
			base: rules.MapTree{"pnpm-lock.yaml": pnpmBase},
			head: rules.MapTree{"pnpm-lock.yaml": pnpmHead},
			want: []ruleGot{medium(10, msgDepNew+note, "  /evil@1.0.0:")},
		},
		{
			name: "pnpm: flow mapping",
			file: modified("pnpm-lock.yaml", changeset.StatusAdded),
			head: rules.MapTree{"pnpm-lock.yaml": pnpmFlow},
			want: []ruleGot{medium(2, msgDepUnchecked+note, "  /evil@1.0.0: {requiresBuild: true}")},
		},
		{
			name: "pnpm: merge key",
			file: modified("pnpm-lock.yaml", changeset.StatusAdded),
			head: rules.MapTree{"pnpm-lock.yaml": pnpmAlias},
			want: []ruleGot{medium(3, msgDepUnchecked+note, "    <<: *build")},
		},
		{
			name: "yarn is not read",
			file: modified("yarn.lock", changeset.StatusAdded),
			head: rules.MapTree{"yarn.lock": "evil@1.0.0:\n  version \"1.0.0\"\n"},
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := changeset.Diff{Files: []changeset.File{tc.file}}

			got := gotOf(rules.Run(rules.Input{Diff: d, Base: tc.base, Head: tc.head}), rules.DEP001ID)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// One lockfile gives at most 50 findings and one for the rest.
func TestDEP001Omitted(t *testing.T) {
	t.Parallel()

	var b strings.Builder

	b.WriteString("{\"packages\": {\n")

	for i := range 60 {
		fmt.Fprintf(&b, "  \"node_modules/p%d\": {\"version\": \"1.0.0\", \"hasInstallScript\": true},\n", i)
	}

	b.WriteString("  \"node_modules/last\": {}\n}}\n")

	d := changeset.Diff{Files: []changeset.File{modified("package-lock.json", changeset.StatusAdded)}}

	got := gotOf(rules.Run(rules.Input{Diff: d, Head: rules.MapTree{"package-lock.json": b.String()}}), rules.DEP001ID)
	if len(got) != 51 || !strings.HasPrefix(got[50].Message, msgDepOmitted) {
		t.Errorf("got %d findings, last %+v", len(got), got[len(got)-1])
	}
}
