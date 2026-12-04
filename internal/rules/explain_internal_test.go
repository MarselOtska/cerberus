package rules

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
)

// pageKeys are the front matter keys every rule page has, in order.
func pageKeys() []string {
	return []string{"id", "severity", "category", "stage", "incidents", "fix", "suppress"}
}

// TestExplainPages checks that every rule ID has a page whose front matter
// has every key, names the ID, and gives the stage decide uses.
func TestExplainPages(t *testing.T) {
	t.Parallel()

	for _, id := range IDs() {
		t.Run(id, func(t *testing.T) {
			t.Parallel()

			page, ok := Explain(id)
			if !ok {
				t.Fatalf("no page")
			}

			if !strings.Contains(page, "\n# "+id+": ") {
				t.Errorf("no heading that names %s", id)
			}

			checkFrontMatter(t, id, page)
		})
	}
}

// checkFrontMatter checks a page's front matter: every key in order, the
// rule's ID and stage, a value for each text key and a list of incidents.
func checkFrontMatter(t *testing.T, id, page string) {
	t.Helper()

	fm := readFrontMatter(splitLines(review.NewUntrusted(page)))
	if fm.read != readOK || fm.doc.kind != yMap {
		t.Fatalf("front matter does not read: %v", fm.read)
	}

	if diff := cmp.Diff(pageKeys(), fm.doc.keys); diff != "" {
		t.Errorf("keys (-want +got):\n%s", diff)
	}

	stage := "stable"
	if decide.Experimental(id) {
		stage = "experimental"
	}

	want := map[string]string{"id": id, "stage": stage}

	for _, key := range pageKeys() {
		v, _ := fm.doc.get(key)

		switch {
		case key == "incidents":
			if v.kind != yList {
				t.Errorf("incidents is not a list")
			}
		case want[key] != "" && v.text != want[key]:
			t.Errorf("%s: got %q, want %q", key, v.text, want[key])
		case v.kind != yScalar || strings.TrimSpace(v.text) == "":
			t.Errorf("%s is empty", key)
		}
	}
}

// TestExplainNamesRegistered checks that every page is for a rule ID the
// package emits, and that IDs lists each once.
func TestExplainNamesRegistered(t *testing.T) {
	t.Parallel()

	ids := IDs()

	pages := docPages()
	if len(pages) != len(ids) {
		t.Errorf("%d pages for %d rule IDs", len(pages), len(ids))
	}

	for id := range pages {
		if !slices.Contains(ids, id) {
			t.Errorf("page %s names no registered rule", id)
		}
	}

	sorted := slices.Clone(ids)
	slices.Sort(sorted)

	if len(slices.Compact(sorted)) != len(ids) {
		t.Errorf("IDs lists a rule twice: %v", ids)
	}

	if _, ok := Explain("AGT-999"); ok {
		t.Errorf("Explain gave a page for an unknown ID")
	}
}

// TestIDsRegistered checks that IDs is every rule ID the package emits: the
// string constants named *ID in its source are exactly IDs, and no other
// string literal in its source has the shape of a rule ID, so a finding can
// carry only an ID that IDs lists.
func TestIDsRegistered(t *testing.T) {
	t.Parallel()

	consts, stray := ruleIDLiterals(t)

	ids := slices.Clone(IDs())
	slices.Sort(ids)
	slices.Sort(consts)

	if diff := cmp.Diff(consts, ids); diff != "" {
		t.Errorf("IDs (-rule ID constants +IDs):\n%s", diff)
	}

	if len(stray) > 0 {
		t.Errorf("rule IDs written as literals, not through a constant: %v", stray)
	}
}

// ruleIDLiterals are the values of the string constants named *ID that
// have the shape of a rule ID in the package's non-test source, and every
// other string literal of that shape, with its position.
func ruleIDLiterals(t *testing.T) ([]string, []string) {
	t.Helper()

	shape := regexp.MustCompile(`^[A-Z]{2,4}-(?:[0-9]{3}|[A-Z]{2,})$`)
	fset := gotoken.NewFileSet()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}

	var consts, stray []string

	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}

		file, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		c, l := fileIDLiterals(fset, file, shape)
		consts, stray = append(consts, c...), append(stray, l...)
	}

	return consts, stray
}

// fileIDLiterals are ruleIDLiterals for one file.
func fileIDLiterals(fset *gotoken.FileSet, file *ast.File, shape *regexp.Regexp) ([]string, []string) {
	var consts, stray []string

	ast.Inspect(file, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok {
			consts = append(consts, specIDs(vs, shape)...)

			return false
		}

		if lit, ok := literal([]ast.Expr{expr(n)}, 0); ok && shape.MatchString(lit) {
			stray = append(stray, fset.Position(n.Pos()).String()+" "+lit)
		}

		return true
	})

	return consts, stray
}

// specIDs are the rule IDs a const or var spec gives names ending in ID.
func specIDs(vs *ast.ValueSpec, shape *regexp.Regexp) []string {
	var out []string

	for i, name := range vs.Names {
		if lit, ok := literal(vs.Values, i); ok && strings.HasSuffix(name.Name, "ID") && shape.MatchString(lit) {
			out = append(out, lit)
		}
	}

	return out
}

// expr is n when it is an expression, else nil.
func expr(n ast.Node) ast.Expr {
	e, _ := n.(ast.Expr)

	return e
}

// literal is the string value of values[i] when it is a string literal.
func literal(values []ast.Expr, i int) (string, bool) {
	if i >= len(values) {
		return "", false
	}

	bl, ok := values[i].(*ast.BasicLit)
	if !ok || bl.Kind != gotoken.STRING {
		return "", false
	}

	v, err := strconv.Unquote(bl.Value)

	return v, err == nil
}
