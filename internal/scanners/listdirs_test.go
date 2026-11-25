package scanners

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// Only the osv-scanner session may list every directory: sandbox.Spec.ListDirs
// widens what a scanner can see, and osv-scanner is the one that needs it. This
// reads the package's source, so a new session that sets listDirs fails here
// even if no test runs it.
func TestOnlyOSVSessionListsDirs(t *testing.T) {
	t.Parallel()

	sets, specs := listDirsSettings(t)

	// Every session literal sets listDirs to false; scanDeps alone turns it on.
	var on []string

	for _, s := range sets {
		if !strings.HasSuffix(s, "listDirs: false") {
			on = append(on, s)
		}
	}

	if diff := cmp.Diff([]string{"scanDeps: side.session.listDirs = true"}, on); diff != "" {
		t.Errorf("listDirs set outside the osv-scanner session (-want +got):\n%s", diff)
	}

	if len(sets) < 2 {
		t.Errorf("found %d listDirs settings, want the session literals too: %q", len(sets), sets)
	}

	// The spec passes the session's flag through and sets it nowhere else.
	if diff := cmp.Diff([]string{"spec: ListDirs: s.listDirs"}, specs); diff != "" {
		t.Errorf("sandbox.Spec.ListDirs (-want +got):\n%s", diff)
	}
}

// listDirsSettings lists, as "func: setting", every place the package's
// non-test source sets a session's listDirs or a sandbox.Spec's ListDirs. An
// unkeyed session or sandbox.Spec literal could set either without naming it,
// so it is listed as a setting that is never false.
func listDirsSettings(t *testing.T) (sets, specs []string) {
	t.Helper()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()

	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}

		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}

		// Package-level var declarations too, not only function bodies.
		for _, decl := range file.Decls {
			where := "var"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where = fn.Name.Name
			}

			ast.Inspect(decl, func(n ast.Node) bool {
				sets, specs = appendSetting(where, n, sets, specs)

				return true
			})
		}
	}

	return sets, specs
}

func appendSetting(fn string, n ast.Node, sets, specs []string) ([]string, []string) {
	switch n := n.(type) {
	case *ast.KeyValueExpr:
		key, _ := n.Key.(*ast.Ident)
		if key != nil && key.Name == "listDirs" {
			sets = append(sets, fn+": listDirs: "+exprString(n.Value))
		}

		if key != nil && key.Name == "ListDirs" {
			specs = append(specs, fn+": ListDirs: "+exprString(n.Value))
		}
	case *ast.AssignStmt:
		sets, specs = appendAssign(fn, n, sets, specs)
	case *ast.CompositeLit:
		if t := exprString(n.Type); (t == "session" || t == "sandbox.Spec") && len(n.Elts) > 0 {
			if _, keyed := n.Elts[0].(*ast.KeyValueExpr); !keyed {
				sets = append(sets, fn+": unkeyed "+t+" literal")
			}
		}
	}

	return sets, specs
}

// appendAssign records an assignment to a listDirs or ListDirs field.
func appendAssign(fn string, n *ast.AssignStmt, sets, specs []string) ([]string, []string) {
	for i, lhs := range n.Lhs {
		sel, ok := lhs.(*ast.SelectorExpr)
		if !ok || i >= len(n.Rhs) {
			continue
		}

		switch sel.Sel.Name {
		case "listDirs":
			sets = append(sets, fn+": "+exprString(sel)+" = "+exprString(n.Rhs[i]))
		case "ListDirs":
			specs = append(specs, fn+": "+exprString(sel)+" = "+exprString(n.Rhs[i]))
		}
	}

	return sets, specs
}

// exprString prints the identifiers, selectors and literals this test reads.
func exprString(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return exprString(e.X) + "." + e.Sel.Name
	case *ast.BasicLit:
		return e.Value
	default:
		return "<expr>"
	}
}
