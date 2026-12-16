package guarded

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Keep both the content reader and the parser disconnected from production
// loading until the mandatory admission checks are implemented.
func TestInterimContentBoundary(t *testing.T) {
	blocked := map[string]string{
		"os":                      "Open OpenFile OpenInRoot OpenRoot ReadFile ReadDir DirFS",
		"io/fs":                   "ReadFile ReadDir Glob WalkDir",
		"io/ioutil":               "ReadFile ReadDir",
		"path/filepath":           "Glob Walk WalkDir",
		"fyne.io/fyne/v2/storage": "Reader",
		"fyne.io/fyne/v2/dialog":  "NewFileOpen ShowFileOpen",
		"github.com/k-dawg23/ssh-config-explorer/internal/config": "Lex Parse Visit VisitResourceReferences",
	}
	for _, dir := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			qualifiers := make(map[string]string)
			for _, imp := range f.Imports {
				pkg, _ := strconv.Unquote(imp.Path.Value)
				if blocked[pkg] == "" {
					continue
				}
				name := filepath.Base(pkg)
				if imp.Name != nil {
					name = imp.Name.Name
				}
				if name == "." {
					t.Errorf("%s imports %s without qualification", path, pkg)
				}
				qualifiers[name] = blocked[pkg]
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := sel.Sel.Name
				if name == "readPrefix" || name == "walkClassified" {
					t.Errorf("%s uses the native data reader in production", fset.Position(sel.Pos()))
				}
				if pkg, ok := sel.X.(*ast.Ident); ok &&
					strings.Contains(" "+qualifiers[pkg.Name]+" ", " "+name+" ") {
					if filepath.ToSlash(path) == "../../internal/guarded/walk.go" && pkg.Name == "config" && name == "Visit" {
						return true
					}
					if filepath.ToSlash(path) == "../../internal/guarded/resources.go" && pkg.Name == "config" && name == "VisitResourceReferences" {
						return true
					}
					t.Errorf("%s uses %s.%s outside the classified boundary", fset.Position(sel.Pos()), pkg.Name, name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
