package ledger_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestR12_P0_3_NoDirectRangeOverBlocksMempoolOrAccountTables enforces the
// Round-12 P0 #3 (B2) structural AST gate:
//
// Production code in ledger/, protocol/, and node/ MUST NOT iterate directly
// over block slices (*.blocks), mempool ID maps (*.byID), or account tables
// (*.stateRootBuckets, *.balances, *.lockedBonds, *.accounts) via `for ... range`
// or `len(...)`-bounded index loops outside the sanctioned counted iterators in
// ledger/work_iterators.go.
//
// Combined with real execution-point counting inside those iterators and
// crypto.Trie32, any uncounted non-allocating linear loop (such as Round-12
// audit mutations m_a.diff, m_b.diff, m_c.diff) is deterministically caught:
//   - Direct range/loop bypasses => caught immediately by this AST gate.
//   - Calls through the counted iterators => caught immediately by the
//     deterministic execution-point WorkCounters ratio gates in node/ tests.
func TestR12_P0_3_NoDirectRangeOverBlocksMempoolOrAccountTables(t *testing.T) {
	forbiddenFields := map[string]string{
		"blocks":           "c.forEachBlock in ledger/work_iterators.go",
		"byID":             "m.forEachByID in ledger/work_iterators.go",
		"stateRootBuckets": "c.forEachStateRootBucket in ledger/work_iterators.go",
		"balances":         "counted Trie32 account iterator",
		"lockedBonds":      "counted Trie32 account iterator",
		"accounts":         "counted Trie32 account iterator",
	}

	// Only the sanctioned counted iterator methods inside ledger/work_iterators.go
	// may range/loop directly over these fields.
	allowedFunc := func(relPath, funcName string) bool {
		if filepath.ToSlash(relPath) != "ledger/work_iterators.go" {
			return false
		}
		switch funcName {
		case "forEachBlock", "forEachByID", "forEachStateRootBucket":
			return true
		default:
			return false
		}
	}

	dirs := []string{".", "../protocol", "../node"}
	fset := token.NewFileSet()
	var violations []string

	extractForbiddenField := func(expr ast.Expr) (string, bool) {
		switch x := expr.(type) {
		case *ast.SelectorExpr:
			if _, ok := forbiddenFields[x.Sel.Name]; ok {
				return x.Sel.Name, true
			}
		case *ast.SliceExpr:
			if sel, ok := x.X.(*ast.SelectorExpr); ok {
				if _, ok := forbiddenFields[sel.Sel.Name]; ok {
					return sel.Sel.Name, true
				}
			}
		case *ast.IndexExpr:
			if sel, ok := x.X.(*ast.SelectorExpr); ok {
				if _, ok := forbiddenFields[sel.Sel.Name]; ok {
					return sel.Sel.Name, true
				}
			}
		}
		return "", false
	}

	// Detect `len(x.<field>)` inside a `for` loop condition (e.g. `for i := 0; i < len(c.blocks); i++`).
	findLenForbiddenField := func(cond ast.Expr) (string, bool) {
		if cond == nil {
			return "", false
		}
		var found string
		ast.Inspect(cond, func(n ast.Node) bool {
			if found != "" {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if !ok || id.Name != "len" {
				return true
			}
			if fld, ok := extractForbiddenField(call.Args[0]); ok {
				found = fld
				return false
			}
			return true
		})
		return found, found != ""
	}

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
				continue
			}
			fullPath := filepath.Join(dir, ent.Name())
			relPath := filepath.ToSlash(filepath.Clean(filepath.Join("ledger", fullPath)))
			file, err := parser.ParseFile(fset, fullPath, nil, 0)
			if err != nil {
				t.Fatalf("ParseFile(%s): %v", fullPath, err)
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				if allowedFunc(relPath, fn.Name.Name) {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch stmt := n.(type) {
					case *ast.RangeStmt:
						if fld, bad := extractForbiddenField(stmt.X); bad {
							pos := fset.Position(stmt.Pos())
							violations = append(violations, pos.String()+": forbidden direct `range` over `."+fld+"` in "+fn.Name.Name+" (must use "+forbiddenFields[fld]+")")
						}
					case *ast.ForStmt:
						if fld, bad := findLenForbiddenField(stmt.Cond); bad {
							pos := fset.Position(stmt.Pos())
							violations = append(violations, pos.String()+": forbidden direct `for ... len(."+fld+")` loop in "+fn.Name.Name+" (must use "+forbiddenFields[fld]+")")
						}
					}
					return true
				})
			}
		}
	}

	if len(violations) > 0 {
		for _, v := range violations {
			t.Errorf("WORK-ITERATOR AST GATE VIOLATION: %s", v)
		}
	}
}
