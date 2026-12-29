package p2p

import (
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestV11_19_ProductionCodeDoesNotReferenceV11PeerSymbols(t *testing.T) {
	allowed := map[string]bool{filepath.Join("..", "p2p", "peer_v11.go"): true, filepath.Join("..", "node", "node_key_v11.go"): true}
	fset := token.NewFileSet()
	names := map[string]bool{}
	add := func(id *ast.Ident) {
		if id.IsExported() {
			names[id.Name] = true
		}
	}
	for path := range allowed {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				add(d.Name)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						add(s.Name)
					case *ast.ValueSpec:
						for _, id := range s.Names {
							add(id)
						}
					}
				}
			}
		}
	}
	if len(names) < 6 || !names["EnableWireV11"] || !names["LoadOrCreateNodeKeyV11"] || !names["Write"] {
		t.Fatalf("missing declarations: %v", names)
	}
	var files []*ast.File
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		if !allowed[path] && path != filepath.Join("..", "p2p", "sync_runtime_v11.go") &&
			path != filepath.Join("..", "node", "sync_v11.go") {
			ast.Inspect(f, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && names[id.Name] && id.Name != "Write" {
					t.Errorf("%s references %s", fset.Position(id.Pos()), id.Name)
				}
				return true
			})
		}
		if filepath.Dir(path) == filepath.Join("..", "p2p") {
			match, err := build.Default.MatchFile(".", d.Name())
			if err != nil {
				return err
			}
			if match {
				files = append(files, f)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Write is on an unexported adapter. Resolve its uses in this package
	// without flagging unrelated io.Writer methods across the repository.
	out, err := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	exports := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if path, file, ok := strings.Cut(line, "\t"); ok {
			exports[path] = file
		}
	}
	cfg := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
	if _, err := cfg.Check("github.com/noegesis/noegesis/p2p", fset, files, info); err != nil {
		t.Fatal(err)
	}
	for id, obj := range info.Uses {
		if id.Name == "Write" && allowed[fset.Position(obj.Pos()).Filename] && !allowed[fset.Position(id.Pos()).Filename] {
			t.Errorf("%s references progressSocket.Write", fset.Position(id.Pos()))
		}
	}
}
