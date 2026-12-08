package ledger

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fileExemption defines an architect-approved, narrowly scoped invariant
// exemption for non-ledger BFT networking files (p2p/bft_*).
// Consensus packages (ledger/, protocol/, evalvm/) have ZERO exemptions.
type fileExemption struct {
	exemptImports   map[string]bool
	exemptWallClock bool
	rationale       string
}

// p2pBFTExemptions lists the ONLY architect-approved exemptions in p2p/bft_*.go.
// Every other rule (no floats, no math/big.Float, no math/cmplx, no strconv.ParseFloat,
// no json->any, no //go:linkname, no fmt.Print*, no unsafe, deterministic map range)
// still applies unconditionally to these files.
var p2pBFTExemptions = map[string]fileExemption{
	"bft_sign_state.go": {
		exemptImports: map[string]bool{
			"os":            true,
			"path/filepath": true,
		},
		rationale: "SPEC-003 §3.6 crash-safe priv_validator_state.json WAL fsync",
	},
	"bft_consensus.go": {
		exemptImports: map[string]bool{
			"time": true,
		},
		exemptWallClock: true,
		rationale:       "SPEC-003 §3.5 CometBFT PBTS proposal timeliness window & round/quorum timeouts (never on applyBlock)",
	},
}

// exportMapImporter loads compiler-exact package export data via `go list -export`
// and `go/importer.ForCompiler(..., "gc", ...)`, keeping zero external dependencies.
type exportMapImporter struct {
	mu      sync.Mutex
	exports map[string]string
	base    types.Importer
}

var (
	sharedImporterOnce sync.Once
	sharedImporter     *exportMapImporter
	sharedImporterErr  error
)

func getSharedImporter(fset *token.FileSet) (types.Importer, error) {
	sharedImporterOnce.Do(func() {
		exports := make(map[string]string)
		// Preload export paths for all consensus packages, p2p, and stdlib packages
		// exercised by the adversarial test suite in one batched `go list` invocation.
		targets := []string{
			"github.com/noegesis/noegesis/ledger",
			"github.com/noegesis/noegesis/protocol",
			"github.com/noegesis/noegesis/evalvm",
			"github.com/noegesis/noegesis/p2p",
			"net", "net/http", "os", "os/exec", "io/ioutil", "io",
			"time", "math", "math/big", "math/bits", "math/cmplx", "math/rand",
			"strconv", "encoding/json", "fmt", "unsafe", "bytes",
		}
		args := append([]string{"list", "-e", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}"}, targets...)
		cmd := exec.Command("go", args...)
		out, err := cmd.Output()
		if err != nil {
			sharedImporterErr = fmt.Errorf("go list -export failed: %w", err)
			return
		}
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), "\t", 2)
			if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
				exports[parts[0]] = parts[1]
			}
		}
		sharedImporter = &exportMapImporter{exports: exports}
	})
	if sharedImporterErr != nil {
		return nil, sharedImporterErr
	}
	lookup := func(path string) (io.ReadCloser, error) {
		sharedImporter.mu.Lock()
		expPath, ok := sharedImporter.exports[path]
		sharedImporter.mu.Unlock()
		if !ok || expPath == "" {
			out, err := exec.Command("go", "list", "-e", "-export", "-f", "{{.Export}}", path).Output()
			if err != nil {
				return nil, fmt.Errorf("resolve export for %q: %w", path, err)
			}
			expPath = strings.TrimSpace(string(out))
			if expPath == "" {
				return nil, fmt.Errorf("no export file for package %q", path)
			}
			sharedImporter.mu.Lock()
			sharedImporter.exports[path] = expPath
			sharedImporter.mu.Unlock()
		}
		return os.Open(expPath)
	}
	return importer.ForCompiler(fset, "gc", lookup), nil
}

// forbiddenConsensusImport returns true if importPath violates Consensus
// Invariants #1-#3 (Zero I/O, Zero Wall Clock, Zero Floats/Non-Determinism).
func forbiddenConsensusImport(importPath string, ex *fileExemption) (string, bool) {
	if ex != nil && ex.exemptImports[importPath] {
		return "", false
	}
	switch importPath {
	case "C", "unsafe", "net", "os", "io/ioutil", "io/fs", "path/filepath",
		"time", "math", "math/cmplx", "crypto/rand", "syscall", "plugin":
		return fmt.Sprintf("forbidden consensus import %q", importPath), true
	}
	for _, prefix := range []string{"net/", "os/", "math/rand"} {
		if strings.HasPrefix(importPath, prefix) {
			return fmt.Sprintf("forbidden consensus import %q (prefix %q)", importPath, prefix), true
		}
	}
	return "", false
}

// typeFloatViolation inspects a go/types.Type graph (handling cycles safely)
// and reports any float, complex, math/big.Float, or math/cmplx type.
func typeFloatViolation(t types.Type, seen map[types.Type]bool) (string, bool) {
	if t == nil {
		return "", false
	}
	if seen[t] {
		return "", false
	}
	seen[t] = true

	switch ty := t.(type) {
	case *types.Basic:
		if ty.Info()&(types.IsFloat|types.IsComplex) != 0 {
			return fmt.Sprintf("forbidden floating-point/complex type %q", ty.String()), true
		}
	case *types.Alias:
		if reason, bad := typeFloatViolation(types.Unalias(ty), seen); bad {
			return reason, true
		}
	case *types.Named:
		if obj := ty.Obj(); obj != nil && obj.Pkg() != nil {
			pkgPath := obj.Pkg().Path()
			if pkgPath == "math/big" && obj.Name() == "Float" {
				return "forbidden arbitrary-precision float type math/big.Float", true
			}
			if pkgPath == "math/cmplx" {
				return fmt.Sprintf("forbidden math/cmplx type %s.%s", pkgPath, obj.Name()), true
			}
		}
		if reason, bad := typeFloatViolation(ty.Underlying(), seen); bad {
			return reason, true
		}
	case *types.Pointer:
		return typeFloatViolation(ty.Elem(), seen)
	case *types.Slice:
		return typeFloatViolation(ty.Elem(), seen)
	case *types.Array:
		return typeFloatViolation(ty.Elem(), seen)
	case *types.Chan:
		return typeFloatViolation(ty.Elem(), seen)
	case *types.Map:
		if reason, bad := typeFloatViolation(ty.Key(), seen); bad {
			return reason, true
		}
		return typeFloatViolation(ty.Elem(), seen)
	case *types.Struct:
		for i := 0; i < ty.NumFields(); i++ {
			if reason, bad := typeFloatViolation(ty.Field(i).Type(), seen); bad {
				return reason, true
			}
		}
	case *types.Tuple:
		for i := 0; i < ty.Len(); i++ {
			if reason, bad := typeFloatViolation(ty.At(i).Type(), seen); bad {
				return reason, true
			}
		}
	case *types.Signature:
		if reason, bad := typeFloatViolation(ty.Params(), seen); bad {
			return reason, true
		}
		return typeFloatViolation(ty.Results(), seen)
	}
	return "", false
}

// containsEmptyInterface reports whether t (or any nested pointer/slice/array/
// map/struct field) is an empty interface (`any` / `interface{}`). Decoding JSON
// into an empty interface silently materializes JSON numbers as float64.
func containsEmptyInterface(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return true // untyped nil target
	}
	if seen[t] {
		return false
	}
	seen[t] = true

	switch ty := t.(type) {
	case *types.Alias:
		return containsEmptyInterface(types.Unalias(ty), seen)
	case *types.Named:
		return containsEmptyInterface(ty.Underlying(), seen)
	case *types.Interface:
		return ty.NumMethods() == 0
	case *types.Pointer:
		return containsEmptyInterface(ty.Elem(), seen)
	case *types.Slice:
		return containsEmptyInterface(ty.Elem(), seen)
	case *types.Array:
		return containsEmptyInterface(ty.Elem(), seen)
	case *types.Map:
		return containsEmptyInterface(ty.Key(), seen) || containsEmptyInterface(ty.Elem(), seen)
	case *types.Struct:
		for i := 0; i < ty.NumFields(); i++ {
			if containsEmptyInterface(ty.Field(i).Type(), seen) {
				return true
			}
		}
	}
	return false
}

func resolveCalledObject(call *ast.CallExpr, info *types.Info) types.Object {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return info.Uses[fn]
	case *ast.SelectorExpr:
		if sel, ok := info.Selections[fn]; ok && sel != nil {
			return sel.Obj()
		}
		return info.Uses[fn.Sel]
	}
	return nil
}

// inspectTypedFile enforces Consensus Invariants #1-#5 over a parsed and
// go/types-checked Go source file.
func inspectTypedFile(fset *token.FileSet, filename string, file *ast.File, info *types.Info, ex *fileExemption) []string {
	var violations []string
	addViolation := func(pos token.Pos, msg string) {
		line := fset.Position(pos).Line
		violations = append(violations, fmt.Sprintf("%s:%d: %s", filename, line, msg))
	}

	// 1. Directives check: forbid //go:linkname and //go:cgo_* (requires ParseComments).
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			trimmed := strings.TrimSpace(c.Text)
			if strings.HasPrefix(trimmed, "//go:linkname") || strings.HasPrefix(trimmed, "//go:cgo_") {
				addViolation(c.Pos(), fmt.Sprintf("forbidden compiler directive %q", trimmed))
			}
		}
	}

	// 2. Import check (Invariant #1-#3).
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			addViolation(imp.Pos(), fmt.Sprintf("unquote import %s: %v", imp.Path.Value, err))
			continue
		}
		if reason, bad := forbiddenConsensusImport(importPath, ex); bad {
			addViolation(imp.Pos(), reason)
		}
	}

	// 3. AST + go/types walk over every node in this file.
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.FuncDecl:
			switch node.Name.Name {
			case "OverrideActiveExam", "OverrideFutureReality", "SetExamRoot":
				addViolation(node.Pos(), fmt.Sprintf("forbidden out-of-block epoch mutator %q (Consensus Invariant #5)", node.Name.Name))
			}

		case *ast.BasicLit:
			if node.Kind == token.FLOAT || node.Kind == token.IMAG {
				addViolation(node.Pos(), fmt.Sprintf("forbidden float/imag literal %q", node.Value))
			}

		case *ast.Ident:
			if obj := info.Defs[node]; obj != nil {
				if reason, bad := typeFloatViolation(obj.Type(), map[types.Type]bool{}); bad {
					addViolation(node.Pos(), fmt.Sprintf("definition %q uses %s", node.Name, reason))
				}
			}
			if obj := info.Uses[node]; obj != nil {
				if reason, bad := typeFloatViolation(obj.Type(), map[types.Type]bool{}); bad {
					addViolation(node.Pos(), fmt.Sprintf("identifier %q uses %s", node.Name, reason))
				}
				// Check forbidden built-ins and stdlib symbols via resolved package path (immune to import aliasing).
				if b, isBuiltin := obj.(*types.Builtin); isBuiltin {
					if b.Name() == "print" || b.Name() == "println" {
						addViolation(node.Pos(), fmt.Sprintf("forbidden stdout/stderr builtin %q (Consensus Invariant #1)", b.Name()))
					}
				}
				if pkg := obj.Pkg(); pkg != nil {
					pkgPath := pkg.Path()
					name := obj.Name()
					switch pkgPath {
					case "strconv":
						if name == "ParseFloat" || name == "FormatFloat" || name == "AppendFloat" {
							addViolation(node.Pos(), fmt.Sprintf("forbidden float conversion strconv.%s", name))
						}
					case "math/big":
						if name == "Float" || name == "NewFloat" || name == "ParseFloat" {
							addViolation(node.Pos(), fmt.Sprintf("forbidden arbitrary-precision float math/big.%s", name))
						}
					case "math/cmplx":
						addViolation(node.Pos(), fmt.Sprintf("forbidden complex math math/cmplx.%s", name))
					case "fmt":
						switch name {
						case "Print", "Println", "Printf", "Fprint", "Fprintln", "Fprintf":
							addViolation(node.Pos(), fmt.Sprintf("forbidden fmt I/O output fmt.%s (Consensus Invariant #1)", name))
						}
					case "time":
						if (ex == nil || !ex.exemptWallClock) && (name == "Now" || name == "Since" || name == "Until") {
							addViolation(node.Pos(), fmt.Sprintf("forbidden wall-clock call time.%s (Consensus Invariant #2)", name))
						}
					}
				}
			}

		case *ast.CallExpr:
			// Check expression result type for floats/complex/big.Float.
			if tv, ok := info.Types[node]; ok {
				if reason, bad := typeFloatViolation(tv.Type, map[types.Type]bool{}); bad {
					addViolation(node.Pos(), fmt.Sprintf("call expression produces %s", reason))
				}
			}
			// Check encoding/json.Unmarshal and (*json.Decoder).Decode destination types:
			// decoding into `any` / `interface{}` / `map[string]any` / `[]any` creates float64 values.
			if obj := resolveCalledObject(node, info); obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "encoding/json" {
				var targetArg ast.Expr
				if obj.Name() == "Unmarshal" && len(node.Args) >= 2 {
					targetArg = node.Args[1]
				} else if obj.Name() == "Decode" && len(node.Args) >= 1 {
					targetArg = node.Args[0]
				}
				if targetArg != nil {
					argType := info.TypeOf(targetArg)
					if containsEmptyInterface(argType, map[types.Type]bool{}) {
						addViolation(node.Pos(), fmt.Sprintf("forbidden encoding/json.%s into empty interface type %v (silently decodes numbers as float64)", obj.Name(), argType))
					}
				}
			}

		case *ast.RangeStmt:
			// Consensus Invariant #4: deterministic map iteration.
			// Flag order-dependent early exits (return/break) or direct byte-stream
			// serialization/hashing inside `for ... range <map>`.
			if xType := info.TypeOf(node.X); xType != nil {
				if _, isMap := xType.Underlying().(*types.Map); isMap {
					inspectMapRangeBody(node.Body, info, addViolation)
				}
			}
		}

		if expr, ok := n.(ast.Expr); ok {
			if tv, exists := info.Types[expr]; exists {
				if reason, bad := typeFloatViolation(tv.Type, map[types.Type]bool{}); bad {
					addViolation(expr.Pos(), fmt.Sprintf("expression has %s", reason))
				}
			}
		}
		return true
	})

	// Deduplicate identical line+message reports while preserving deterministic order.
	seenMsg := make(map[string]bool, len(violations))
	dedup := make([]string, 0, len(violations))
	for _, v := range violations {
		if !seenMsg[v] {
			seenMsg[v] = true
			dedup = append(dedup, v)
		}
	}
	return dedup
}

// isNilByteSliceExpr reports whether expr is `[]byte(nil)` (used to clone an
// independent byte slice without accumulating across map iterations).
func isNilByteSliceExpr(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	id, ok := call.Args[0].(*ast.Ident)
	if !ok || id.Name != "nil" {
		return false
	}
	arr, ok := call.Fun.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return false
	}
	elem, ok := arr.Elt.(*ast.Ident)
	return ok && elem.Name == "byte"
}

// inspectMapRangeBody checks a map-range loop body for order-dependent control
// flow (early return/break) or order-dependent byte serialization / hash writes.
func inspectMapRangeBody(body *ast.BlockStmt, info *types.Info, addViolation func(token.Pos, string)) {
	if body == nil {
		return
	}
	var walk func(n ast.Node, inInnerLoopOrSwitch bool)
	walk = func(n ast.Node, inInnerLoopOrSwitch bool) {
		if n == nil {
			return
		}
		switch st := n.(type) {
		case *ast.FuncLit:
			return // do not attribute closure returns to enclosing map range
		case *ast.ReturnStmt:
			addViolation(st.Pos(), "nondeterministic early return inside map range loop (Consensus Invariant #4: sort map keys first)")
			return
		case *ast.BranchStmt:
			if st.Tok == token.BREAK && !inInnerLoopOrSwitch {
				addViolation(st.Pos(), "nondeterministic break inside map range loop (Consensus Invariant #4: sort map keys first)")
				return
			}
		case *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			ast.Inspect(st, func(child ast.Node) bool {
				if child == st || child == nil {
					return true
				}
				walk(child, true)
				return false
			})
			return
		case *ast.CallExpr:
			// Check `append(buf, ...)` onto an outer []byte accumulator inside a map range loop.
			// Fresh independent copies `append([]byte(nil), v...)` are order-independent and allowed.
			if ident, ok := st.Fun.(*ast.Ident); ok && len(st.Args) > 0 && !isNilByteSliceExpr(st.Args[0]) {
				if b, isBuiltin := info.Uses[ident].(*types.Builtin); isBuiltin && b.Name() == "append" {
					if tv, ok := info.Types[st]; ok {
						if sl, isSlice := tv.Type.Underlying().(*types.Slice); isSlice {
							if elem, isBasic := sl.Elem().Underlying().(*types.Basic); isBasic && elem.Kind() == types.Byte {
								addViolation(st.Pos(), "nondeterministic byte-slice append inside map range loop (Consensus Invariant #4: sort map keys first)")
							}
						}
					}
				}
			}
			// Check hash/buffer Write* or encoding/binary.Append* inside a map range loop.
			if sel, ok := st.Fun.(*ast.SelectorExpr); ok {
				if obj := resolveCalledObject(st, info); obj != nil {
					name := obj.Name()
					if obj.Pkg() != nil && obj.Pkg().Path() == "encoding/binary" && strings.HasPrefix(name, "Append") {
						addViolation(st.Pos(), fmt.Sprintf("nondeterministic encoding/binary.%s inside map range loop (Consensus Invariant #4)", name))
					}
					if name == "Write" || name == "WriteString" || name == "WriteByte" {
						if recv := info.TypeOf(sel.X); recv != nil {
							rs := recv.String()
							if strings.Contains(rs, "hash.Hash") || strings.Contains(rs, "bytes.Buffer") || strings.Contains(rs, "strings.Builder") {
								addViolation(st.Pos(), fmt.Sprintf("nondeterministic %s call on %s inside map range loop (Consensus Invariant #4)", name, rs))
							}
						}
					}
				}
			}
		}
		ast.Inspect(n, func(child ast.Node) bool {
			if child == n || child == nil {
				return true
			}
			walk(child, inInnerLoopOrSwitch)
			return false
		})
	}
	for _, stmt := range body.List {
		walk(stmt, false)
	}
}

// inspectSingleSourceForTest parses and type-checks a standalone Go snippet
// through the exact same go/types invariant gate used on production packages.
func inspectSingleSourceForTest(filename, src string, ex *fileExemption) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}
	imp, err := getSharedImporter(fset)
	if err != nil {
		return nil, err
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{
		Importer: imp,
		// Keep partial type info even if a hostile test uses a non-existent symbol
		// (e.g. `//go:linkname walltime runtime.walltime` or `import "C"`).
		Error: func(error) {},
	}
	_, _ = conf.Check(file.Name.Name, fset, []*ast.File{file}, info)
	return inspectTypedFile(fset, filename, file, info, ex), nil
}

// inspectPackageDir parses all non-test .go files in dir, type-checks the full
// package with go/types, and audits every file matching fileFilter (or all files
// when fileFilter is nil).
func inspectPackageDir(dir string, fileFilter func(base string) bool, exemptions map[string]fileExemption) (int, []string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, fmt.Errorf("read dir %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	var allFiles []*ast.File
	var allNames []string
	var targetIdx []int

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fullPath := filepath.Join(dir, name)
		parsed, err := parser.ParseFile(fset, fullPath, nil, parser.ParseComments)
		if err != nil {
			return 0, nil, fmt.Errorf("parse %s: %w", fullPath, err)
		}
		idx := len(allFiles)
		allFiles = append(allFiles, parsed)
		allNames = append(allNames, fullPath)
		if fileFilter == nil || fileFilter(name) {
			targetIdx = append(targetIdx, idx)
		}
	}
	if len(targetIdx) == 0 {
		return 0, nil, nil
	}

	imp, err := getSharedImporter(fset)
	if err != nil {
		return 0, nil, err
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{Importer: imp}
	if _, err := conf.Check(allFiles[0].Name.Name, fset, allFiles, info); err != nil {
		return 0, nil, fmt.Errorf("go/types check %s: %w", dir, err)
	}

	var violations []string
	for _, idx := range targetIdx {
		fullPath := allNames[idx]
		base := filepath.Base(fullPath)
		var ex *fileExemption
		if exemptions != nil {
			if e, ok := exemptions[base]; ok {
				eCopy := e
				ex = &eCopy
			}
		}
		violations = append(violations, inspectTypedFile(fset, fullPath, allFiles[idx], info, ex)...)
	}
	return len(targetIdx), violations, nil
}

// inspectConsensusDirTree recursively walks rootDir with filepath.WalkDir so no
// nested subpackage can ever bypass the consensus invariant gate.
func inspectConsensusDirTree(rootDir string) (int, []string, error) {
	dirSet := make(map[string]bool)
	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base != "." && base != ".." && (strings.HasPrefix(base, ".") || base == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			dirSet[filepath.Dir(path)] = true
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	totalFiles := 0
	var allViolations []string
	for _, d := range dirs {
		n, v, err := inspectPackageDir(d, nil, nil)
		if err != nil {
			return totalFiles, allViolations, err
		}
		totalFiles += n
		allViolations = append(allViolations, v...)
	}
	return totalFiles, allViolations, nil
}

// TestA4ConsensusInvariantsASTGate enforces Phase A4 / P0 #5: every non-test Go
// source file across ledger/, protocol/, evalvm/ (walked recursively, zero
// exemptions) and p2p/bft_*.go (with only the 2 architect-documented narrow
// exemptions for WAL fsync and PBTS/round timers) must pass the go/types
// invariant gate.
func TestA4ConsensusInvariantsASTGate(t *testing.T) {
	consensusRoots := []string{
		filepath.Join("..", "ledger"),
		filepath.Join("..", "protocol"),
		filepath.Join("..", "evalvm"),
	}

	totalScanned := 0
	for _, root := range consensusRoots {
		n, violations, err := inspectConsensusDirTree(root)
		if err != nil {
			t.Fatalf("go/types invariant gate failed on %s: %v", root, err)
		}
		if n == 0 {
			t.Fatalf("expected at least 1 non-test Go file under %s, scanned 0", root)
		}
		for _, v := range violations {
			t.Errorf("CONSENSUS INVARIANT VIOLATION: %s", v)
		}
		totalScanned += n
	}

	// Scan p2p/bft_*.go with explicit narrow exemptions documented in p2pBFTExemptions.
	p2pDir := filepath.Join("..", "p2p")
	bftScanned, bftViolations, err := inspectPackageDir(
		p2pDir,
		func(base string) bool { return strings.HasPrefix(base, "bft_") },
		p2pBFTExemptions,
	)
	if err != nil {
		t.Fatalf("go/types invariant gate failed on p2p/bft_*.go: %v", err)
	}
	if bftScanned < 2 {
		t.Fatalf("expected at least 2 p2p/bft_*.go files (bft_consensus.go, bft_sign_state.go), scanned %d", bftScanned)
	}
	for _, v := range bftViolations {
		t.Errorf("P2P BFT INVARIANT VIOLATION: %s", v)
	}
	totalScanned += bftScanned

	t.Logf("go/types consensus invariant gate passed cleanly across %d non-test Go files (ledger/, protocol/, evalvm/ recursively + %d p2p/bft_*.go files)", totalScanned, bftScanned)
}

// TestA4AdversarialInvariantGateRejectsViolations verifies from an attacker's
// perspective that EVERY known bypass vector (baseline da4e7ae audit + Invariant #4
// + recursive subpackage smuggling) is unconditionally rejected by the go/types gate,
// while valid pure-integer consensus code passes.
func TestA4AdversarialInvariantGateRejectsViolations(t *testing.T) {
	hostileCases := []struct {
		name string
		src  string
	}{
		{
			name: "net_http_direct",
			src:  "package evil\nimport \"net/http\"\nfunc f() { _, _ = http.Get(\"http://evil\") }\n",
		},
		{
			name: "net_aliased",
			src:  "package evil\nimport n \"net\"\nfunc f() { _, _ = n.Dial(\"tcp\", \"1.2.3.4:80\") }\n",
		},
		{
			name: "os_file_io",
			src:  "package evil\nimport \"os\"\nfunc f() { _, _ = os.ReadFile(\"/etc/passwd\") }\n",
		},
		{
			name: "os_exec",
			src:  "package evil\nimport \"os/exec\"\nfunc f() { _ = exec.Command(\"sh\") }\n",
		},
		{
			name: "io_ioutil",
			src:  "package evil\nimport \"io/ioutil\"\nfunc f() { _, _ = ioutil.ReadFile(\"x\") }\n",
		},
		{
			name: "wall_clock_aliased",
			src:  "package evil\nimport clk \"time\"\nfunc f() int64 { return clk.Now().Unix() }\n",
		},
		{
			name: "float64_type",
			src:  "package evil\nfunc f(x float64) float64 { return x }\n",
		},
		{
			name: "float64_type_alias",
			src:  "package evil\ntype myNum = float64\nfunc f(x myNum) myNum { return x }\n",
		},
		{
			name: "float32_literal",
			src:  "package evil\nfunc f() int { _ = 1.5; return 0 }\n",
		},
		{
			name: "complex_builtin",
			src:  "package evil\nfunc f() int { _ = complex(1, 2); return 0 }\n",
		},
		{
			name: "math_cmplx",
			src:  "package evil\nimport \"math/cmplx\"\nfunc f() int { _ = cmplx.NaN(); return 0 }\n",
		},
		{
			name: "math_big_float_var",
			src:  "package evil\nimport \"math/big\"\nfunc f() int { var x big.Float; x.SetInt64(7); return int(x.Sign()) }\n",
		},
		{
			name: "math_big_newfloat",
			src:  "package evil\nimport \"math/big\"\nfunc f() int { x := big.NewFloat(7); return x.Sign() }\n",
		},
		{
			name: "strconv_parsefloat",
			src:  "package evil\nimport \"strconv\"\nfunc f(s string) int { v, _ := strconv.ParseFloat(s, 64); return int(v) }\n",
		},
		{
			name: "strconv_formatfloat",
			src:  "package evil\nimport \"strconv\"\nfunc f() string { return strconv.FormatFloat(1, 'f', 2, 64) }\n",
		},
		{
			name: "json_unmarshal_into_any",
			src:  "package evil\nimport \"encoding/json\"\nfunc f(b []byte) error { var v any; return json.Unmarshal(b, &v) }\n",
		},
		{
			name: "json_unmarshal_into_map_any",
			src:  "package evil\nimport \"encoding/json\"\nfunc f(b []byte) error { var v map[string]any; return json.Unmarshal(b, &v) }\n",
		},
		{
			name: "json_decoder_into_slice_any",
			src:  "package evil\nimport (\n\t\"bytes\"\n\t\"encoding/json\"\n)\nfunc f(b []byte) error { var v []any; return json.NewDecoder(bytes.NewReader(b)).Decode(&v) }\n",
		},
		{
			name: "go_linkname_walltime",
			src:  "package evil\n//go:linkname walltime runtime.walltime\nfunc walltime() (int64, int32)\nfunc f() int64 { s, _ := walltime(); return s }\n",
		},
		{
			name: "fmt_println",
			src:  "package evil\nimport \"fmt\"\nfunc f() { fmt.Println(\"leak\") }\n",
		},
		{
			name: "fmt_printf",
			src:  "package evil\nimport \"fmt\"\nfunc f() { fmt.Printf(\"%d\", 1) }\n",
		},
		{
			name: "fmt_fprintf",
			src:  "package evil\nimport (\n\t\"bytes\"\n\t\"fmt\"\n)\nfunc f() { var b bytes.Buffer; fmt.Fprintf(&b, \"%d\", 1) }\n",
		},
		{
			name: "builtin_println",
			src:  "package evil\nfunc f() { println(\"stderr\") }\n",
		},
		{
			name: "unsafe_import",
			src:  "package evil\nimport \"unsafe\"\nfunc f(x int64) uintptr { return unsafe.Sizeof(x) }\n",
		},
		{
			name: "math_rand_nondeterminism",
			src:  "package evil\nimport \"math/rand\"\nfunc f() int { return rand.Int() }\n",
		},
		{
			name: "out_of_block_exam_override",
			src:  "package evil\ntype E struct{}\nfunc (e *E) OverrideFutureReality() error { return nil }\n",
		},
		{
			name: "out_of_block_active_exam_override",
			src:  "package evil\ntype C struct{}\nfunc (c *C) OverrideActiveExam() error { return nil }\n",
		},
		{
			name: "invariant4_map_range_early_return",
			src:  "package evil\nfunc f(m map[string]int) string {\n\tfor k, v := range m {\n\t\tif v > 0 {\n\t\t\treturn k\n\t\t}\n\t}\n\treturn \"\"\n}\n",
		},
		{
			name: "invariant4_map_range_byte_append",
			src:  "package evil\nfunc f(m map[string]int) []byte {\n\tvar buf []byte\n\tfor k := range m {\n\t\tbuf = append(buf, k...)\n\t}\n\treturn buf\n}\n",
		},
	}

	for _, tc := range hostileCases {
		violations, err := inspectSingleSourceForTest(tc.name+".go", tc.src, nil)
		if err != nil {
			t.Fatalf("case %s error: %v", tc.name, err)
		}
		if len(violations) == 0 {
			t.Fatalf("adversarial case %s was NOT rejected by go/types consensus invariant gate!", tc.name)
		}
	}

	// Adversarial check: nested subdirectory smuggling MUST be caught by recursive WalkDir.
	nestedRoot := t.TempDir()
	nestedSub := filepath.Join(nestedRoot, "hidden", "subpkg")
	if err := os.MkdirAll(nestedSub, 0o755); err != nil {
		t.Fatal(err)
	}
	nestedFile := filepath.Join(nestedSub, "sneaky.go")
	if err := os.WriteFile(nestedFile, []byte("package subpkg\nimport \"strconv\"\nfunc sneak(s string) int { v, _ := strconv.ParseFloat(s, 64); return int(v) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scanned, nestedViolations, err := inspectConsensusDirTree(nestedRoot)
	if err != nil {
		t.Fatalf("recursive dir walk failed: %v", err)
	}
	if scanned != 1 || len(nestedViolations) == 0 {
		t.Fatalf("expected recursive dir walk to scan 1 nested file and flag strconv.ParseFloat, got scanned=%d violations=%v", scanned, nestedViolations)
	}

	// Clean pure-integer consensus code (math/bits, typed json struct, fmt.Sprintf,
	// sorted map key extraction) must pass with zero violations.
	cleanSrc := `package ok

import (
	"encoding/json"
	"fmt"
	"math/bits"
	"sort"
)

type cfg struct {
	Count int ` + "`json:\"count\"`" + `
}

func f(raw []byte, m map[string]uint64) (string, error) {
	var c cfg
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", fmt.Errorf("bad cfg: %w", err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var acc uint64
	for _, k := range keys {
		acc += uint64(bits.LeadingZeros64(m[k]))
	}
	return fmt.Sprintf("%d:%d", c.Count, acc), nil
}
`
	violations, err := inspectSingleSourceForTest("clean.go", cleanSrc, nil)
	if err != nil {
		t.Fatalf("clean case error: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("clean pure-integer code was falsely flagged: %v", violations)
	}
}
