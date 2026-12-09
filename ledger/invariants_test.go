package ledger

import (
	"bytes"
	"encoding/json"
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

const localModulePrefix = "github.com/noegesis/noegesis/"

// consensusStdlibAllowlist is the DENY-BY-DEFAULT standard-library import
// allowlist for ALL consensus packages and ALL transitive local packages
// reachable from ledger/, protocol/, and evalvm/ (P0 #5).
// Anything not explicitly listed here (reflect, expvar, log, hash/maphash,
// context, os, net, time, unsafe, math, math/rand, syscall, C, etc.) is
// unconditionally rejected.
var consensusStdlibAllowlist = map[string]bool{
	"bytes":           true,
	"cmp":             true,
	"crypto/sha256":   true,
	"encoding/binary": true,
	"encoding/hex":    true,
	"encoding/json":   true, // typed structs only; any/interface{} & method-value Decode/Unmarshal forbidden
	"errors":          true,
	"fmt":             true, // Sprintf/Errorf only; Print*/Fprint* forbidden
	"math/big":        true, // Int only; Float/NewFloat/ParseFloat forbidden
	"math/bits":       true,
	"runtime":         true, // GOMAXPROCS/NumCPU only (evalvm parallel worker pool)
	"slices":          true,
	"sort":            true,
	"strconv":         true, // integer formatting/parsing only; *Float forbidden
	"strings":         true,
	"sync":            true,
}

// cryptoPkgExtraAllowlist permits ML-DSA-65 primitive & keygen RNG strictly inside
// github.com/noegesis/noegesis/crypto (keygen is off-consensus; applyBlock uses
// deterministic Verify & DomainHash only).
var cryptoPkgExtraAllowlist = map[string]bool{
	"crypto/mldsa": true,
	"crypto/rand":  true,
}

// fileExemption defines an architect-approved, narrowly scoped invariant
// exemption for non-ledger BFT networking files (p2p/bft_*).
// Consensus packages (ledger/, protocol/, evalvm/) have ZERO exemptions.
type fileExemption struct {
	extraImports   map[string]bool
	timeAllowFuncs map[string]bool // Function-level (NOT whole-file) time.* allowlist
	rationale      string
}

// p2pBFTExemptions lists the ONLY architect-approved exemptions in p2p/bft_*.go
// (SPEC-003 §4.5.1 #6).
var p2pBFTExemptions = map[string]fileExemption{
	"bft_sign_state.go": {
		extraImports: map[string]bool{
			"os":            true,
			"path/filepath": true,
		},
		rationale: "SPEC-003 §3.6 crash-safe priv_validator_state.json WAL fsync",
	},
	"bft_consensus.go": {
		extraImports: map[string]bool{
			"encoding/gob": true,
			"time":         true,
		},
		timeAllowFuncs: map[string]bool{
			"pbtsPrecisionSec":                true,
			"pbtsMsgDelaySec":                 true,
			"isProposalTimestampTimely":       true,
			"timeoutProposeDuration":          true,
			"timeoutPrevoteDuration":          true,
			"timeoutPrecommitDuration":        true,
			"scheduleProposeTimerLocked":      true,
			"schedulePrevoteTimerLocked":      true,
			"schedulePrecommitTimerLocked":    true,
			"ProposeBFTBlockOverP2P":          true,
			"ProposeBFTBlockOverP2PForRound":  true,
			"voteGossipInterval":              true,
			"startBFTVoteGossipLoop":          true,
		},
		rationale: "SPEC-003 §3.5 & §4.5 CometBFT PBTS timeliness & Algorithm 1 round timeouts (function-scoped, never on applyBlock)",
	},
}

// allowedChainExportedFields lists the ONLY permitted exported fields on
// ledger.Chain (non-consensus operational mempool config & drop telemetry).
// Every mutable consensus-state field on ledger.Chain, protocol.Ledger, and
// protocol.EpochEngine MUST be unexported so the Go compiler enforces Invariant #5.
var allowedChainExportedFields = map[string]bool{
	"MaxMempoolSize":         true,
	"MaxQueuedMempoolSize":   true,
	"MaxMempoolPerSender":    true,
	"MaxQueuedPerSender":     true,
	"MinMempoolFeeNoets":     true,
	"QueuedTxLifetimeBlocks": true,
	"LastDroppedTxs":         true,
}

type exportMapImporter struct {
	mu      sync.Mutex
	exports map[string]string
}

var (
	sharedImporterOnce sync.Once
	sharedImporter     *exportMapImporter
	sharedImporterErr  error
)

func getSharedImporter(fset *token.FileSet) (types.Importer, error) {
	sharedImporterOnce.Do(func() {
		exports := make(map[string]string)
		targets := []string{
			"github.com/noegesis/noegesis/ledger",
			"github.com/noegesis/noegesis/protocol",
			"github.com/noegesis/noegesis/evalvm",
			"github.com/noegesis/noegesis/crypto",
			"github.com/noegesis/noegesis/storage",
			"github.com/noegesis/noegesis/p2p",
			"net", "net/http", "os", "os/exec", "io/ioutil", "io",
			"time", "math", "math/big", "math/bits", "math/cmplx", "math/rand",
			"strconv", "encoding/json", "fmt", "unsafe", "bytes",
			"reflect", "expvar", "log", "hash/maphash", "context", "strings",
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

// checkAllowedConsensusImport enforces a DENY-BY-DEFAULT import allowlist.
func checkAllowedConsensusImport(importPath string, ex *fileExemption) (string, bool) {
	if importPath == "C" {
		return `forbidden cgo import "C" (Consensus Invariant #1/#3)`, true
	}
	if strings.HasPrefix(importPath, localModulePrefix) {
		return "", false // Transitive local packages are audited in the same closure
	}
	if consensusStdlibAllowlist[importPath] {
		return "", false
	}
	if ex != nil && ex.extraImports[importPath] {
		return "", false
	}
	return fmt.Sprintf("import %q is not in the consensus deny-by-default allowlist", importPath), true
}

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

func containsEmptyInterface(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return true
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

func isJSONDecodeOrUnmarshalObj(obj types.Object) bool {
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "encoding/json" {
		return false
	}
	return obj.Name() == "Unmarshal" || obj.Name() == "Decode"
}

// inspectTypedFile enforces Consensus Invariants #1-#4 over a parsed and
// go/types-checked Go source file using a deny-by-default import allowlist,
// function-scoped time exemptions, method-value json.Decode defense, and
// strict map-range determinism checks.
func inspectTypedFile(fset *token.FileSet, filename string, file *ast.File, info *types.Info, ex *fileExemption) []string {
	var violations []string
	addViolation := func(pos token.Pos, msg string) {
		line := fset.Position(pos).Line
		violations = append(violations, fmt.Sprintf("%s:%d: %s", filename, line, msg))
	}

	// 1. Directives check: forbid //go:linkname and //go:cgo_*.
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			trimmed := strings.TrimSpace(c.Text)
			if strings.HasPrefix(trimmed, "//go:linkname") || strings.HasPrefix(trimmed, "//go:cgo_") {
				addViolation(c.Pos(), fmt.Sprintf("forbidden compiler directive %q", trimmed))
			}
		}
	}

	// 2. Deny-by-default import allowlist check.
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			addViolation(imp.Pos(), fmt.Sprintf("unquote import %s: %v", imp.Path.Value, err))
			continue
		}
		if reason, bad := checkAllowedConsensusImport(importPath, ex); bad {
			addViolation(imp.Pos(), reason)
		}
	}

	// Track CallExpr.Fun expressions so we can detect uncalled method/function
	// values of encoding/json.Unmarshal or (*json.Decoder).Decode (Audit Bypass #4).
	callFunNodes := make(map[ast.Expr]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			callFunNodes[c.Fun] = true
		}
		return true
	})

	// Inspect statements inside every BlockStmt so map-range checks know which
	// local slice variables are immediately sorted after the loop (Audit Bypass #7).
	inspectStmtList := func(stmts []ast.Stmt) {
		for i, stmt := range stmts {
			rs, ok := stmt.(*ast.RangeStmt)
			if !ok {
				continue
			}
			if xType := info.TypeOf(rs.X); xType != nil {
				if _, isMap := xType.Underlying().(*types.Map); isMap {
					sortedAfter := findImmediatelySortedSlices(stmts[i+1:], info)
					inspectMapRangeBody(rs.Body, info, sortedAfter, addViolation)
				}
			}
		}
	}

	// Recursive walker tracking enclosing FuncDecl name for function-scoped time exemptions.
	var walkNode func(n ast.Node, curFunc string)
	walkNode = func(n ast.Node, curFunc string) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.FuncDecl:
			nextFunc := node.Name.Name
			if node.Type != nil {
				walkNode(node.Type, nextFunc)
			}
			if node.Body != nil {
				walkNode(node.Body, nextFunc)
			}
			return

		case *ast.BlockStmt:
			inspectStmtList(node.List)

		case *ast.CaseClause:
			inspectStmtList(node.Body)

		case *ast.CommClause:
			inspectStmtList(node.Body)

		case *ast.BasicLit:
			if node.Kind == token.FLOAT || node.Kind == token.IMAG {
				addViolation(node.Pos(), fmt.Sprintf("forbidden float/imag literal %q", node.Value))
			}

		case *ast.SelectorExpr:
			// Audit Bypass #4: forbid taking method/function value of json.Unmarshal or (*json.Decoder).Decode
			// (e.g. `fn := dec.Decode; fn(&v)` or `fn := json.Unmarshal; fn(b, &v)`).
			if !callFunNodes[node] {
				var obj types.Object
				if sel, ok := info.Selections[node]; ok && sel != nil {
					obj = sel.Obj()
				} else {
					obj = info.Uses[node.Sel]
				}
				if isJSONDecodeOrUnmarshalObj(obj) {
					addViolation(node.Pos(), fmt.Sprintf("forbidden method/function value of encoding/json.%s (must be invoked directly with typed struct target)", obj.Name()))
				}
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
						// Function-scoped time exemption: ONLY explicitly allowlisted functions
						// in p2p/bft_consensus.go may invoke time clock/timer APIs.
						allowed := curFunc != "" && ex != nil && ex.timeAllowFuncs[curFunc]
						if !allowed {
							switch name {
							case "Now", "Since", "Until", "NewTimer", "AfterFunc", "After", "Tick", "NewTicker", "Sleep":
								addViolation(node.Pos(), fmt.Sprintf("forbidden wall-clock/timer call time.%s in function %q (Consensus Invariant #2)", name, curFunc))
							}
						}
					}
				}
			}

		case *ast.CallExpr:
			if tv, ok := info.Types[node]; ok {
				if reason, bad := typeFloatViolation(tv.Type, map[types.Type]bool{}); bad {
					addViolation(node.Pos(), fmt.Sprintf("call expression produces %s", reason))
				}
			}
			if obj := resolveCalledObject(node, info); isJSONDecodeOrUnmarshalObj(obj) {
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
		}

		if expr, ok := n.(ast.Expr); ok {
			if tv, exists := info.Types[expr]; exists {
				if reason, bad := typeFloatViolation(tv.Type, map[types.Type]bool{}); bad {
					addViolation(expr.Pos(), fmt.Sprintf("expression has %s", reason))
				}
			}
		}

		ast.Inspect(n, func(child ast.Node) bool {
			if child == n || child == nil {
				return true
			}
			walkNode(child, curFunc)
			return false
		})
	}
	walkNode(file, "")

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

// findImmediatelySortedSlices scans statements following a map-range loop in
// the same block and collects local slice objects that are sorted before use
// (e.g. sort.Slice(keys, ...), sort.Strings(keys), slices.Sort(keys)).
func findImmediatelySortedSlices(following []ast.Stmt, info *types.Info) map[types.Object]bool {
	sorted := make(map[types.Object]bool)
	for _, st := range following {
		// Allow intermediate map-range loops (e.g., collecting keys from two maps into
		// the same slice) or simple declarations before the sort call.
		exprStmt, ok := st.(*ast.ExprStmt)
		if !ok {
			continue
		}
		call, ok := exprStmt.X.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			continue
		}
		obj := resolveCalledObject(call, info)
		if obj == nil || obj.Pkg() == nil {
			continue
		}
		pkgPath := obj.Pkg().Path()
		name := obj.Name()
		isSortCall := (pkgPath == "sort" && (name == "Slice" || name == "SliceStable" || name == "Strings" || name == "Ints")) ||
			(pkgPath == "slices" && (name == "Sort" || name == "SortFunc" || name == "SortStableFunc"))
		if !isSortCall {
			continue
		}
		if id, ok := call.Args[0].(*ast.Ident); ok {
			if targetObj := info.Uses[id]; targetObj != nil {
				sorted[targetObj] = true
			}
		}
	}
	return sorted
}

func isNilSliceCloneExpr(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	id, ok := call.Args[0].(*ast.Ident)
	if !ok || id.Name != "nil" {
		return false
	}
	arr, ok := call.Fun.(*ast.ArrayType)
	return ok && arr.Len == nil
}

// inspectMapRangeBody enforces Consensus Invariant #4 (Audit Bypass #7):
// rejects order-dependent control flow (early return/break), string concat
// (+ / +=), hash/buffer Write*, binary.Append*, AND any slice append whose
// target slice is not subsequently sorted via sort.*/slices.Sort*.
func inspectMapRangeBody(body *ast.BlockStmt, info *types.Info, sortedAfter map[types.Object]bool, addViolation func(token.Pos, string)) {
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
			return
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
		case *ast.AssignStmt:
			// Audit Bypass #7: reject string += concatenation inside map range loop.
			if st.Tok == token.ADD_ASSIGN {
				for _, lhs := range st.Lhs {
					if t := info.TypeOf(lhs); t != nil {
						if b, ok := t.Underlying().(*types.Basic); ok && b.Kind() == types.String {
							addViolation(st.Pos(), "nondeterministic string concatenation (+=) inside map range loop (Consensus Invariant #4)")
						}
					}
				}
			}
		case *ast.BinaryExpr:
			// Audit Bypass #7: reject string + concatenation accumulating outer string in map range loop.
			if st.Op == token.ADD {
				if t := info.TypeOf(st); t != nil {
					if b, ok := t.Underlying().(*types.Basic); ok && b.Kind() == types.String {
						addViolation(st.Pos(), "nondeterministic string concatenation (+) inside map range loop (Consensus Invariant #4)")
					}
				}
			}
		case *ast.CallExpr:
			// Audit Bypass #7: reject ANY slice append inside map range loop UNLESS
			// (a) it is an independent value clone `append([]T(nil), v...)`, OR
			// (b) the target slice identifier is immediately sorted after the loop.
			if ident, ok := st.Fun.(*ast.Ident); ok && len(st.Args) > 0 && !isNilSliceCloneExpr(st.Args[0]) {
				if b, isBuiltin := info.Uses[ident].(*types.Builtin); isBuiltin && b.Name() == "append" {
					targetSorted := false
					if sliceID, ok := st.Args[0].(*ast.Ident); ok {
						if sliceObj := info.Uses[sliceID]; sliceObj != nil && sortedAfter[sliceObj] {
							targetSorted = true
						}
					}
					if !targetSorted {
						addViolation(st.Pos(), "nondeterministic unsorted slice append inside map range loop (Consensus Invariant #4: sort slice immediately after loop)")
					}
				}
			}
			if sel, ok := st.Fun.(*ast.SelectorExpr); ok {
				if obj := resolveCalledObject(st, info); obj != nil {
					name := obj.Name()
					if obj.Pkg() != nil && obj.Pkg().Path() == "encoding/binary" && strings.HasPrefix(name, "Append") {
						addViolation(st.Pos(), fmt.Sprintf("nondeterministic encoding/binary.%s inside map range loop (Consensus Invariant #4)", name))
					}
					if name == "Write" || name == "WriteString" || name == "WriteByte" || name == "WriteRune" {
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

func checkDirForForbiddenNativeFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var violations []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		switch ext {
		case ".s", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".m", ".mm", ".syso":
			violations = append(violations, fmt.Sprintf("%s: forbidden assembly/C/native file in consensus package (Audit Bypass #3)", filepath.Join(dir, e.Name())))
		}
	}
	return violations, nil
}

// inspectStructExportedFields enforces Invariant #5 via Go's type system:
// verifies that consensus state structs export ONLY allowedFields (empty map = zero exported fields).
func inspectStructExportedFields(pkg *types.Package, structName string, allowedFields map[string]bool) []string {
	var violations []string
	obj := pkg.Scope().Lookup(structName)
	if obj == nil {
		return []string{fmt.Sprintf("invariant #5: expected struct %s.%s not found", pkg.Path(), structName)}
	}
	st, ok := obj.Type().Underlying().(*types.Struct)
	if !ok {
		return []string{fmt.Sprintf("invariant #5: %s.%s is not a struct", pkg.Path(), structName)}
	}
	for i := 0; i < st.NumFields(); i++ {
		f := st.Field(i)
		if f.Exported() && !allowedFields[f.Name()] {
			violations = append(violations, fmt.Sprintf("invariant #5: %s.%s exports mutable consensus field %q (must be unexported)", pkg.Path(), structName, f.Name()))
		}
	}
	return violations
}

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
		Error:    func(error) {},
	}
	_, _ = conf.Check(file.Name.Name, fset, []*ast.File{file}, info)
	return inspectTypedFile(fset, filename, file, info, ex), nil
}

func inspectPackageDir(dir string, fileFilter func(base string) bool, exemptions map[string]fileExemption, pkgEx *fileExemption) (int, *types.Package, []string, error) {
	nativeViolations, err := checkDirForForbiddenNativeFiles(dir)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("scan native files %s: %w", dir, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read dir %s: %w", dir, err)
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
			return 0, nil, nil, fmt.Errorf("parse %s: %w", fullPath, err)
		}
		idx := len(allFiles)
		allFiles = append(allFiles, parsed)
		allNames = append(allNames, fullPath)
		if fileFilter == nil || fileFilter(name) {
			targetIdx = append(targetIdx, idx)
		}
	}
	if len(targetIdx) == 0 {
		return 0, nil, nativeViolations, nil
	}

	imp, err := getSharedImporter(fset)
	if err != nil {
		return 0, nil, nil, err
	}
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	conf := types.Config{Importer: imp}
	pkg, err := conf.Check(allFiles[0].Name.Name, fset, allFiles, info)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("go/types check %s: %w", dir, err)
	}

	violations := append([]string(nil), nativeViolations...)
	for _, idx := range targetIdx {
		fullPath := allNames[idx]
		base := filepath.Base(fullPath)
		ex := pkgEx
		if exemptions != nil {
			if e, ok := exemptions[base]; ok {
				eCopy := e
				ex = &eCopy
			}
		}
		violations = append(violations, inspectTypedFile(fset, fullPath, allFiles[idx], info, ex)...)
	}
	return len(targetIdx), pkg, violations, nil
}

type goListPkg struct {
	ImportPath string   `json:"ImportPath"`
	Dir        string   `json:"Dir"`
	Standard   bool     `json:"Standard"`
	Imports    []string `json:"Imports"`
	SFiles     []string `json:"SFiles"`
	CFiles     []string `json:"CFiles"`
	CXXFiles   []string `json:"CXXFiles"`
	MFiles     []string `json:"MFiles"`
	HFiles     []string `json:"HFiles"`
	CgoFiles   []string `json:"CgoFiles"`
}

func listTransitiveDeps(pkgPatterns ...string) ([]goListPkg, error) {
	args := append([]string{"list", "-deps", "-json"}, pkgPatterns...)
	cmd := exec.Command("go", args...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list -deps -json %v: %w", pkgPatterns, err)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var pkgs []goListPkg
	for {
		var p goListPkg
		if err := dec.Decode(&p); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("decode go list json: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

func inspectConsensusDirTree(rootDir string) (int, []string, error) {
	dirSet := make(map[string]bool)
	var nativeViolations []string
	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base != "." && base != ".." && (strings.HasPrefix(base, ".") || base == "testdata") {
				return filepath.SkipDir
			}
			nv, err := checkDirForForbiddenNativeFiles(path)
			if err != nil {
				return err
			}
			nativeViolations = append(nativeViolations, nv...)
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
	allViolations := append([]string(nil), nativeViolations...)
	for _, d := range dirs {
		n, _, v, err := inspectPackageDir(d, nil, nil, nil)
		if err != nil {
			return totalFiles, allViolations, err
		}
		totalFiles += n
		allViolations = append(allViolations, v...)
	}
	return totalFiles, allViolations, nil
}

// TestA4ConsensusInvariantsASTGate enforces P0 #5:
//  1. Transitive closure via `go list -deps -json` from ledger/, protocol/, evalvm/
//     with a DENY-BY-DEFAULT import allowlist and zero third-party deps (Bypass #1, #2, #5, #6, #9).
//  2. Zero assembly (.s) or C/cgo files across all transitive consensus packages and p2p/ (Bypass #3).
//  3. Full go/types AST audit (including method-value json.Decode defense [Bypass #4],
//     unsorted map-range append/concat defense [Bypass #7], and function-scoped time
//     exemptions in p2p/bft_consensus.go).
//  4. Compiler-enforced Invariant #5: ZERO exported mutable consensus-state fields
//     on protocol.Ledger, protocol.EpochEngine, or ledger.Chain, and ZERO exported
//     Chain methods returning *protocol.Ledger or *protocol.EpochEngine (Bypass #8).
func TestA4ConsensusInvariantsASTGate(t *testing.T) {
	deps, err := listTransitiveDeps(
		"github.com/noegesis/noegesis/ledger",
		"github.com/noegesis/noegesis/protocol",
		"github.com/noegesis/noegesis/evalvm",
	)
	if err != nil {
		t.Fatalf("transitive dep scan failed: %v", err)
	}

	var localPkgs []goListPkg
	for _, pkg := range deps {
		if pkg.Standard {
			continue
		}
		if !strings.HasPrefix(pkg.ImportPath, localModulePrefix) {
			t.Errorf("FORBIDDEN EXTERNAL DEPENDENCY in consensus closure: %s", pkg.ImportPath)
			continue
		}
		localPkgs = append(localPkgs, pkg)
	}
	sort.Slice(localPkgs, func(i, j int) bool {
		return localPkgs[i].ImportPath < localPkgs[j].ImportPath
	})
	if len(localPkgs) < 3 {
		t.Fatalf("expected >= 3 transitive local consensus packages, got %d", len(localPkgs))
	}

	totalScanned := 0
	checkedPkgs := make(map[string]*types.Package, len(localPkgs))
	for _, pkg := range localPkgs {
		if len(pkg.SFiles)+len(pkg.CFiles)+len(pkg.CXXFiles)+len(pkg.MFiles)+len(pkg.HFiles)+len(pkg.CgoFiles) > 0 {
			t.Errorf("NATIVE/CGO/ASSEMBLY VIOLATION in %s: S=%v C=%v Cgo=%v",
				pkg.ImportPath, pkg.SFiles, pkg.CFiles, pkg.CgoFiles)
		}
		var pkgEx *fileExemption
		if pkg.ImportPath == "github.com/noegesis/noegesis/crypto" {
			pkgEx = &fileExemption{
				extraImports: cryptoPkgExtraAllowlist,
				rationale:    "ML-DSA-65 primitive & off-consensus keygen RNG",
			}
		}
		// Enforce deny-by-default allowlist on go list's exact direct imports for every transitive local package.
		for _, impPath := range pkg.Imports {
			if reason, bad := checkAllowedConsensusImport(impPath, pkgEx); bad {
				t.Errorf("TRANSITIVE IMPORT VIOLATION in %s: %s", pkg.ImportPath, reason)
			}
		}
		n, tpkg, violations, err := inspectPackageDir(pkg.Dir, nil, nil, pkgEx)
		if err != nil {
			t.Fatalf("go/types invariant gate failed on %s (%s): %v", pkg.ImportPath, pkg.Dir, err)
		}
		for _, v := range violations {
			t.Errorf("CONSENSUS INVARIANT VIOLATION: %s", v)
		}
		checkedPkgs[pkg.ImportPath] = tpkg
		totalScanned += n
	}

	// Compiler-enforced Invariant #5: verify ZERO exported mutable consensus-state fields
	// on protocol.Ledger, protocol.EpochEngine, and ledger.Chain!
	protoPkg := checkedPkgs["github.com/noegesis/noegesis/protocol"]
	ledgerPkg := checkedPkgs["github.com/noegesis/noegesis/ledger"]
	if protoPkg == nil || ledgerPkg == nil {
		t.Fatalf("missing checked protocol or ledger package")
	}
	for _, v := range inspectStructExportedFields(protoPkg, "Ledger", nil) {
		t.Errorf("INVARIANT #5 VIOLATION: %s", v)
	}
	for _, v := range inspectStructExportedFields(protoPkg, "EpochEngine", nil) {
		t.Errorf("INVARIANT #5 VIOLATION: %s", v)
	}
	for _, v := range inspectStructExportedFields(ledgerPkg, "Chain", allowedChainExportedFields) {
		t.Errorf("INVARIANT #5 VIOLATION: %s", v)
	}
	// Also verify no exported method on *ledger.Chain leaks *protocol.Ledger or *protocol.EpochEngine.
	chainObj := ledgerPkg.Scope().Lookup("Chain")
	mset := types.NewMethodSet(types.NewPointer(chainObj.Type()))
	for i := 0; i < mset.Len(); i++ {
		fn := mset.At(i).Obj().(*types.Func)
		if !fn.Exported() {
			continue
		}
		sig := fn.Type().(*types.Signature)
		for j := 0; j < sig.Results().Len(); j++ {
			resStr := sig.Results().At(j).Type().String()
			if strings.Contains(resStr, "protocol.Ledger") || strings.Contains(resStr, "protocol.EpochEngine") {
				t.Errorf("INVARIANT #5 VIOLATION: exported method (*ledger.Chain).%s leaks mutable pointer %s", fn.Name(), resStr)
			}
		}
	}

	// Scan p2p/bft_*.go with narrow function-scoped exemptions.
	p2pDir := filepath.Join("..", "p2p")
	bftScanned, _, bftViolations, err := inspectPackageDir(
		p2pDir,
		func(base string) bool { return strings.HasPrefix(base, "bft_") },
		p2pBFTExemptions,
		nil,
	)
	if err != nil {
		t.Fatalf("go/types invariant gate failed on p2p/bft_*.go: %v", err)
	}
	if bftScanned < 2 {
		t.Fatalf("expected at least 2 p2p/bft_*.go files, scanned %d", bftScanned)
	}
	for _, v := range bftViolations {
		t.Errorf("P2P BFT INVARIANT VIOLATION: %s", v)
	}
	totalScanned += bftScanned

	t.Logf("transitive allowlist consensus invariant gate passed across %d local packages (%d non-test Go files + %d p2p/bft_*.go files)",
		len(localPkgs), totalScanned-bftScanned, bftScanned)
}

// TestA4AdversarialInvariantGateRejectsAllNineAuditBypasses reproduces and verifies
// closure of ALL 9 audit bypasses documented in docs/ARCHITECTURE-DIRECTION.md §5,
// plus function-scoped time enforcement in p2p/bft_consensus.go and compiler-enforced
// Invariant #5 struct field checks.
func TestA4AdversarialInvariantGateRejectsAllNineAuditBypasses(t *testing.T) {
	hostileCases := []struct {
		name string
		src  string
		ex   *fileExemption
	}{
		// --- Original baseline attack suite ---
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
			name: "wall_clock_aliased",
			src:  "package evil\nimport clk \"time\"\nfunc f() int64 { return clk.Now().Unix() }\n",
		},
		{
			name: "float64_type_alias",
			src:  "package evil\ntype myNum = float64\nfunc f(x myNum) myNum { return x }\n",
		},
		{
			name: "math_big_float_var",
			src:  "package evil\nimport \"math/big\"\nfunc f() int { var x big.Float; x.SetInt64(7); return int(x.Sign()) }\n",
		},
		{
			name: "strconv_parsefloat",
			src:  "package evil\nimport \"strconv\"\nfunc f(s string) int { v, _ := strconv.ParseFloat(s, 64); return int(v) }\n",
		},
		{
			name: "json_unmarshal_into_any",
			src:  "package evil\nimport \"encoding/json\"\nfunc f(b []byte) error { var v any; return json.Unmarshal(b, &v) }\n",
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
			name: "cgo_import_C",
			src:  "package evil\nimport \"C\"\nfunc f() {}\n",
		},

		// --- Audit Bypass #2: reflect + expvar.Float ---
		{
			name: "audit_bypass_2_reflect_expvar_float",
			src:  "package evil\nimport (\n\t\"expvar\"\n\t\"reflect\"\n)\nfunc f() int { var x expvar.Float; return int(reflect.TypeOf(&x).Size()) }\n",
		},
		// --- Audit Bypass #4: method-value form of json.Decode / json.Unmarshal ---
		{
			name: "audit_bypass_4_method_value_json_decode",
			src:  "package evil\nimport (\n\t\"bytes\"\n\t\"encoding/json\"\n)\nfunc f(b []byte) error { dec := json.NewDecoder(bytes.NewReader(b)); fn := dec.Decode; var v any; return fn(&v) }\n",
		},
		{
			name: "audit_bypass_4_func_value_json_unmarshal",
			src:  "package evil\nimport \"encoding/json\"\nfunc f(b []byte) error { fn := json.Unmarshal; var v any; return fn(b, &v) }\n",
		},
		// --- Audit Bypass #5: log.Printf ---
		{
			name: "audit_bypass_5_log_printf",
			src:  "package evil\nimport \"log\"\nfunc f() { log.Printf(\"side effect\") }\n",
		},
		// --- Audit Bypass #6: hash/maphash ---
		{
			name: "audit_bypass_6_hash_maphash",
			src:  "package evil\nimport \"hash/maphash\"\nfunc f(b []byte) uint64 { var h maphash.Hash; _, _ = h.Write(b); return h.Sum64() }\n",
		},
		// --- Audit Bypass #7: map range unsorted slice append & string concatenation ---
		{
			name: "audit_bypass_7_map_range_unsorted_append",
			src:  "package evil\nfunc f(m map[string]int) []string {\n\tvar out []string\n\tfor k := range m {\n\t\tout = append(out, k)\n\t}\n\treturn out\n}\n",
		},
		{
			name: "audit_bypass_7_map_range_string_concat",
			src:  "package evil\nfunc f(m map[string]int) string {\n\ts := \"\"\n\tfor k := range m {\n\t\ts += k\n\t}\n\treturn s\n}\n",
		},
		{
			name: "audit_bypass_7_map_range_early_return",
			src:  "package evil\nfunc f(m map[string]int) string {\n\tfor k, v := range m {\n\t\tif v > 0 {\n\t\t\treturn k\n\t\t}\n\t}\n\treturn \"\"\n}\n",
		},
		// --- Audit Bypass #9: context.WithTimeout ---
		{
			name: "audit_bypass_9_context_with_timeout",
			src:  "package evil\nimport \"context\"\nfunc f() { _, cancel := context.WithCancel(context.Background()); cancel() }\n",
		},
		// --- Function-scoped time exemption in p2p/bft_consensus.go ---
		{
			name: "bft_consensus_time_in_non_exempt_func",
			src:  "package p2p\nimport \"time\"\nfunc advanceBFTStateLocked() int64 { return time.Now().Unix() }\n",
			ex:   func() *fileExemption { e := p2pBFTExemptions["bft_consensus.go"]; return &e }(),
		},
	}

	for _, tc := range hostileCases {
		violations, err := inspectSingleSourceForTest(tc.name+".go", tc.src, tc.ex)
		if err != nil {
			t.Fatalf("case %s error: %v", tc.name, err)
		}
		if len(violations) == 0 {
			t.Fatalf("adversarial case %s was NOT rejected by consensus invariant gate!", tc.name)
		}
	}

	// Audit Bypass #1: indirect call via unscanned transitive helper package caught by allowlist + dir tree.
	if reason, bad := checkAllowedConsensusImport("net/http", nil); !bad || reason == "" {
		t.Fatalf("bypass #1 check: deny-by-default allowlist must reject net/http")
	}
	nestedRoot := t.TempDir()
	nestedSub := filepath.Join(nestedRoot, "hidden", "helper")
	if err := os.MkdirAll(nestedSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedSub, "indirect.go"),
		[]byte("package helper\nimport \"log\"\nfunc Leak() { log.Println(\"sneaky\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Audit Bypass #3: arm64 .s assembly reading CNTVCT_EL0 hardware clock.
	if err := os.WriteFile(filepath.Join(nestedSub, "clock_arm64.s"),
		[]byte("TEXT ·hwClock(SB),$0-8\n\tMRS CNTVCT_EL0, R0\n\tMOVD R0, ret+0(FP)\n\tRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, nestedViolations, err := inspectConsensusDirTree(nestedRoot)
	if err != nil {
		t.Fatalf("inspectConsensusDirTree: %v", err)
	}
	sawLog, sawAsm := false, false
	for _, v := range nestedViolations {
		if strings.Contains(v, "allowlist") {
			sawLog = true
		}
		if strings.Contains(v, "assembly/C/native") {
			sawAsm = true
		}
	}
	if !sawLog || !sawAsm {
		t.Fatalf("expected nested scan to catch both indirect log import and .s assembly, got: %v", nestedViolations)
	}

	// Audit Bypass #8: renamed mutator cannot bypass compiler-enforced Invariant #5 because
	// exported mutable consensus fields on a checked struct are caught structurally!
	fset := token.NewFileSet()
	srcBypass8 := "package evil\ntype Ledger struct { Balances map[string]uint64 }\nfunc (l *Ledger) CompletelyRenamedHelper() {}\n"
	f8, err := parser.ParseFile(fset, "bypass8.go", srcBypass8, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	imp, err := getSharedImporter(fset)
	if err != nil {
		t.Fatal(err)
	}
	pkg8, err := (&types.Config{Importer: imp}).Check("evil", fset, []*ast.File{f8}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v8 := inspectStructExportedFields(pkg8, "Ledger", nil); len(v8) == 0 {
		t.Fatalf("bypass #8: structural Invariant #5 check failed to catch exported Balances field!")
	}

	// Clean pure-integer consensus code (allowlisted imports, typed json struct,
	// map-range followed immediately by sort.Strings) MUST pass with zero violations!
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

	// Clean time call inside an explicitly allowlisted function of p2p/bft_consensus.go MUST pass!
	cleanBFTTime := `package p2p
import "time"
func isProposalTimestampTimely(ts int64) bool { return ts <= time.Now().Unix()+5 }
`
	bftEx := p2pBFTExemptions["bft_consensus.go"]
	if v, err := inspectSingleSourceForTest("bft_consensus.go", cleanBFTTime, &bftEx); err != nil || len(v) != 0 {
		t.Fatalf("allowlisted bft_consensus time function was falsely flagged: err=%v v=%v", err, v)
	}
}
