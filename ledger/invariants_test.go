package ledger

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const localModulePrefix = "github.com/noegesis/noegesis/"

// consensusStdlibAllowlist is the DENY-BY-DEFAULT standard-library import
// allowlist for ALL consensus packages and ALL transitive local packages
// reachable from ledger/, protocol/, and evalvm/ (Architect P0 #6).
// Notice crypto/rand is EXCLUDED across all consensus packages including crypto/.
var consensusStdlibAllowlist = map[string]bool{
	"bytes":           true,
	"cmp":             true,
	"crypto/sha256":   true,
	"encoding/binary": true,
	"encoding/hex":    true,
	"encoding/json":   true, // json.Unmarshal/Marshal into concrete typed structs ONLY; NewDecoder & any/interface{} forbidden
	"errors":          true,
	"fmt":             true, // Sprintf/Errorf only; Print*/Fprint* forbidden
	"math/big":        true, // Int only; Float/NewFloat/ParseFloat forbidden
	"math/bits":       true,
	"slices":          true,
	"sort":            true,
	"strconv":         true, // integer formatting/parsing only; *Float forbidden
	"strings":         true,
	"sync":            true, // ONLY sync.Mutex / sync.RWMutex / sync.Once permitted (sync.Map, WaitGroup, etc. forbidden)
}

// cryptoPkgExtraAllowlist permits ONLY the deterministic FIPS 204 ML-DSA-65
// primitive inside github.com/noegesis/noegesis/crypto (NO crypto/rand!).
var cryptoPkgExtraAllowlist = map[string]bool{
	"crypto/mldsa": true,
}

// allowedMapRangeFuncs lists the SOLE canonical natural-order sorted-keys helpers
// permitted to execute `for ... range <map>` across all consensus packages
// (Consensus Invariant #4, Architect P1 #11 / Round-5 #8: SortedKeysFunc deleted).
var allowedMapRangeFuncs = map[string]bool{
	"crypto.SortedKeys":        true,
	"crypto.SortedAddressKeys": true,
	"crypto.SortedHashKeys":    true,
}

// fileExemption defines an architect-approved, narrowly scoped invariant
// exemption for non-ledger BFT networking files (p2p/bft_* and reachable
// same-package helpers). Every function-level exemption is keyed strictly by
// exact `package + receiver + funcName` (e.g. "p2p.(*PeerNode).isProposalTimestampTimely").
type fileExemption struct {
	isP2P               bool
	allowStructChanDecl bool // Allows package-scope struct field chan declarations (e.g., bftState.commitWaiters)
	extraImports        map[string]bool
	timeAllowFuncs      map[string]bool // Exact package+receiver+funcName keys allowed to use time.*
	goStmtAllowFuncs    map[string]bool // Exact package+receiver+funcName keys allowed to use `go` statements
	selectAllowFuncs    map[string]bool // Exact package+receiver+funcName keys allowed to use `select` statements
	chanAllowFuncs      map[string]bool // Exact package+receiver+funcName keys allowed to use `chan` types/ops
	mapRangeAllowFunc   map[string]bool // Exact package+receiver+funcName keys in p2p networking helpers allowed map range
	rationale           string
}

// p2pBFTExemptions lists the ONLY architect-approved exemptions in p2p/bft_*.go
// (SPEC-003 §4.5.1 #6, Architect P0 #6).
var p2pBFTExemptions = map[string]fileExemption{
	"bft_sign_state.go": {
		isP2P: true,
		extraImports: map[string]bool{
			"os":            true,
			"path/filepath": true,
		},
		rationale: "SPEC-003 §3.6 crash-safe priv_validator_state.json WAL fsync",
	},
	"bft_consensus.go": {
		isP2P:               true,
		allowStructChanDecl: true,
		extraImports: map[string]bool{
			"encoding/gob": true,
			"time":         true,
		},
		timeAllowFuncs: map[string]bool{
			"p2p.(*PeerNode).pbtsPrecisionSec":               true,
			"p2p.(*PeerNode).pbtsMsgDelaySec":                true,
			"p2p.(*PeerNode).isProposalTimestampTimely":      true,
			"p2p.(*PeerNode).timeoutProposeDuration":         true,
			"p2p.(*PeerNode).timeoutPrevoteDuration":         true,
			"p2p.(*PeerNode).timeoutPrecommitDuration":       true,
			"p2p.(*PeerNode).scheduleProposeTimerLocked":     true,
			"p2p.(*PeerNode).schedulePrevoteTimerLocked":     true,
			"p2p.(*PeerNode).schedulePrecommitTimerLocked":   true,
			"p2p.(*PeerNode).stopBFTTimersLocked":            true,
			"p2p.(*PeerNode).ProposeBFTBlockOverP2P":         true,
			"p2p.(*PeerNode).ProposeBFTBlockOverP2PForRound": true,
			"p2p.(*PeerNode).voteGossipInterval":             true,
			"p2p.(*PeerNode).startBFTVoteGossipLoop":         true,
		},
		goStmtAllowFuncs: map[string]bool{
			"p2p.(*PeerNode).startBFTVoteGossipLoop": true,
		},
		selectAllowFuncs: map[string]bool{
			"p2p.(*PeerNode).scheduleProposeTimerLocked":     true,
			"p2p.(*PeerNode).schedulePrevoteTimerLocked":     true,
			"p2p.(*PeerNode).schedulePrecommitTimerLocked":   true,
			"p2p.(*PeerNode).startBFTVoteGossipLoop":         true,
			"p2p.(*PeerNode).onBFTHeightCommitted":           true,
			"p2p.(*PeerNode).ProposeBFTBlockOverP2PForRound": true,
		},
		chanAllowFuncs: map[string]bool{
			"p2p.newBFTState": true,
			"p2p.(*PeerNode).scheduleProposeTimerLocked":     true,
			"p2p.(*PeerNode).schedulePrevoteTimerLocked":     true,
			"p2p.(*PeerNode).schedulePrecommitTimerLocked":   true,
			"p2p.(*PeerNode).startBFTVoteGossipLoop":         true,
			"p2p.(*PeerNode).onBFTHeightCommitted":           true,
			"p2p.(*PeerNode).ProposeBFTBlockOverP2PForRound": true,
		},
		rationale: "SPEC-003 §3.5 & §4.5 CometBFT PBTS timeliness & Algorithm 1 round timeouts (package+receiver+func scoped)",
	},
}

// p2pHelperExemption covers ONLY the explicit networking/locking I/O exemptions
// inside same-package p2p/*.go helpers transitively called by p2p/bft_*.go.
var p2pHelperExemption = fileExemption{
	isP2P: true,
	timeAllowFuncs: map[string]bool{
		"p2p.(*peerConn).send": true, // TCP socket SetWriteDeadline
	},
	chanAllowFuncs: map[string]bool{
		"p2p.(*PeerNode).triggerFatalConsensusStop": true, // close(p.closed) fatal stop signal
	},
	mapRangeAllowFunc: map[string]bool{
		"p2p.(*PeerNode).connectedPeers":      true, // peer socket map snapshot for P2P broadcast
		"p2p.(*PeerNode).BroadcastTx":         true, // peer socket map snapshot for P2P broadcast
		"p2p.(*PeerNode).BroadcastBlock":      true, // peer socket map snapshot for P2P broadcast
		"p2p.(*PeerNode).BroadcastExamBundle": true, // peer socket map snapshot for P2P broadcast
	},
	rationale: "Same-package P2P transport helpers called by p2p/bft_*.go (no floats, no consensus mutation, exact pkg+recv+func scoped)",
}

// allowedChainExportedFields lists the ONLY permitted exported fields on
// ledger.Chain (non-consensus operational mempool config & drop telemetry).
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

	goosImportersMu sync.Mutex
	goosImporters   = make(map[string]*exportMapImporter)
)

func getImporterForGOOS(fset *token.FileSet, goos string) (types.Importer, error) {
	if goos == "" {
		return getSharedImporter(fset)
	}
	goosImportersMu.Lock()
	impMap, ok := goosImporters[goos]
	goosImportersMu.Unlock()
	if !ok {
		exports := make(map[string]string)
		targets := []string{
			"github.com/noegesis/noegesis/p2p",
		}
		args := append([]string{"list", "-e", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}"}, targets...)
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list -export (GOOS=%s) failed: %w", goos, err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), "\t", 2)
			if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
				exports[parts[0]] = parts[1]
			}
		}
		impMap = &exportMapImporter{exports: exports}
		goosImportersMu.Lock()
		goosImporters[goos] = impMap
		goosImportersMu.Unlock()
	}
	lookup := func(path string) (io.ReadCloser, error) {
		impMap.mu.Lock()
		expPath, ok := impMap.exports[path]
		impMap.mu.Unlock()
		if !ok || expPath == "" {
			cmd := exec.Command("go", "list", "-e", "-export", "-f", "{{.Export}}", path)
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("resolve export for %q (GOOS=%s): %w", path, goos, err)
			}
			expPath = strings.TrimSpace(string(out))
			if expPath == "" {
				return nil, fmt.Errorf("no export file for package %q (GOOS=%s)", path, goos)
			}
			impMap.mu.Lock()
			impMap.exports[path] = expPath
			impMap.mu.Unlock()
		}
		return os.Open(expPath)
	}
	return importer.ForCompiler(fset, "gc", lookup), nil
}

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
			"crypto/rand", "strconv", "encoding/json", "fmt", "unsafe", "bytes",
			"reflect", "expvar", "log", "hash/maphash", "context", "strings",
			"runtime", "sync",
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

// formatFuncKey builds the canonical `package + receiver + funcName` key for
// function-level AST exemptions (e.g. "p2p.(*PeerNode).isProposalTimestampTimely"
// or "crypto.SortedKeys").
func formatFuncKey(pkgName string, decl *ast.FuncDecl) string {
	if decl == nil || decl.Name == nil {
		return ""
	}
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return pkgName + "." + decl.Name.Name
	}
	recvStr := formatRecvExpr(decl.Recv.List[0].Type)
	return fmt.Sprintf("%s.(%s).%s", pkgName, recvStr, decl.Name.Name)
}

func formatRecvExpr(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return "*" + formatRecvExpr(e.X)
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr:
		return formatRecvExpr(e.X)
	case *ast.IndexListExpr:
		return formatRecvExpr(e.X)
	default:
		return fmt.Sprintf("%T", expr)
	}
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

func typeChanViolation(t types.Type, seen map[types.Type]bool) (string, bool) {
	if t == nil || seen[t] {
		return "", false
	}
	seen[t] = true
	switch ty := t.(type) {
	case *types.Alias:
		return typeChanViolation(types.Unalias(ty), seen)
	case *types.Named:
		return typeChanViolation(ty.Underlying(), seen)
	case *types.Chan:
		return fmt.Sprintf("forbidden channel type %q", ty.String()), true
	case *types.Pointer:
		return typeChanViolation(ty.Elem(), seen)
	case *types.Slice:
		return typeChanViolation(ty.Elem(), seen)
	case *types.Array:
		return typeChanViolation(ty.Elem(), seen)
	case *types.Map:
		if r, bad := typeChanViolation(ty.Key(), seen); bad {
			return r, true
		}
		return typeChanViolation(ty.Elem(), seen)
	case *types.Struct:
		for i := 0; i < ty.NumFields(); i++ {
			if r, bad := typeChanViolation(ty.Field(i).Type(), seen); bad {
				return r, true
			}
		}
	case *types.Tuple:
		for i := 0; i < ty.Len(); i++ {
			if r, bad := typeChanViolation(ty.At(i).Type(), seen); bad {
				return r, true
			}
		}
	case *types.Signature:
		if r, bad := typeChanViolation(ty.Params(), seen); bad {
			return r, true
		}
		return typeChanViolation(ty.Results(), seen)
	}
	return "", false
}

func isDirectChanType(t types.Type, seen map[types.Type]bool) (string, bool) {
	if t == nil || seen[t] {
		return "", false
	}
	seen[t] = true
	switch ty := t.(type) {
	case *types.Alias:
		return isDirectChanType(types.Unalias(ty), seen)
	case *types.Chan:
		return fmt.Sprintf("forbidden channel type %q", ty.String()), true
	case *types.Pointer:
		return isDirectChanType(ty.Elem(), seen)
	case *types.Slice:
		return isDirectChanType(ty.Elem(), seen)
	case *types.Array:
		return isDirectChanType(ty.Elem(), seen)
	case *types.Map:
		if r, bad := isDirectChanType(ty.Key(), seen); bad {
			return r, true
		}
		return isDirectChanType(ty.Elem(), seen)
	case *types.Tuple:
		for i := 0; i < ty.Len(); i++ {
			if r, bad := isDirectChanType(ty.At(i).Type(), seen); bad {
				return r, true
			}
		}
	case *types.Signature:
		if r, bad := isDirectChanType(ty.Params(), seen); bad {
			return r, true
		}
		return isDirectChanType(ty.Results(), seen)
	}
	return "", false
}

func formatStringForbiddenVerb(s string) (string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		i++
		if i >= len(s) {
			break
		}
		if s[i] == '%' {
			continue
		}
		hasSharp := false
		// Skip flags, width, precision, and argument index [n]
		for i < len(s) {
			c := s[i]
			if c == '#' {
				hasSharp = true
			}
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				if c == 'p' {
					return "%p", true
				}
				if c == 'v' && hasSharp {
					return "%#v", true
				}
				break
			}
			i++
		}
	}
	return "", false
}

func isFmtFormatFuncObj(obj types.Object) bool {
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "fmt" {
		return false
	}
	switch obj.Name() {
	case "Sprintf", "Errorf", "Sprint", "Sprintln", "Appendf", "Append", "Appendln":
		return true
	}
	return false
}

func implementsErrorOrStringer(t types.Type) bool {
	if t == nil {
		return false
	}
	ms := types.NewMethodSet(t)
	for i := 0; i < ms.Len(); i++ {
		fn, ok := ms.At(i).Obj().(*types.Func)
		if !ok {
			continue
		}
		sig, ok := fn.Type().(*types.Signature)
		if !ok || sig.Params().Len() != 0 || sig.Results().Len() != 1 {
			continue
		}
		if b, ok := sig.Results().At(0).Type().(*types.Basic); ok && b.Kind() == types.String {
			if fn.Name() == "Error" || fn.Name() == "String" {
				return true
			}
		}
	}
	return false
}

func typeFmtNonDeterministicViolation(t types.Type, seen map[types.Type]bool) (string, bool) {
	if t == nil || seen[t] {
		return "", false
	}
	seen[t] = true
	switch ty := t.(type) {
	case *types.Alias:
		return typeFmtNonDeterministicViolation(types.Unalias(ty), seen)
	case *types.Basic:
		if ty.Kind() == types.UnsafePointer {
			return "forbidden fmt formatting of unsafe.Pointer", true
		}
	case *types.Pointer:
		return fmt.Sprintf("forbidden fmt formatting of pointer type %q (prints non-deterministic memory address)", ty.String()), true
	case *types.Chan:
		return fmt.Sprintf("forbidden fmt formatting of chan type %q (prints non-deterministic memory address)", ty.String()), true
	case *types.Signature:
		return fmt.Sprintf("forbidden fmt formatting of func type %q (prints non-deterministic code pointer)", ty.String()), true
	case *types.Interface:
		return fmt.Sprintf("forbidden fmt formatting of interface type %q (may hold pointer, chan, func, or map at runtime)", ty.String()), true
	case *types.Named:
		switch ty.Underlying().(type) {
		case *types.Pointer, *types.Chan, *types.Signature:
			return typeFmtNonDeterministicViolation(ty.Underlying(), seen)
		}
		if implementsErrorOrStringer(ty) {
			return "", false
		}
		return typeFmtNonDeterministicViolation(ty.Underlying(), seen)
	case *types.Slice:
		return typeFmtNonDeterministicViolation(ty.Elem(), seen)
	case *types.Array:
		return typeFmtNonDeterministicViolation(ty.Elem(), seen)
	case *types.Map:
		if r, bad := typeFmtNonDeterministicViolation(ty.Key(), seen); bad {
			return r, true
		}
		return typeFmtNonDeterministicViolation(ty.Elem(), seen)
	case *types.Struct:
		for i := 0; i < ty.NumFields(); i++ {
			if r, bad := typeFmtNonDeterministicViolation(ty.Field(i).Type(), seen); bad {
				return r, true
			}
		}
	}
	return "", false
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
	return obj.Name() == "Unmarshal" || obj.Name() == "Decode" || obj.Name() == "NewDecoder"
}

// inspectTypedASTNodes inspects an AST subtree (whole file or individual helper FuncDecl)
// enforcing Consensus Invariants #1-#4 and Architect P0 #6 rules.
func inspectTypedASTNodes(
	fset *token.FileSet,
	filename string,
	pkgName string,
	root ast.Node,
	fileHasJSONImport bool,
	info *types.Info,
	ex *fileExemption,
	addViolation func(token.Pos, string),
) {
	callFunNodes := make(map[ast.Expr]bool)
	ast.Inspect(root, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			callFunNodes[c.Fun] = true
		}
		return true
	})

	isP2P := ex != nil && ex.isP2P
	isChanAllowed := func(curFuncKey string) bool {
		if !isP2P || ex == nil {
			return false
		}
		if curFuncKey == "" {
			return ex.allowStructChanDecl
		}
		return ex.chanAllowFuncs[curFuncKey]
	}

	var walkNode func(n ast.Node, curFuncKey string)
	walkNode = func(n ast.Node, curFuncKey string) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.FuncDecl:
			nextKey := formatFuncKey(pkgName, node)
			if node.Type != nil {
				walkNode(node.Type, nextKey)
			}
			if node.Body != nil {
				walkNode(node.Body, nextKey)
			}
			return

		case *ast.GoStmt:
			// P0 #6: Forbid `go` statements in consensus packages; permit in p2p ONLY
			// for exact package+receiver+funcName allowlisted background loops.
			if !(ex != nil && curFuncKey != "" && ex.goStmtAllowFuncs[curFuncKey]) {
				addViolation(node.Pos(), fmt.Sprintf("forbidden goroutine launch `go` statement in %q (Architect P0 #6)", curFuncKey))
			}

		case *ast.SelectStmt:
			// Round-8 P1 #8 / Round-9 P1 #5: Forbid `select` statements in consensus packages
			// and permit in p2p ONLY for exact package+receiver+funcName allowlisted functions.
			if !(isP2P && ex != nil && curFuncKey != "" && ex.selectAllowFuncs[curFuncKey]) {
				addViolation(node.Pos(), fmt.Sprintf("forbidden select statement in %q (Round-9 P1 #5)", curFuncKey))
			}

		case *ast.ChanType:
			// Round-8 P1 #8 / Round-9 P1 #5: Forbid `chan` types in consensus packages
			// and permit in p2p ONLY for exact package+receiver+funcName allowlisted functions.
			if !isChanAllowed(curFuncKey) {
				addViolation(node.Pos(), fmt.Sprintf("forbidden chan type in %q (Round-9 P1 #5)", curFuncKey))
			}

		case *ast.SendStmt:
			if !isChanAllowed(curFuncKey) {
				addViolation(node.Pos(), fmt.Sprintf("forbidden channel send in %q (Round-9 P1 #5)", curFuncKey))
			}

		case *ast.UnaryExpr:
			if node.Op == token.ARROW && !isChanAllowed(curFuncKey) {
				addViolation(node.Pos(), fmt.Sprintf("forbidden channel receive in %q (Round-9 P1 #5)", curFuncKey))
			}

		case *ast.RangeStmt:
			// P0 #6 / Round-5 #8: Forbid direct `for ... range <map>` AND generic
			// type parameters constrained to map types across ALL consensus packages
			// EXCEPT inside the canonical natural-order helpers crypto.SortedKeys /
			// SortedAddressKeys / SortedHashKeys (or explicitly allowlisted p2p transport helpers).
			if xType := info.TypeOf(node.X); xType != nil {
				if isMapOrMapConstraint(xType, map[types.Type]bool{}) {
					allowed := allowedMapRangeFuncs[curFuncKey] ||
						(ex != nil && ex.mapRangeAllowFunc[curFuncKey])
					if !allowed {
						addViolation(node.Pos(), fmt.Sprintf("forbidden direct map (or map-constrained generic) range in %q (Consensus Invariant #4 / Round-5 #8: use crypto.SortedKeys)", curFuncKey))
					}
				}
			}

		case *ast.BasicLit:
			if node.Kind == token.FLOAT || node.Kind == token.IMAG {
				addViolation(node.Pos(), fmt.Sprintf("forbidden float/imag literal %q", node.Value))
			}

		case *ast.SelectorExpr:
			// Audit Bypass #4 & Round-9 P1 #5: forbid taking method/function value of
			// json.Unmarshal/Decode/NewDecoder or fmt formatting functions.
			if !callFunNodes[node] {
				var obj types.Object
				if sel, ok := info.Selections[node]; ok && sel != nil {
					obj = sel.Obj()
				} else {
					obj = info.Uses[node.Sel]
				}
				if isJSONDecodeOrUnmarshalObj(obj) {
					addViolation(node.Pos(), fmt.Sprintf("forbidden method/function value of encoding/json.%s (must call json.Unmarshal directly with concrete typed struct)", obj.Name()))
				}
				if isFmtFormatFuncObj(obj) {
					addViolation(node.Pos(), fmt.Sprintf("forbidden function value of fmt.%s (Round-9 P1 #5: must call directly with checked format string and concrete typed args)", obj.Name()))
				}
			}

		case *ast.Ident:
			if obj := info.Defs[node]; obj != nil {
				if reason, bad := typeFloatViolation(obj.Type(), map[types.Type]bool{}); bad {
					addViolation(node.Pos(), fmt.Sprintf("definition %q uses %s", node.Name, reason))
				}
				if !isP2P {
					if reason, bad := typeChanViolation(obj.Type(), map[types.Type]bool{}); bad {
						addViolation(node.Pos(), fmt.Sprintf("definition %q uses %s (Round-8 P1 #8)", node.Name, reason))
					}
				} else if !isChanAllowed(curFuncKey) {
					if reason, bad := isDirectChanType(obj.Type(), map[types.Type]bool{}); bad {
						addViolation(node.Pos(), fmt.Sprintf("definition %q in %q uses %s (Round-9 P1 #5)", node.Name, curFuncKey, reason))
					}
				}
			}
			if obj := info.Uses[node]; obj != nil {
				if reason, bad := typeFloatViolation(obj.Type(), map[types.Type]bool{}); bad {
					addViolation(node.Pos(), fmt.Sprintf("identifier %q uses %s", node.Name, reason))
				}
				if !isP2P {
					if reason, bad := typeChanViolation(obj.Type(), map[types.Type]bool{}); bad {
						addViolation(node.Pos(), fmt.Sprintf("identifier %q uses %s (Round-8 P1 #8)", node.Name, reason))
					}
				} else if !isChanAllowed(curFuncKey) {
					if reason, bad := isDirectChanType(obj.Type(), map[types.Type]bool{}); bad {
						addViolation(node.Pos(), fmt.Sprintf("identifier %q in %q uses %s (Round-9 P1 #5)", node.Name, curFuncKey, reason))
					}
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
					case "runtime":
						// Round-8 P1 #8: runtime is completely removed from the consensus allowlist.
						addViolation(node.Pos(), fmt.Sprintf("forbidden runtime.%s (Round-8 P1 #8: runtime removed from allowlist)", name))
					case "sync":
						// P0 #6 / Round-5 #8: sync ONLY permits Mutex, RWMutex, Once.
						// sync.WaitGroup is narrowed strictly to allowlisted p2p background
						// goroutine lifecycle functions (startBFTVoteGossipLoop), never blanket p2p.
						allowWG := isP2P && ex != nil && curFuncKey != "" && ex.goStmtAllowFuncs[curFuncKey]
						allowedSync := false
						if fn, isFn := obj.(*types.Func); isFn {
							if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil {
								recvType := sig.Recv().Type()
								if ptr, ok := recvType.(*types.Pointer); ok {
									recvType = ptr.Elem()
								}
								if named, ok := recvType.(*types.Named); ok && named.Obj() != nil {
									rn := named.Obj().Name()
									allowedSync = rn == "Mutex" || rn == "RWMutex" || rn == "Once" || (allowWG && rn == "WaitGroup")
								}
							}
						} else {
							allowedSync = name == "Mutex" || name == "RWMutex" || name == "Once" || (allowWG && name == "WaitGroup")
						}
						if !allowedSync {
							addViolation(node.Pos(), fmt.Sprintf("forbidden sync.%s in %q (Round-5 #8: only sync.Mutex/RWMutex/Once allowed)", name, curFuncKey))
						}
					case "encoding/json":
						// P0 #6: Forbid json.NewDecoder (prevents interface-wrapped Decode(any) bypasses).
						if name == "NewDecoder" || name == "Decoder" {
							addViolation(node.Pos(), fmt.Sprintf("forbidden encoding/json.%s (P0 #6: use json.Unmarshal directly into concrete typed struct)", name))
						}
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
						// Round-5 #8: Ban ALL time.* usage inside any function not explicitly
						// allowlisted by exact package+receiver+funcName (not just 9 function names).
						// At package declaration scope (curFuncKey == ""), only pure duration/type
						// constants in files with extraImports["time"] are permitted.
						allowed := curFuncKey != "" && ex != nil && ex.timeAllowFuncs[curFuncKey]
						if !allowed {
							if curFuncKey == "" && ex != nil && ex.extraImports["time"] &&
								(name == "Duration" || name == "Timer" || name == "Second" || name == "Millisecond" || name == "Microsecond" || name == "Nanosecond" || name == "Minute" || name == "Hour") {
								// Pure type/constant declaration at package scope in bft_consensus.go
							} else {
								addViolation(node.Pos(), fmt.Sprintf("forbidden time.%s in %q (Consensus Invariant #2 / Round-5 #8)", name, curFuncKey))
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
				if !isP2P {
					if reason, bad := typeChanViolation(tv.Type, map[types.Type]bool{}); bad {
						addViolation(node.Pos(), fmt.Sprintf("call expression produces %s (Round-8 P1 #8)", reason))
					}
				} else if !isChanAllowed(curFuncKey) {
					if reason, bad := isDirectChanType(tv.Type, map[types.Type]bool{}); bad {
						addViolation(node.Pos(), fmt.Sprintf("call expression in %q produces %s (Round-9 P1 #5)", curFuncKey, reason))
					}
				}
			}
			obj := resolveCalledObject(node, info)
			if obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "fmt" {
				// Round-8 P1 #8 / Round-9 P1 #5: Forbid non-constant format strings,
				// %p / %#v verbs, and pointer/chan/func/interface (any, []any, args...) values.
				fmtName := obj.Name()
				valArgStart := -1
				fmtStrIdx := -1
				switch fmtName {
				case "Sprintf", "Errorf":
					fmtStrIdx = 0
					valArgStart = 1
				case "Sprint", "Sprintln":
					valArgStart = 0
				case "Appendf":
					fmtStrIdx = 1
					valArgStart = 2
				case "Append", "Appendln":
					valArgStart = 1
				}
				if fmtStrIdx >= 0 && fmtStrIdx < len(node.Args) {
					tv, ok := info.Types[node.Args[fmtStrIdx]]
					if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
						addViolation(node.Args[fmtStrIdx].Pos(), fmt.Sprintf("forbidden non-constant format string in fmt.%s (Round-9 P1 #5)", fmtName))
					} else if badVerb, bad := formatStringForbiddenVerb(constant.StringVal(tv.Value)); bad {
						addViolation(node.Args[fmtStrIdx].Pos(), fmt.Sprintf("forbidden %s format verb in fmt.%s (Round-9 P1 #5)", badVerb, fmtName))
					}
				}
				if valArgStart >= 0 {
					for _, arg := range node.Args[valArgStart:] {
						if argType := info.TypeOf(arg); argType != nil {
							if reason, bad := typeFmtNonDeterministicViolation(argType, map[types.Type]bool{}); bad {
								addViolation(arg.Pos(), fmt.Sprintf("fmt.%s: %s (Round-9 P1 #5)", fmtName, reason))
							}
						}
					}
				}
			}
			if isJSONDecodeOrUnmarshalObj(obj) {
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
			} else if fileHasJSONImport && obj != nil {
				// P0 #6: Catch interface-dispatched JSON decoding into `any`
				// (e.g. `type dec interface { Decode(any) error }; d.Decode(&v)`).
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
					if selInfo := info.Selections[sel]; selInfo != nil {
						if _, isIface := selInfo.Recv().Underlying().(*types.Interface); isIface {
							mName := obj.Name()
							if (mName == "Decode" && len(node.Args) >= 1) || (mName == "Unmarshal" && len(node.Args) >= 2) {
								argIdx := 0
								if mName == "Unmarshal" {
									argIdx = 1
								}
								argType := info.TypeOf(node.Args[argIdx])
								if containsEmptyInterface(argType, map[types.Type]bool{}) {
									addViolation(node.Pos(), fmt.Sprintf("forbidden interface-dispatched %s into empty interface type %v in file importing encoding/json (P0 #6)", mName, argType))
								}
							}
						}
					}
				}
			}
		}

		if expr, ok := n.(ast.Expr); ok {
			if tv, exists := info.Types[expr]; exists {
				if reason, bad := typeFloatViolation(tv.Type, map[types.Type]bool{}); bad {
					addViolation(expr.Pos(), fmt.Sprintf("expression has %s", reason))
				}
				if !isP2P {
					if reason, bad := typeChanViolation(tv.Type, map[types.Type]bool{}); bad {
						addViolation(expr.Pos(), fmt.Sprintf("expression has %s (Round-8 P1 #8)", reason))
					}
				} else if !isChanAllowed(curFuncKey) {
					if reason, bad := isDirectChanType(tv.Type, map[types.Type]bool{}); bad {
						addViolation(expr.Pos(), fmt.Sprintf("expression in %q has %s (Round-9 P1 #5)", curFuncKey, reason))
					}
				}
			}
		}

		ast.Inspect(n, func(child ast.Node) bool {
			if child == n || child == nil {
				return true
			}
			walkNode(child, curFuncKey)
			return false
		})
	}
	walkNode(root, "")
}

// inspectTypedFile enforces Consensus Invariants #1-#4 and P0 #6 over a full Go file.
func inspectTypedFile(fset *token.FileSet, filename string, file *ast.File, info *types.Info, ex *fileExemption) []string {
	var violations []string
	addViolation := func(pos token.Pos, msg string) {
		line := fset.Position(pos).Line
		violations = append(violations, fmt.Sprintf("%s:%d: %s", filename, line, msg))
	}

	// 1. Directives check: forbid //go:linkname, //go:cgo_*, //go:build, and // +build (P0 #6).
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			trimmed := strings.TrimSpace(c.Text)
			if strings.HasPrefix(trimmed, "//go:linkname") ||
				strings.HasPrefix(trimmed, "//go:cgo_") ||
				strings.HasPrefix(trimmed, "//go:build") ||
				strings.HasPrefix(trimmed, "// +build") {
				addViolation(c.Pos(), fmt.Sprintf("forbidden compiler/build directive %q (P0 #6)", trimmed))
			}
		}
	}

	// 2. Deny-by-default import allowlist check.
	fileHasJSON := false
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			addViolation(imp.Pos(), fmt.Sprintf("unquote import %s: %v", imp.Path.Value, err))
			continue
		}
		if importPath == "encoding/json" {
			fileHasJSON = true
		}
		if reason, bad := checkAllowedConsensusImport(importPath, ex); bad {
			addViolation(imp.Pos(), reason)
		}
	}

	// 3. P0 #6 / Round-5 #8: Forbid exported package-level `var` declarations AND
	// ANY function-typed package-level `var` (exported OR unexported) in consensus packages.
	if ex == nil || !ex.isP2P {
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, name := range vs.Names {
					if name.IsExported() {
						addViolation(name.Pos(), fmt.Sprintf("forbidden exported package-level var %q in consensus package (P0 #6)", name.Name))
					}
					if obj := info.Defs[name]; obj != nil && containsFuncType(obj.Type(), map[types.Type]bool{}) {
						addViolation(name.Pos(), fmt.Sprintf("forbidden function-typed package-level var %q in consensus package (Round-5 #8)", name.Name))
					}
				}
			}
		}
	}

	inspectTypedASTNodes(fset, filename, file.Name.Name, file, fileHasJSON, info, ex, addViolation)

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

var forbiddenPlatformGOOS = map[string]bool{
	"aix": true, "android": true, "darwin": true, "dragonfly": true, "freebsd": true,
	"hurd": true, "illumos": true, "ios": true, "js": true, "linux": true, "nacl": true,
	"netbsd": true, "openbsd": true, "plan9": true, "solaris": true, "unix": true,
	"wasip1": true, "windows": true,
}

var forbiddenPlatformGOARCH = map[string]bool{
	"386": true, "amd64": true, "amd64p32": true, "arm": true, "armbe": true,
	"arm64": true, "arm64be": true, "loong64": true, "mips": true, "mipsle": true,
	"mips64": true, "mips64le": true, "mips64p32": true, "mips64p32le": true,
	"ppc": true, "ppc64": true, "ppc64le": true, "riscv": true, "riscv64": true,
	"s390": true, "s390x": true, "sparc": true, "sparc64": true, "wasm": true,
}

// hasForbiddenPlatformFilenameSuffix detects Go implicit GOOS/GOARCH build-constraint
// filename suffixes (e.g. foo_linux.go, foo_arm64.go, foo_windows_amd64.go) in
// consensus packages (Round-5 #8).
func hasForbiddenPlatformFilenameSuffix(filename string) (string, bool) {
	if !strings.HasSuffix(filename, ".go") || strings.HasSuffix(filename, "_test.go") {
		return "", false
	}
	stem := strings.TrimSuffix(filename, ".go")
	parts := strings.Split(stem, "_")
	if len(parts) < 2 {
		return "", false
	}
	last := parts[len(parts)-1]
	if forbiddenPlatformGOOS[last] || forbiddenPlatformGOARCH[last] {
		return last, true
	}
	return "", false
}

func isMapOrMapConstraint(t types.Type, seen map[types.Type]bool) bool {
	if t == nil || seen[t] {
		return false
	}
	seen[t] = true
	switch tt := t.(type) {
	case *types.Map:
		return true
	case *types.TypeParam:
		return isMapOrMapConstraint(tt.Constraint(), seen)
	case *types.Interface:
		for i := 0; i < tt.NumEmbeddeds(); i++ {
			if isMapOrMapConstraint(tt.EmbeddedType(i), seen) {
				return true
			}
		}
		return false
	case *types.Union:
		for i := 0; i < tt.Len(); i++ {
			if isMapOrMapConstraint(tt.Term(i).Type(), seen) {
				return true
			}
		}
		return false
	case *types.Named:
		return isMapOrMapConstraint(tt.Underlying(), seen)
	case *types.Alias:
		return isMapOrMapConstraint(tt.Underlying(), seen)
	}
	return false
}

func containsFuncType(t types.Type, seen map[types.Type]bool) bool {
	if t == nil || seen[t] {
		return false
	}
	seen[t] = true
	switch tt := t.(type) {
	case *types.Signature:
		return true
	case *types.Pointer:
		return containsFuncType(tt.Elem(), seen)
	case *types.Slice:
		return containsFuncType(tt.Elem(), seen)
	case *types.Array:
		return containsFuncType(tt.Elem(), seen)
	case *types.Map:
		return containsFuncType(tt.Key(), seen) || containsFuncType(tt.Elem(), seen)
	case *types.Chan:
		return containsFuncType(tt.Elem(), seen)
	case *types.Struct:
		for i := 0; i < tt.NumFields(); i++ {
			if containsFuncType(tt.Field(i).Type(), seen) {
				return true
			}
		}
	case *types.Named:
		return containsFuncType(tt.Underlying(), seen)
	case *types.Alias:
		return containsFuncType(tt.Underlying(), seen)
	}
	return false
}

func checkDirForForbiddenNativeFiles(dir string, checkPlatformSuffix bool) ([]string, error) {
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
		if checkPlatformSuffix {
			if suf, bad := hasForbiddenPlatformFilenameSuffix(e.Name()); bad {
				violations = append(violations, fmt.Sprintf("%s: forbidden GOOS/GOARCH filename suffix %q in consensus package (Round-5 #8)", filepath.Join(dir, e.Name()), suf))
			}
		}
	}
	return violations, nil
}

// inspectStructExportedFields enforces Invariant #5 via Go's type system:
// verifies that consensus state structs export ONLY allowedFields.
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

// inspectPackageDir parses and type-checks a package directory. When scanBFTReachableHelpers
// is true (used for p2p/), it also builds the type-resolved intra-package call graph from
// target files (bft_*.go) and scans EVERY reachable same-package helper in non-bft_*.go files!
func inspectPackageDir(
	dir string,
	fileFilter func(base string) bool,
	exemptions map[string]fileExemption,
	pkgEx *fileExemption,
	scanReachableHelpers bool,
) (int, int, *types.Package, []string, error) {
	return inspectPackageDirForGOOS(dir, "", fileFilter, exemptions, pkgEx, scanReachableHelpers)
}

func inspectPackageDirForGOOS(
	dir string,
	goos string,
	fileFilter func(base string) bool,
	exemptions map[string]fileExemption,
	pkgEx *fileExemption,
	scanReachableHelpers bool,
) (int, int, *types.Package, []string, error) {
	checkPlatformSuffix := pkgEx == nil || !pkgEx.isP2P
	nativeViolations, err := checkDirForForbiddenNativeFiles(dir, checkPlatformSuffix)
	if err != nil {
		return 0, 0, nil, nil, fmt.Errorf("scan native files %s: %w", dir, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0, nil, nil, fmt.Errorf("read dir %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	var allFiles []*ast.File
	var allNames []string
	var targetIdx []int
	targetSet := make(map[int]bool)

	var matchCtx build.Context
	if goos != "" {
		matchCtx = build.Default
		matchCtx.GOOS = goos
		matchCtx.GOARCH = "amd64"
		matchCtx.CgoEnabled = false
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if goos != "" {
			matched, merr := matchCtx.MatchFile(dir, name)
			if merr != nil {
				return 0, 0, nil, nil, fmt.Errorf("match build tags %s (GOOS=%s): %w", filepath.Join(dir, name), goos, merr)
			}
			if !matched {
				continue
			}
		}
		fullPath := filepath.Join(dir, name)
		parsed, err := parser.ParseFile(fset, fullPath, nil, parser.ParseComments)
		if err != nil {
			return 0, 0, nil, nil, fmt.Errorf("parse %s: %w", fullPath, err)
		}
		idx := len(allFiles)
		allFiles = append(allFiles, parsed)
		allNames = append(allNames, fullPath)
		if fileFilter == nil || fileFilter(name) {
			targetIdx = append(targetIdx, idx)
			targetSet[idx] = true
		}
	}
	if len(targetIdx) == 0 {
		return 0, 0, nil, nativeViolations, nil
	}

	imp, err := getImporterForGOOS(fset, goos)
	if err != nil {
		return 0, 0, nil, nil, err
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
		return 0, 0, nil, nil, fmt.Errorf("go/types check %s: %w", dir, err)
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

	helpersScanned := 0
	if scanReachableHelpers {
		type funcEntry struct {
			fileIdx int
			decl    *ast.FuncDecl
		}
		// Index every FuncDecl in the package by its types.Object.
		declByObj := make(map[types.Object]funcEntry)
		fileHasJSON := make([]bool, len(allFiles))
		for fi, f := range allFiles {
			for _, impSpec := range f.Imports {
				if p, err := strconv.Unquote(impSpec.Path.Value); err == nil && p == "encoding/json" {
					fileHasJSON[fi] = true
				}
			}
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Name == nil {
					continue
				}
				if obj := info.Defs[fd.Name]; obj != nil {
					declByObj[obj] = funcEntry{fileIdx: fi, decl: fd}
				}
			}
		}

		// BFS from every FuncDecl in target files (p2p/bft_*.go) across same-package calls.
		visited := make(map[types.Object]bool)
		var queue []types.Object
		for _, fi := range targetIdx {
			for _, d := range allFiles[fi].Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Name == nil {
					continue
				}
				if obj := info.Defs[fd.Name]; obj != nil {
					visited[obj] = true
					queue = append(queue, obj)
				}
			}
		}
		var helperEntries []funcEntry
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			fe, ok := declByObj[cur]
			if !ok || fe.decl.Body == nil {
				continue
			}
			if !targetSet[fe.fileIdx] {
				helperEntries = append(helperEntries, fe)
			}
			// Round-5 #8: Cover BOTH direct calls AND references via function/method
			// values (e.g. `fn := sneakyHelper; fn()`, callbacks, method expressions).
			enqueueObj := func(obj types.Object) {
				if obj == nil || obj.Pkg() != pkg {
					return
				}
				if _, exists := declByObj[obj]; exists && !visited[obj] {
					visited[obj] = true
					queue = append(queue, obj)
				}
			}
			ast.Inspect(fe.decl.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.CallExpr:
					enqueueObj(resolveCalledObject(node, info))
				case *ast.SelectorExpr:
					if sel := info.Selections[node]; sel != nil {
						enqueueObj(sel.Obj())
					} else if obj := info.Uses[node.Sel]; obj != nil {
						enqueueObj(obj)
					}
				case *ast.Ident:
					enqueueObj(info.Uses[node])
				}
				return true
			})
		}

		hEx := p2pHelperExemption
		for _, fe := range helperEntries {
			helpersScanned++
			fname := allNames[fe.fileIdx]
			addV := func(pos token.Pos, msg string) {
				line := fset.Position(pos).Line
				violations = append(violations, fmt.Sprintf("%s:%d [bft-reachable helper]: %s", fname, line, msg))
			}
			inspectTypedASTNodes(fset, fname, allFiles[fe.fileIdx].Name.Name, fe.decl, fileHasJSON[fe.fileIdx], info, &hEx, addV)
		}
	}

	return len(targetIdx), helpersScanned, pkg, violations, nil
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

func listTransitiveDepsForGOOS(goos string, pkgPatterns ...string) ([]goListPkg, error) {
	args := append([]string{"list", "-deps", "-json"}, pkgPatterns...)
	cmd := exec.Command("go", args...)
	if goos != "" {
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list -deps -json (GOOS=%s) %v: %w", goos, pkgPatterns, err)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var pkgs []goListPkg
	for {
		var p goListPkg
		if err := dec.Decode(&p); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("decode go list json (GOOS=%s): %w", goos, err)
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
			nv, err := checkDirForForbiddenNativeFiles(path, true)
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
		n, _, _, v, err := inspectPackageDir(d, nil, nil, nil, false)
		if err != nil {
			return totalFiles, allViolations, err
		}
		totalFiles += n
		allViolations = append(allViolations, v...)
	}
	return totalFiles, allViolations, nil
}

// TestA4ConsensusInvariantsASTGate enforces Architect P0 #6:
//  1. Transitive dependency closure across GOOS={linux,darwin,windows} with
//     deny-by-default import allowlist, zero crypto/rand in crypto/, zero
//     external deps, zero native/cgo files, and zero //go:build tags.
//  2. Zero exported package-level `var`s in consensus packages.
//  3. Tightened stdlib rules: runtime completely removed from allowlist;
//     sync.Mutex/RWMutex/Once only; zero `go`/`select`/`chan` and zero sync.Map;
//     zero json.NewDecoder or json into any (including via interfaces);
//     zero non-deterministic fmt formatting (%p/%#v/pointers/interfaces/any/fn-val/dynamic fmt).
//  4. Zero direct `for ... range <map>` outside crypto.SortedKeys / SortedAddressKeys / SortedHashKeys.
//  5. p2p/bft_*.go exemptions matched strictly by package+receiver+funcName PLUS
//     transitive scanning of all same-package helpers called by p2p/bft_*.go.
//  6. Compiler-enforced Invariant #5: zero exported mutable fields on consensus
//     state structs and zero leaked *protocol.Ledger / *protocol.EpochEngine /
//     *storage.CASStore pointers from exported *ledger.Chain methods.
func TestA4ConsensusInvariantsASTGate(t *testing.T) {
	consensusRoots := []string{
		"github.com/noegesis/noegesis/ledger",
		"github.com/noegesis/noegesis/protocol",
		"github.com/noegesis/noegesis/evalvm",
	}

	// 1. Multi-GOOS dependency closure check across linux, darwin, windows (P0 #6).
	var hostLocalPkgs []goListPkg
	for _, goos := range []string{"linux", "darwin", "windows"} {
		deps, err := listTransitiveDepsForGOOS(goos, consensusRoots...)
		if err != nil {
			t.Fatalf("transitive dep scan (GOOS=%s) failed: %v", goos, err)
		}
		var localPkgs []goListPkg
		for _, pkg := range deps {
			if pkg.Standard {
				if pkg.ImportPath == "crypto/rand" {
					t.Errorf("P0 #6 VIOLATION (GOOS=%s): consensus transitive closure imports crypto/rand", goos)
				}
				continue
			}
			if !strings.HasPrefix(pkg.ImportPath, localModulePrefix) {
				t.Errorf("FORBIDDEN EXTERNAL DEPENDENCY (GOOS=%s): %s", goos, pkg.ImportPath)
				continue
			}
			localPkgs = append(localPkgs, pkg)
		}
		sort.Slice(localPkgs, func(i, j int) bool {
			return localPkgs[i].ImportPath < localPkgs[j].ImportPath
		})
		for _, pkg := range localPkgs {
			if len(pkg.SFiles)+len(pkg.CFiles)+len(pkg.CXXFiles)+len(pkg.MFiles)+len(pkg.HFiles)+len(pkg.CgoFiles) > 0 {
				t.Errorf("NATIVE/CGO/ASSEMBLY VIOLATION (GOOS=%s) in %s: S=%v C=%v Cgo=%v",
					goos, pkg.ImportPath, pkg.SFiles, pkg.CFiles, pkg.CgoFiles)
			}
			var pkgEx *fileExemption
			if pkg.ImportPath == "github.com/noegesis/noegesis/crypto" {
				pkgEx = &fileExemption{
					extraImports: cryptoPkgExtraAllowlist,
					rationale:    "FIPS 204 ML-DSA-65 primitive (no crypto/rand)",
				}
			}
			for _, impPath := range pkg.Imports {
				if reason, bad := checkAllowedConsensusImport(impPath, pkgEx); bad {
					t.Errorf("TRANSITIVE IMPORT VIOLATION (GOOS=%s) in %s: %s", goos, pkg.ImportPath, reason)
				}
			}
		}
		if len(hostLocalPkgs) == 0 {
			hostLocalPkgs = localPkgs
		}
	}
	if len(hostLocalPkgs) < 3 {
		t.Fatalf("expected >= 3 transitive local consensus packages, got %d", len(hostLocalPkgs))
	}

	totalScanned := 0
	checkedPkgs := make(map[string]*types.Package, len(hostLocalPkgs))
	for _, pkg := range hostLocalPkgs {
		var pkgEx *fileExemption
		if pkg.ImportPath == "github.com/noegesis/noegesis/crypto" {
			pkgEx = &fileExemption{
				extraImports: cryptoPkgExtraAllowlist,
				rationale:    "FIPS 204 ML-DSA-65 primitive (no crypto/rand)",
			}
		}
		n, _, tpkg, violations, err := inspectPackageDir(pkg.Dir, nil, nil, pkgEx, false)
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
	// Verify no exported method on *ledger.Chain leaks *protocol.Ledger, *protocol.EpochEngine, or *storage.CASStore.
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
			if strings.Contains(resStr, "protocol.Ledger") ||
				strings.Contains(resStr, "protocol.EpochEngine") ||
				strings.Contains(resStr, "storage.CASStore") {
				t.Errorf("INVARIANT #5 VIOLATION: exported method (*ledger.Chain).%s leaks mutable pointer %s", fn.Name(), resStr)
			}
		}
	}

	// Scan p2p/bft_*.go with exact package+receiver+funcName exemptions AND transitively
	// scan every same-package helper function in p2p/*.go called by p2p/bft_*.go across
	// GOOS={linux,darwin,windows} so platform-tagged helpers (e.g. wal_dirsync_win.go)
	// are type-checked and invariant-scanned on every CI host (Round-11 P1 #5).
	p2pDir := filepath.Join("..", "p2p")
	bftScanned := 0
	helpersScanned := 0
	for _, goos := range []string{"linux", "darwin", "windows"} {
		bs, hs, _, bftViolations, err := inspectPackageDirForGOOS(
			p2pDir,
			goos,
			func(base string) bool { return strings.HasPrefix(base, "bft_") },
			p2pBFTExemptions,
			nil,
			true,
		)
		if err != nil {
			t.Fatalf("go/types invariant gate failed on p2p/bft_*.go (GOOS=%s): %v", goos, err)
		}
		if bs < 2 {
			t.Fatalf("expected at least 2 p2p/bft_*.go files (GOOS=%s), scanned %d", goos, bs)
		}
		if hs == 0 {
			t.Fatalf("expected p2p/bft_*.go transitive helper scanner to inspect >0 same-package helpers (GOOS=%s)", goos)
		}
		for _, v := range bftViolations {
			t.Errorf("P2P BFT INVARIANT VIOLATION (GOOS=%s): %s", goos, v)
		}
		if goos == "linux" {
			bftScanned = bs
			helpersScanned = hs
		}
	}
	totalScanned += bftScanned

	t.Logf("P0 #6 consensus invariant gate passed across GOOS={linux,darwin,windows}, %d local packages (%d non-test Go files + %d p2p/bft_*.go + %d reachable p2p helpers)",
		len(hostLocalPkgs), totalScanned-bftScanned, bftScanned, helpersScanned)
}

// TestA4AdversarialInvariantGateRejectsAllNineAuditBypasses reproduces and verifies
// closure of ALL 9 baseline audit bypasses PLUS every new P0 #6 hardening rule.
func TestA4AdversarialInvariantGateRejectsAllNineAuditBypasses(t *testing.T) {
	bftConsensusEx := func() *fileExemption {
		e := p2pBFTExemptions["bft_consensus.go"]
		return &e
	}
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

		// --- Audit Bypasses #2-#9 ---
		{
			name: "audit_bypass_2_reflect_expvar_float",
			src:  "package evil\nimport (\n\t\"expvar\"\n\t\"reflect\"\n)\nfunc f() int { var x expvar.Float; return int(reflect.TypeOf(&x).Size()) }\n",
		},
		{
			name: "audit_bypass_4_method_value_json_decode",
			src:  "package evil\nimport (\n\t\"bytes\"\n\t\"encoding/json\"\n)\nfunc f(b []byte) error { dec := json.NewDecoder(bytes.NewReader(b)); fn := dec.Decode; var v any; return fn(&v) }\n",
		},
		{
			name: "audit_bypass_4_func_value_json_unmarshal",
			src:  "package evil\nimport \"encoding/json\"\nfunc f(b []byte) error { fn := json.Unmarshal; var v any; return fn(b, &v) }\n",
		},
		{
			name: "audit_bypass_5_log_printf",
			src:  "package evil\nimport \"log\"\nfunc f() { log.Printf(\"side effect\") }\n",
		},
		{
			name: "audit_bypass_6_hash_maphash",
			src:  "package evil\nimport \"hash/maphash\"\nfunc f(b []byte) uint64 { var h maphash.Hash; _, _ = h.Write(b); return h.Sum64() }\n",
		},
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
		{
			name: "audit_bypass_9_context_with_timeout",
			src:  "package evil\nimport \"context\"\nfunc f() { _, cancel := context.WithCancel(context.Background()); cancel() }\n",
		},

		// --- P0 #6 New Adversarial Rules ---
		{
			name: "p06_go_build_tag_forbidden",
			src:  "//go:build linux\n\npackage evil\nfunc f() int { return 1 }\n",
		},
		{
			name: "p06_legacy_plus_build_tag_forbidden",
			src:  "// +build windows\n\npackage evil\nfunc f() int { return 1 }\n",
		},
		{
			name: "p06_exported_pkg_var_func_forbidden",
			src:  "package evil\nvar Hook = func() int { return 1 }\n",
		},
		{
			name: "p06_exported_pkg_var_slice_forbidden",
			src:  "package evil\nvar Limits = []int{1, 2, 3}\n",
		},
		{
			name: "p06_runtime_gomaxprocs_forbidden",
			src:  "package evil\nimport \"runtime\"\nfunc f() int { return runtime.GOMAXPROCS(0) }\n",
		},
		{
			name: "r8_p18_runtime_numcpu_forbidden",
			src:  "package evil\nimport \"runtime\"\nfunc f() int { return runtime.NumCPU() }\n",
		},
		{
			name: "r8_p18_select_statement_forbidden",
			src:  "package evil\nfunc f() { select { default: } }\n",
		},
		{
			name: "r8_p18_chan_type_forbidden",
			src:  "package evil\nfunc f() int { ch := make(chan int, 1); ch <- 1; return <-ch }\n",
		},
		{
			name: "r8_p18_struct_with_chan_field_forbidden",
			src:  "package evil\ntype box struct { c chan struct{} }\nfunc f(b box) bool { return b.c == nil }\n",
		},
		{
			name: "r8_p18_fmt_sprintf_pointer_v_forbidden",
			src:  "package evil\nimport \"fmt\"\nfunc f(x int) string { p := &x; return fmt.Sprintf(\"%v\", p) }\n",
		},
		{
			name: "r8_p18_fmt_sprintf_pointer_p_forbidden",
			src:  "package evil\nimport \"fmt\"\nfunc f(x int) string { return fmt.Sprintf(\"%p\", &x) }\n",
		},
		{
			name: "r8_p18_fmt_sprintf_func_forbidden",
			src:  "package evil\nimport \"fmt\"\nfunc g() {}\nfunc f() string { return fmt.Sprintf(\"%v\", g) }\n",
		},
		{
			name: "r8_p18_fmt_sprintf_struct_with_pointer_forbidden",
			src:  "package evil\nimport \"fmt\"\ntype wrap struct { p *int }\nfunc f(x int) string { return fmt.Sprintf(\"%+v\", wrap{p: &x}) }\n",
		},
		{
			name: "r8_p18_fmt_sprintf_chan_forbidden_even_in_p2p",
			src:  "package p2p\nimport \"fmt\"\nfunc f(ch chan int) string { return fmt.Sprintf(\"%v\", ch) }\n",
			ex:   bftConsensusEx(),
		},
		{
			name: "p06_sync_map_forbidden",
			src:  "package evil\nimport \"sync\"\nfunc f() { var m sync.Map; m.Store(\"k\", 1) }\n",
		},
		{
			name: "p06_sync_waitgroup_forbidden",
			src:  "package evil\nimport \"sync\"\nfunc f() { var wg sync.WaitGroup; wg.Wait() }\n",
		},
		{
			name: "p06_go_stmt_forbidden",
			src:  "package evil\nfunc f() { go func() {}() }\n",
		},
		{
			name: "p06_crypto_rand_forbidden",
			src:  "package crypto\nimport \"crypto/rand\"\nfunc f() { var b [4]byte; _, _ = rand.Read(b[:]) }\n",
		},
		{
			name: "p06_json_interface_decode_any_forbidden",
			src:  "package evil\nimport (\n\t\"bytes\"\n\t\"encoding/json\"\n)\ntype anyDec interface { Decode(any) error }\nfunc f(b []byte) error {\n\tvar d anyDec = json.NewDecoder(bytes.NewReader(b))\n\tvar v any\n\treturn d.Decode(&v)\n}\n",
		},
		{
			name: "p06_direct_map_range_even_with_sort_forbidden",
			src:  "package evil\nimport \"sort\"\nfunc f(m map[string]int) []string {\n\tvar keys []string\n\tfor k := range m {\n\t\tkeys = append(keys, k)\n\t}\n\tsort.Strings(keys)\n\treturn keys\n}\n",
		},
		{
			name: "p06_bft_time_wrong_receiver_spoof_rejected",
			src:  "package p2p\nimport \"time\"\ntype EvilPeer struct{}\nfunc (e *EvilPeer) isProposalTimestampTimely(ts int64) bool { return ts <= time.Now().Unix() }\n",
			ex:   bftConsensusEx(),
		},
		{
			name: "p06_bft_time_bare_func_spoof_rejected",
			src:  "package p2p\nimport \"time\"\nfunc isProposalTimestampTimely(ts int64) bool { return ts <= time.Now().Unix() }\n",
			ex:   bftConsensusEx(),
		},
		{
			name: "p06_bft_time_in_non_exempt_func_rejected",
			src:  "package p2p\nimport \"time\"\ntype PeerNode struct{}\nfunc (p *PeerNode) advanceBFTStateLocked() int64 { return time.Now().Unix() }\n",
			ex:   bftConsensusEx(),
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

	// Audit Bypass #1 & #3: nested package with forbidden import + arm64 .s assembly.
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

	// Audit Bypass #8: renamed mutator cannot bypass compiler-enforced Invariant #5.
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

	// Clean pure-integer consensus code (allowlisted imports, sync.Mutex,
	// typed json.Unmarshal, crypto.SortedKeys) MUST pass with zero violations!
	cleanSrc := `package ok

import (
	"encoding/json"
	"fmt"
	"math/bits"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

type cfg struct {
	Count int ` + "`json:\"count\"`" + `
}

var unexportedMu sync.Mutex

func f(raw []byte, m map[string]uint64) (string, error) {
	unexportedMu.Lock()
	defer unexportedMu.Unlock()
	var c cfg
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", fmt.Errorf("bad cfg: %w", err)
	}
	var acc uint64
	for _, k := range ncrypto.SortedKeys(m) {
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

	// Clean time call inside an exact package+receiver+funcName allowlisted method of p2p/bft_consensus.go MUST pass!
	cleanBFTTime := `package p2p
import "time"
type PeerNode struct{}
func (p *PeerNode) isProposalTimestampTimely(ts int64) bool { return ts <= time.Now().Unix()+5 }
`
	if v, err := inspectSingleSourceForTest("bft_consensus.go", cleanBFTTime, bftConsensusEx()); err != nil || len(v) != 0 {
		t.Fatalf("allowlisted p2p.(*PeerNode).isProposalTimestampTimely was falsely flagged: err=%v v=%v", err, v)
	}

	// P0 #6: Transitive same-package helper called by bft_*.go with forbidden float64/time.Now MUST be caught!
	p2pTmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(p2pTmp, "bft_entry.go"),
		[]byte("package p2p\nfunc entry() int64 { return sneakyHelper() }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p2pTmp, "sibling_helper.go"),
		[]byte("package p2p\nimport \"time\"\nfunc sneakyHelper() int64 { var f float64 = 1.5; return time.Now().Unix() + int64(f) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, helpersCount, _, helperViolations, err := inspectPackageDir(
		p2pTmp,
		func(base string) bool { return strings.HasPrefix(base, "bft_") },
		nil,
		&fileExemption{isP2P: true},
		true,
	)
	if err != nil {
		t.Fatalf("inspectPackageDir p2p helper check failed: %v", err)
	}
	if helpersCount != 1 || len(helperViolations) == 0 {
		t.Fatalf("expected reachable p2p helper scan to catch float64/time.Now in sibling_helper.go, helpers=%d violations=%v",
			helpersCount, helperViolations)
	}

	// Round-5 #8 adversarial bypasses:
	// 1. Legacy // +build directive in consensus package MUST be rejected.
	if v, err := inspectSingleSourceForTest("legacy_build.go", "// +build linux\n\npackage evil\nfunc f() int { return 1 }\n", nil); err != nil || len(v) == 0 {
		t.Fatalf("expected legacy // +build directive to be rejected, err=%v v=%v", err, v)
	}
	// 2. GOOS/GOARCH filename suffix in consensus package MUST be rejected.
	suffixTmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(suffixTmp, "clock_linux.go"), []byte("package evil\nfunc f() int { return 1 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, sv, err := inspectPackageDir(suffixTmp, nil, nil, nil, false); err != nil || len(sv) == 0 {
		t.Fatalf("expected GOOS filename suffix clock_linux.go to be rejected, err=%v v=%v", err, sv)
	}
	// 3. Unexported function-typed package-level var MUST be rejected.
	if v, err := inspectSingleSourceForTest("unexp_fn_var.go", "package evil\nvar hook func() int64\nfunc SetHook(f func() int64) { hook = f }\n", nil); err != nil || len(v) == 0 {
		t.Fatalf("expected unexported func-typed package var to be rejected, err=%v v=%v", err, v)
	}
	// 4. Generic type parameter constrained to map MUST be rejected in range.
	if v, err := inspectSingleSourceForTest("gen_map_range.go", "package evil\nfunc sum[M ~map[string]int](m M) int { s := 0; for _, v := range m { s += v }; return s }\n", nil); err != nil || len(v) == 0 {
		t.Fatalf("expected generic map-constrained range to be rejected, err=%v v=%v", err, v)
	}
	// 5. p2p helper invoked via function value MUST be caught in reachable call graph.
	fnValTmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(fnValTmp, "bft_fnval.go"),
		[]byte("package p2p\nfunc entry() int64 { fn := hiddenHelper; return fn() }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fnValTmp, "hidden_helper.go"),
		[]byte("package p2p\nfunc hiddenHelper() int64 { var f float64 = 2.5; return int64(f) }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, hc, _, fv, err := inspectPackageDir(fnValTmp, func(base string) bool { return strings.HasPrefix(base, "bft_") }, nil, &fileExemption{isP2P: true}, true); err != nil || hc != 1 || len(fv) == 0 {
		t.Fatalf("expected p2p function-value helper call to be caught, err=%v helpers=%d v=%v", err, hc, fv)
	}
	// 6. Non-allowlisted time.* (e.g. time.Unix / time.Date) in bft_consensus.go MUST be rejected.
	if v, err := inspectSingleSourceForTest("bft_consensus.go", "package p2p\nimport \"time\"\ntype PeerNode struct{}\nfunc (p *PeerNode) nonAllowlisted() int64 { return time.Unix(1, 0).Unix() }\n", bftConsensusEx()); err != nil || len(v) == 0 {
		t.Fatalf("expected non-allowlisted time.Unix in bft_consensus.go to be rejected, err=%v v=%v", err, v)
	}
	// 7. sync.WaitGroup outside allowlisted startBFTVoteGossipLoop in p2p MUST be rejected.
	if v, err := inspectSingleSourceForTest("bft_consensus.go", "package p2p\nimport \"sync\"\ntype PeerNode struct{}\nfunc (p *PeerNode) sneakWG() { var wg sync.WaitGroup; wg.Wait() }\n", bftConsensusEx()); err != nil || len(v) == 0 {
		t.Fatalf("expected sync.WaitGroup outside startBFTVoteGossipLoop in p2p to be rejected, err=%v v=%v", err, v)
	}

	// Round-9 P1 #5 adversarial bypasses:
	r9Cases := []struct {
		name string
		src  string
		ex   *fileExemption
	}{
		{
			name: "r9_fmt_any_interface_hides_pointer",
			src:  "package evil\nimport \"fmt\"\nfunc f() string { x := 42; var v any = &x; return fmt.Sprintf(\"%v\", v) }\n",
		},
		{
			name: "r9_fmt_custom_interface_forbidden",
			src:  "package evil\nimport \"fmt\"\ntype tagger interface { Tag() int }\nfunc f(t tagger) string { return fmt.Sprintf(\"%v\", t) }\n",
		},
		{
			name: "r9_fmt_slice_any_variadic_spread_forbidden",
			src:  "package evil\nimport \"fmt\"\nfunc f() string { x := 7; args := []any{&x}; return fmt.Sprintf(\"%v\", args...) }\n",
		},
		{
			name: "r9_fmt_sprintf_func_value_escape_forbidden",
			src:  "package evil\nimport \"fmt\"\nfunc f() string { x := 7; fn := fmt.Sprintf; return fn(\"%v\", &x) }\n",
		},
		{
			name: "r9_fmt_dynamic_format_string_forbidden",
			src:  "package evil\nimport \"fmt\"\nfunc f(verb string) string { x := 7; return fmt.Sprintf(verb, x) }\n",
		},
		{
			name: "r9_fmt_go_syntax_sharp_v_forbidden",
			src:  "package evil\nimport \"fmt\"\nfunc f(err error) string { return fmt.Sprintf(\"%#v\", err) }\n",
		},
		{
			name: "r9_p2p_non_allowlisted_select_rejected",
			src:  "package p2p\ntype PeerNode struct{ closed chan struct{} }\nfunc (p *PeerNode) sneakSelect() { select { case <-p.closed: default: } }\n",
			ex:   bftConsensusEx(),
		},
		{
			name: "r9_p2p_non_allowlisted_chan_rejected",
			src:  "package p2p\ntype PeerNode struct{}\nfunc (p *PeerNode) sneakChan() { ch := make(chan int, 1); ch <- 1; <-ch }\n",
			ex:   bftConsensusEx(),
		},
	}
	for _, tc := range r9Cases {
		violations, err := inspectSingleSourceForTest(tc.name+".go", tc.src, tc.ex)
		if err != nil {
			t.Fatalf("Round-9 case %s error: %v", tc.name, err)
		}
		if len(violations) == 0 {
			t.Fatalf("Round-9 adversarial case %s was NOT rejected by consensus invariant gate!", tc.name)
		}
	}
}

// allowedStatusTableValues defines the ONLY 4 canonical status labels permitted
// in docs/ARCHITECTURE-DIRECTION.md §5 (AGENTS.md §4, both English and Chinese).
var allowedStatusTableValues = map[string]bool{
	"implemented+tested": true,
	"partial":            true,
	"stub":               true,
	"design-only":        true,
	"已实现+有测试":            true,
	"部分":                 true,
	"桩":                  true,
	"仅设计":                true,
}

func validateStatusTableMarkdown(md string) (int, []string) {
	lines := strings.Split(md, "\n")
	inSec5 := false
	inTable := false
	rows := 0
	var violations []string
	for idx, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "## 5.") {
			inSec5 = true
			continue
		}
		if inSec5 && strings.HasPrefix(line, "## ") {
			break
		}
		if !inSec5 {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			if inTable && line == "---" {
				break
			}
			continue
		}
		cols := strings.Split(strings.Trim(line, "|"), "|")
		if len(cols) < 3 {
			continue
		}
		c0 := strings.TrimSpace(cols[0])
		c1 := strings.TrimSpace(cols[1])
		if c0 == "能力" || strings.HasPrefix(c0, "---") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		rows++
		if !allowedStatusTableValues[c1] {
			violations = append(violations, fmt.Sprintf("line %d (%s): illegal status %q (allowed: implemented+tested/已实现+有测试, partial/部分, stub/桩, design-only/仅设计)", idx+1, c0, c1))
		}
	}
	return rows, violations
}

// TestStatusTableAllowedValues enforces AGENTS.md §4 in CI: every row of
// docs/ARCHITECTURE-DIRECTION.md §5 MUST use strictly one of the 4 canonical
// status values (English or Chinese), rejecting ad-hoc labels like "已实现",
// "未实现", "驳回待修", or "桩（规范已出）".
func TestStatusTableAllowedValues(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "ARCHITECTURE-DIRECTION.md"))
	if err != nil {
		t.Fatalf("read docs/ARCHITECTURE-DIRECTION.md: %v", err)
	}
	rows, violations := validateStatusTableMarkdown(string(raw))
	if rows < 15 {
		t.Fatalf("expected >= 15 rows in docs/ARCHITECTURE-DIRECTION.md §5 status table, parsed %d", rows)
	}
	for _, v := range violations {
		t.Errorf("STATUS TABLE VIOLATION: %s", v)
	}

	// Adversarial self-test: ensure illegal non-4-value statuses are rejected!
	illegalDoc := `## 5. 实现状态表
| 能力 | 状态 | 证据 / 备注 |
|---|---|---|
| A | 已实现 | missing tests |
| B | 未实现 | should be design-only |
| C | 驳回待修 | qualifier belongs in evidence |
| D | 桩（规范已出） | qualifier belongs in evidence |
| E | implemented | missing +tested |
`
	badRows, badViolations := validateStatusTableMarkdown(illegalDoc)
	if badRows != 5 || len(badViolations) != 5 {
		t.Fatalf("adversarial status-table check expected 5/5 rejections, got rows=%d violations=%v", badRows, badViolations)
	}
}

func parseP2PCurrentProtocolVersion(repoRoot string) (uint64, error) {
	wirePath := filepath.Join(repoRoot, "p2p", "wire.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, wirePath, nil, 0)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", wirePath, err)
	}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if name.Name != "CurrentProtocolVersion" || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.INT {
					return 0, fmt.Errorf("p2p/wire.go CurrentProtocolVersion is not an integer literal")
				}
				v, err := strconv.ParseUint(lit.Value, 10, 64)
				if err != nil {
					return 0, fmt.Errorf("parse CurrentProtocolVersion=%q: %w", lit.Value, err)
				}
				return v, nil
			}
		}
	}
	return 0, fmt.Errorf("CurrentProtocolVersion constant not found in %s", wirePath)
}

func collectAllRepoTestNames(repoRoot string) (map[string]bool, error) {
	defined := make(map[string]bool)
	fset := token.NewFileSet()
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name != "." && (strings.HasPrefix(name, ".") || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", path, perr)
		}
		for _, decl := range file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Name == nil {
				continue
			}
			if strings.HasPrefix(fd.Name.Name, "Test") {
				defined[fd.Name.Name] = true
			}
		}
		return nil
	})
	return defined, err
}

func extractDirectionSection5(md string) (string, error) {
	start := strings.Index(md, "## 5.")
	if start < 0 {
		return "", fmt.Errorf("section '## 5.' not found in docs/ARCHITECTURE-DIRECTION.md")
	}
	rest := md[start:]
	if end := strings.Index(rest, "\n## 6."); end >= 0 {
		return rest[:end], nil
	}
	return rest, nil
}

var (
	reEvidenceTestName = regexp.MustCompile(`\bTest[A-Za-z0-9_]+\b`)
	reEvidenceShortSHA = regexp.MustCompile("`([0-9a-f]{7})`")
	reEvidenceWireVer  = regexp.MustCompile("Wire\\s+`?v(\\d+)`?")
	reCurrentWireVer   = regexp.MustCompile("当前\\s+Wire\\s+`?v(\\d+)`?")
)

func validateEvidenceDocFreshness(
	repoRoot, label, text string,
	curWire uint64,
	definedTests map[string]bool,
	shaCache map[string]bool,
	strictAllWire bool,
	allowedHistoricalTests map[string]bool,
	allowedUnmergedSHAs map[string]bool,
) []string {
	var violations []string

	// (a) Every Test* symbol referenced MUST exist in *_test.go across the repo.
	seenTests := make(map[string]bool)
	for _, name := range reEvidenceTestName.FindAllString(text, -1) {
		if seenTests[name] {
			continue
		}
		seenTests[name] = true
		if !definedTests[name] && !allowedHistoricalTests[name] {
			violations = append(violations, fmt.Sprintf("%s: referenced test %q does not exist in any *_test.go", label, name))
		}
	}

	// (b) Every backticked 7-hex commit SHA MUST be an ancestor of HEAD.
	seenSHAs := make(map[string]bool)
	for _, m := range reEvidenceShortSHA.FindAllStringSubmatch(text, -1) {
		sha := m[1]
		if seenSHAs[sha] || allowedUnmergedSHAs[sha] {
			continue
		}
		seenSHAs[sha] = true
		ok, cached := shaCache[sha]
		if !cached {
			cmd := exec.Command("git", "-C", repoRoot, "merge-base", "--is-ancestor", sha, "HEAD")
			ok = cmd.Run() == nil
			shaCache[sha] = ok
		}
		if !ok {
			violations = append(violations, fmt.Sprintf("%s: referenced commit %q is not an ancestor of HEAD", label, sha))
		}
	}

	// (c) Wire vN version references MUST match p2p.CurrentProtocolVersion.
	if strictAllWire {
		matches := reEvidenceWireVer.FindAllStringSubmatch(text, -1)
		if len(matches) == 0 {
			violations = append(violations, fmt.Sprintf("%s: missing explicit 'Wire v%d' declaration", label, curWire))
		}
		for _, m := range matches {
			got, _ := strconv.ParseUint(m[1], 10, 64)
			if got != curWire {
				violations = append(violations, fmt.Sprintf("%s: stale %q (p2p.CurrentProtocolVersion = %d)", label, m[0], curWire))
			}
		}
	} else {
		matches := reCurrentWireVer.FindAllStringSubmatch(text, -1)
		if len(matches) == 0 {
			violations = append(violations, fmt.Sprintf("%s: missing explicit '当前 Wire v%d' declaration in §5", label, curWire))
		}
		for _, m := range matches {
			got, _ := strconv.ParseUint(m[1], 10, 64)
			if got != curWire {
				violations = append(violations, fmt.Sprintf("%s: stale %q (p2p.CurrentProtocolVersion = %d)", label, m[0], curWire))
			}
		}
	}

	return violations
}

// TestStatusTableEvidenceFreshness prevents silent staleness in
// docs/status/consensus-evidence.md and docs/ARCHITECTURE-DIRECTION.md §5:
//
//	(a) every referenced Test* identifier exists in a *_test.go file;
//	(b) every backticked 7-hex commit SHA is an ancestor of HEAD;
//	(c) active Wire vN declarations match p2p.CurrentProtocolVersion.
func TestStatusTableEvidenceFreshness(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if out, err := exec.Command("git", "-C", repoRoot, "rev-parse", "--is-shallow-repository").Output(); err == nil {
		if strings.TrimSpace(string(out)) == "true" {
			t.Fatalf("git repository is shallow; full commit history (fetch-depth: 0) is required to verify evidence commit ancestry")
		}
	}

	curWire, err := parseP2PCurrentProtocolVersion(repoRoot)
	if err != nil {
		t.Fatalf("parse p2p.CurrentProtocolVersion: %v", err)
	}
	definedTests, err := collectAllRepoTestNames(repoRoot)
	if err != nil {
		t.Fatalf("collect repo test names: %v", err)
	}
	if len(definedTests) < 100 {
		t.Fatalf("expected >= 100 repo Test* definitions, found %d", len(definedTests))
	}

	shaCache := make(map[string]bool)

	// 1. docs/status/consensus-evidence.md — ZERO exemptions across (a), (b), (c).
	evRaw, err := os.ReadFile(filepath.Join(repoRoot, "docs", "status", "consensus-evidence.md"))
	if err != nil {
		t.Fatalf("read docs/status/consensus-evidence.md: %v", err)
	}
	for _, v := range validateEvidenceDocFreshness(
		repoRoot,
		"docs/status/consensus-evidence.md",
		string(evRaw),
		curWire,
		definedTests,
		shaCache,
		true,
		nil,
		nil,
	) {
		t.Errorf("EVIDENCE FRESHNESS VIOLATION: %s", v)
	}

	// 2. docs/ARCHITECTURE-DIRECTION.md §5 — allow strictly documented historical
	// architect acceptance quotes (removed test names & explicitly unmerged branch SHA).
	dirRaw, err := os.ReadFile(filepath.Join(repoRoot, "docs", "ARCHITECTURE-DIRECTION.md"))
	if err != nil {
		t.Fatalf("read docs/ARCHITECTURE-DIRECTION.md: %v", err)
	}
	s5, err := extractDirectionSection5(string(dirRaw))
	if err != nil {
		t.Fatalf("extract §5: %v", err)
	}
	historicalS5Tests := map[string]bool{
		"TestP0_1_NoProductionBlocksSnapshotCalls":                true, // explicitly noted as deleted in §5 BFT row
		"TestAuditR5_MerkleIndexNotUniqueWithoutTrustedLeafCount": true, // architect external audit quote in 83cc94d
		"TestP1_11_PEXSimultaneousMutualDialDeduplicatesByPeerID": true, // superseded & removed by PR #37 (291c83e) removing unauthenticated PeerID dedup
	}
	unmergedS5SHAs := map[string]bool{
		"e429eae": true, // explicitly noted as unmerged feature branch in 83cc94d
	}
	for _, v := range validateEvidenceDocFreshness(
		repoRoot,
		"docs/ARCHITECTURE-DIRECTION.md#§5",
		s5,
		curWire,
		definedTests,
		shaCache,
		false,
		historicalS5Tests,
		unmergedS5SHAs,
	) {
		t.Errorf("EVIDENCE FRESHNESS VIOLATION: %s", v)
	}

	// 3. Adversarial self-tests: corrupted test name, non-ancestor SHA, and stale Wire vN MUST fail.
	badEvidence := fmt.Sprintf("Commit `deadbee` on Wire v%d verified by `TestDoesNotExistAnywhereInRepo`.", curWire-1)
	badV := validateEvidenceDocFreshness(repoRoot, "synthetic-bad-evidence", badEvidence, curWire, definedTests, shaCache, true, nil, nil)
	if len(badV) != 3 {
		t.Fatalf("adversarial freshness check expected 3 violations (missing test, non-ancestor SHA, stale Wire vN), got %d: %v", len(badV), badV)
	}
	badDir := fmt.Sprintf("| BFT | 部分 | 当前 Wire v%d |", curWire-1)
	badDirV := validateEvidenceDocFreshness(repoRoot, "synthetic-bad-s5", badDir, curWire, definedTests, shaCache, false, nil, nil)
	if len(badDirV) != 1 {
		t.Fatalf("adversarial §5 Wire version check expected 1 violation, got %d: %v", len(badDirV), badDirV)
	}
}

type glossaryTables struct {
	brandTerms    map[string]string // lower(brand term) -> standard term
	protocolTerms map[string]bool   // lower(term) -> true
}

func parseAndValidateGlossary(md string) (glossaryTables, []string) {
	res := glossaryTables{
		brandTerms:    make(map[string]string),
		protocolTerms: make(map[string]bool),
	}
	var violations []string
	section := ""
	inTable := false
	for idx, raw := range strings.Split(md, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "## ") {
			inTable = false
			low := strings.ToLower(line)
			if strings.Contains(low, "protocol-native") {
				section = "protocol"
			} else if strings.Contains(low, "brand terms") {
				section = "brand"
			} else {
				section = ""
			}
			continue
		}
		if section == "" || !strings.HasPrefix(line, "|") {
			continue
		}
		cols := strings.Split(strings.Trim(line, "|"), "|")
		if len(cols) < 4 {
			violations = append(violations, fmt.Sprintf("glossary line %d: expected >= 4 columns, got %d", idx+1, len(cols)))
			continue
		}
		c0 := strings.TrimSpace(cols[0])
		c1 := strings.TrimSpace(cols[1])
		c2 := strings.TrimSpace(cols[2])
		c3 := strings.TrimSpace(cols[3])
		if c0 == "Brand term" || c0 == "Term" || strings.HasPrefix(c0, "---") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		switch section {
		case "brand":
			if c0 == "" || c1 == "" || c2 == "" {
				violations = append(violations, fmt.Sprintf("glossary line %d (%q): brand row missing term, 中文, or standard term", idx+1, c0))
			}
			if strings.Contains(c0, " / ") || strings.Contains(c2, " / ") {
				violations = append(violations, fmt.Sprintf("glossary line %d (%q -> %q): brand term must map strictly 1:1 (no ' / ' multi-mapping)", idx+1, c0, c2))
			}
			res.brandTerms[strings.ToLower(c0)] = c2
		case "protocol":
			if c0 == "" || c1 == "" || c2 == "" || c3 == "" {
				violations = append(violations, fmt.Sprintf("glossary line %d (%q): protocol row must have Term, 中文, Definition, and Spec/Code Ref", idx+1, c0))
			}
			res.protocolTerms[strings.ToLower(c0)] = true
		}
	}
	return res, violations
}

func isWordBoundary(b byte) bool {
	return !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_')
}

func containsWholeTerm(text, term string) bool {
	if term == "" || len(term) > len(text) {
		return false
	}
	start := 0
	for {
		idx := strings.Index(text[start:], term)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || isWordBoundary(text[abs-1])
		rightPos := abs + len(term)
		rightOK := rightPos == len(text) || isWordBoundary(text[rightPos])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func checkUnregisteredNarrativeTerms(filename, content string, registered map[string]string) []string {
	var violations []string
	// Known narrative brand terms + suspect capitalized brand prefixes that must be registered in GLOSSARY.md.
	tracked := []string{
		"Neuron", "Cortex", "Evolver", "Synapse Pulse",
		"Superintelligence Observatory", "Superintelligence",
		"Arrow of Time", "Studio",
		"HyperCortex", "Synapse Matrix", "Neural Pulse",
	}
	for _, term := range tracked {
		if containsWholeTerm(content, term) {
			if _, ok := registered[strings.ToLower(term)]; !ok {
				violations = append(violations, fmt.Sprintf("%s: unregistered narrative brand term %q (must be registered 1:1 in docs/GLOSSARY.md)", filename, term))
			}
		}
	}
	return violations
}

// TestGlossaryAndTerminologyDiscipline enforces AGENTS.md §6 and docs/GLOSSARY.md
// review requirements in CI:
//  1. docs/GLOSSARY.md brand terms map strictly 1:1 with 中文 + standard term,
//     and protocol-native concepts include 中文 + Spec/Code references.
//  2. Zero brand terms (Neuron, Cortex, Evolver, Superintelligence) appear in
//     non-test Go source files across all Go packages or in spec/*.md.
//  3. Narrative brand terms appearing in README.md and site/ are registered in
//     docs/GLOSSARY.md.
func TestGlossaryAndTerminologyDiscipline(t *testing.T) {
	glossaryBytes, err := os.ReadFile(filepath.Join("..", "docs", "GLOSSARY.md"))
	if err != nil {
		t.Fatalf("read docs/GLOSSARY.md: %v", err)
	}
	tables, gViolations := parseAndValidateGlossary(string(glossaryBytes))
	for _, v := range gViolations {
		t.Errorf("GLOSSARY STRUCTURE VIOLATION: %s", v)
	}
	if len(tables.brandTerms) < 7 {
		t.Fatalf("expected >= 7 brand terms in docs/GLOSSARY.md, got %d", len(tables.brandTerms))
	}
	if len(tables.protocolTerms) < 20 {
		t.Fatalf("expected >= 20 protocol-native concepts in docs/GLOSSARY.md, got %d", len(tables.protocolTerms))
	}

	// 2. Scan all non-test Go files across all packages for disallowed brand terms.
	goDirs := []string{"ledger", "protocol", "evalvm", "crypto", "storage", "p2p", "miner", "node", "cmd"}
	coreNoSynapse := map[string]bool{
		"ledger": true, "protocol": true, "evalvm": true, "crypto": true,
		"storage": true, "p2p": true, "miner": true,
	}
	forbiddenGoTerms := []string{"Neuron", "Cortex", "Evolver", "Superintelligence"}
	for _, dir := range goDirs {
		root := filepath.Join("..", dir)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			src := string(raw)
			for _, term := range forbiddenGoTerms {
				if containsWholeTerm(src, term) {
					t.Errorf("TERMINOLOGY VIOLATION in %s: brand term %q forbidden in Go source (AGENTS.md §6)", path, term)
				}
			}
			if coreNoSynapse[dir] && containsWholeTerm(src, "Synapse") {
				t.Errorf("TERMINOLOGY VIOLATION in %s: brand term \"Synapse\" forbidden in core package %s/ (AGENTS.md §6)", path, dir)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	// 3. Scan README.md and site/ narrative files to verify every used brand term is registered.
	narrativeFiles := []string{
		filepath.Join("..", "README.md"),
		filepath.Join("..", "site", "index.html"),
		filepath.Join("..", "site", "explorer.html"),
		filepath.Join("..", "site", "explorer.js"),
	}
	for _, nf := range narrativeFiles {
		raw, rerr := os.ReadFile(nf)
		if rerr != nil {
			t.Fatalf("read %s: %v", nf, rerr)
		}
		for _, v := range checkUnregisteredNarrativeTerms(nf, string(raw), tables.brandTerms) {
			t.Errorf("NARRATIVE GLOSSARY VIOLATION: %s", v)
		}
	}

	// 4. Adversarial self-tests: verify 1:2 mappings, missing 中文/SPEC, and unregistered terms are rejected!
	badGlossary := `## Brand terms
| Brand term | 中文 | Standard term | Notes |
|---|---|---|---|
| Foo / Bar | 甲 / 乙 | alpha / beta | bad multi-mapping |
## Protocol-native concepts
| Term | 中文 | Definition | Spec / Code Ref |
|---|---|---|---|
| Baz | | missing zh | |
`
	_, badGV := parseAndValidateGlossary(badGlossary)
	if len(badGV) < 2 {
		t.Fatalf("expected adversarial bad glossary to fail >= 2 checks, got %v", badGV)
	}
	if unreg := checkUnregisteredNarrativeTerms("evil.md", "Welcome to HyperCortex and Synapse Matrix!", tables.brandTerms); len(unreg) != 2 {
		t.Fatalf("expected adversarial unregistered narrative check to catch 2 terms, got %v", unreg)
	}
}
