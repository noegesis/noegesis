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
	"encoding/json":   true, // json.Unmarshal/Marshal on concrete typed structs ONLY; NewDecoder/NewEncoder & any/interface{} forbidden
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

// cryptoPkgTransitiveAllowlist adds sync/atomic strictly for package-level
// transitive dep scanning of github.com/noegesis/noegesis/crypto; at file
// granularity, sync/atomic is permitted ONLY inside crypto/hash_metrics.go
// (Round-11 P2 #7).
var cryptoPkgTransitiveAllowlist = map[string]bool{
	"crypto/mldsa": true,
	"sync/atomic":  true,
}

var cryptoFileExemptions = map[string]fileExemption{
	"hash_metrics.go": {
		extraImports: map[string]bool{
			"sync/atomic": true,
		},
		rationale: "Round-11 P2 #7 lock-free atomic.Uint64 diagnostic counters for DomainHash/Verify work guards",
	},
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

func getImporterForPlatform(fset *token.FileSet, goos, goarch string) (types.Importer, error) {
	if goos == "" {
		return getSharedImporter(fset)
	}
	if goarch == "" {
		goarch = "amd64"
	}
	platKey := goos + "/" + goarch
	goosImportersMu.Lock()
	impMap, ok := goosImporters[platKey]
	goosImportersMu.Unlock()
	if !ok {
		exports := make(map[string]string)
		targets := []string{
			"github.com/noegesis/noegesis/p2p",
		}
		args := append([]string{"list", "-e", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}"}, targets...)
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list -export (%s) failed: %w", platKey, err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), "\t", 2)
			if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
				exports[parts[0]] = parts[1]
			}
		}
		impMap = &exportMapImporter{exports: exports}
		goosImportersMu.Lock()
		goosImporters[platKey] = impMap
		goosImportersMu.Unlock()
	}
	lookup := func(path string) (io.ReadCloser, error) {
		impMap.mu.Lock()
		expPath, ok := impMap.exports[path]
		impMap.mu.Unlock()
		if !ok || expPath == "" {
			cmd := exec.Command("go", "list", "-e", "-export", "-f", "{{.Export}}", path)
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("resolve export for %q (%s): %w", path, platKey, err)
			}
			expPath = strings.TrimSpace(string(out))
			if expPath == "" {
				return nil, fmt.Errorf("no export file for package %q (%s)", path, platKey)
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
			"runtime", "sync", "sync/atomic",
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

func formatStringVerbsByArg(s string) (map[int][]byte, bool) {
	verbs := make(map[int][]byte)
	argIdx := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		i++
		if i >= len(s) {
			return nil, false
		}
		if s[i] == '%' {
			continue
		}
		// Parse flags, optional [n], width (* or digits), precision (.* or .digits), optional [n], verb.
		for i < len(s) {
			c := s[i]
			if c == '+' || c == '-' || c == '#' || c == ' ' || c == '0' {
				i++
				continue
			}
			break
		}
		parseIndex := func() (int, bool) {
			if i >= len(s) || s[i] != '[' {
				return -1, false
			}
			j := i + 1
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j == i+1 || j >= len(s) || s[j] != ']' {
				return -1, false
			}
			n, err := strconv.Atoi(s[i+1 : j])
			if err != nil || n <= 0 {
				return -1, false
			}
			i = j + 1
			return n - 1, true
		}
		explicitIdx := -1
		if idx, ok := parseIndex(); ok {
			explicitIdx = idx
		}
		if i < len(s) && s[i] == '*' {
			if explicitIdx >= 0 {
				argIdx = explicitIdx + 1
				explicitIdx = -1
			} else {
				argIdx++
			}
			i++
		} else {
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
		}
		if i < len(s) && s[i] == '.' {
			i++
			if idx, ok := parseIndex(); ok {
				explicitIdx = idx
			}
			if i < len(s) && s[i] == '*' {
				if explicitIdx >= 0 {
					argIdx = explicitIdx + 1
					explicitIdx = -1
				} else {
					argIdx++
				}
				i++
			} else {
				for i < len(s) && s[i] >= '0' && s[i] <= '9' {
					i++
				}
			}
		}
		if idx, ok := parseIndex(); ok {
			explicitIdx = idx
		}
		if i >= len(s) {
			return nil, false
		}
		verb := s[i]
		target := argIdx
		if explicitIdx >= 0 {
			target = explicitIdx
		}
		verbs[target] = append(verbs[target], verb)
		argIdx = target + 1
	}
	return verbs, true
}

func isSafeStringerVerb(v byte, allowWrap bool) bool {
	switch v {
	case 'v', 's', 'q', 'x', 'X':
		return true
	case 'w':
		return allowWrap
	}
	return false
}

func implementsError(t types.Type) bool {
	if t == nil {
		return false
	}
	ms := types.NewMethodSet(t)
	for i := 0; i < ms.Len(); i++ {
		fn, ok := ms.At(i).Obj().(*types.Func)
		if !ok || fn.Name() != "Error" {
			continue
		}
		sig, ok := fn.Type().(*types.Signature)
		if ok && sig.Params().Len() == 0 && sig.Results().Len() == 1 {
			if b, ok := sig.Results().At(0).Type().(*types.Basic); ok && b.Kind() == types.String {
				return true
			}
		}
	}
	return false
}

func formatStringForbiddenVerb(s string, fmtName string) (string, bool) {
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
				if c == 'w' && fmtName != "Errorf" {
					return "%w", true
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

// isByteType reports whether t's underlying type is uint8/byte.
func isByteType(t types.Type) bool {
	if t == nil {
		return false
	}
	if a, ok := t.(*types.Alias); ok {
		t = types.Unalias(a)
	}
	if b, ok := t.Underlying().(*types.Basic); ok {
		return b.Kind() == types.Uint8
	}
	return false
}

func isForbiddenSyncFmtPkg(pkgPath string) bool {
	return pkgPath == "sync" || pkgPath == "sync/atomic" || pkgPath == "internal/sync"
}

// typeFmtWhitelistViolation enforces the Round-11 P2 #7 deny-by-default fmt
// argument whitelist: after recursive unwrapping, ONLY basic integer, bool,
// string, []byte, and fixed-size byte array ([N]byte) types are allowed.
// Unexported fields, structs, maps, interfaces, pointers, chans, funcs,
// TypeParams, and non-byte slices/arrays are denied by default.
func typeFmtWhitelistViolation(t types.Type, seen map[types.Type]bool) (string, bool) {
	if t == nil {
		return "forbidden fmt formatting of nil/unknown type", true
	}
	if seen[t] {
		return fmt.Sprintf("forbidden recursive fmt type %q", t.String()), true
	}
	seen[t] = true
	defer delete(seen, t)
	switch ty := t.(type) {
	case *types.Alias:
		return typeFmtWhitelistViolation(types.Unalias(ty), seen)
	case *types.Basic:
		info := ty.Info()
		if (info&types.IsInteger) != 0 || (info&types.IsBoolean) != 0 || (info&types.IsString) != 0 {
			return "", false
		}
		return fmt.Sprintf("forbidden fmt formatting of non-integer/bool/string basic type %q", ty.String()), true
	case *types.Slice:
		if isByteType(ty.Elem()) {
			return "", false
		}
		return fmt.Sprintf("forbidden fmt formatting of non-byte slice type %q (only []byte allowed)", ty.String()), true
	case *types.Array:
		if isByteType(ty.Elem()) {
			return "", false
		}
		return fmt.Sprintf("forbidden fmt formatting of non-byte array type %q (only [N]byte allowed)", ty.String()), true
	case *types.Named:
		if obj := ty.Obj(); obj != nil && obj.Pkg() != nil {
			if p := obj.Pkg().Path(); isForbiddenSyncFmtPkg(p) {
				return fmt.Sprintf("forbidden fmt formatting of %s type %q (prints scheduling-dependent lock/atomic state, Round-12 P2 #6)", p, ty.String()), true
			}
		}
		return typeFmtWhitelistViolation(ty.Underlying(), seen)
	case *types.Struct:
		// Recursively allow composite structs ONLY if EVERY field (exported or
		// unexported, with zero error/Stringer method exemptions at nested depth)
		// unwraps strictly to whitelisted primitive types (int/bool/string/[]byte/[N]byte)
		// AND does not originate from sync / sync/atomic / internal/sync (catches
		// custom types derived from sync types, e.g. `type MyMu sync.Mutex`, by
		// underlying field package origin without relying on stdlib internal noCopy,
		// Round-13 P2 #6).
		for i := 0; i < ty.NumFields(); i++ {
			f := ty.Field(i)
			if f.Pkg() != nil && isForbiddenSyncFmtPkg(f.Pkg().Path()) {
				return fmt.Sprintf("forbidden fmt formatting of type derived from %s (underlying field %q originates in %s, Round-13 P2 #6)", f.Pkg().Path(), f.Name(), f.Pkg().Path()), true
			}
			if r, bad := typeFmtWhitelistViolation(f.Type(), seen); bad {
				return fmt.Sprintf("struct field %q: %s", f.Name(), r), true
			}
		}
		return "", false
	case *types.TypeParam:
		return fmt.Sprintf("forbidden fmt formatting of generic type parameter %q (Round-11 P2 #7)", ty.String()), true
	case *types.Pointer:
		return fmt.Sprintf("forbidden fmt formatting of pointer type %q (prints non-deterministic memory address)", ty.String()), true
	case *types.Chan:
		return fmt.Sprintf("forbidden fmt formatting of chan type %q (prints non-deterministic memory address)", ty.String()), true
	case *types.Signature:
		return fmt.Sprintf("forbidden fmt formatting of func type %q (prints non-deterministic code pointer)", ty.String()), true
	case *types.Interface:
		return fmt.Sprintf("forbidden fmt formatting of interface type %q (not top-level error/Stringer with allowed verb)", ty.String()), true
	default:
		return fmt.Sprintf("forbidden fmt formatting of composite/non-primitive type %q (Round-11 P2 #7 whitelist: only integer/bool/string/[]byte/[N]byte or top-level error/Stringer allowed)", t.String()), true
	}
}

// checkFmtArgWhitelist enforces Round-11 P2 #7:
//  1. Generic TypeParam, Pointer, Chan, and Signature are ALWAYS rejected.
//  2. Top-level error / fmt.Stringer is allowed ONLY when:
//     - no format string (Sprint/Sprintln/Append/Appendln, implicit %v), OR
//     - every format verb targeting this arg is in {v, s, q, x, X}, or 'w'
//     strictly when fmtName == "Errorf" and argType implements error.
//     (Nested/unexported fields never inherit this exemption.)
//  3. All other arguments must satisfy typeFmtWhitelistViolation (integers,
//     bool, string, []byte, [N]byte only).
func checkFmtArgWhitelist(fmtName string, hasFmtStr bool, verbs []byte, verbsOK bool, argType types.Type) (string, bool) {
	if argType == nil {
		return "unknown argument type", true
	}
	unaliased := argType
	if a, ok := unaliased.(*types.Alias); ok {
		unaliased = types.Unalias(a)
	}
	switch unaliased.(type) {
	case *types.TypeParam, *types.Pointer, *types.Chan, *types.Signature:
		return typeFmtWhitelistViolation(unaliased, map[types.Type]bool{})
	}
	if implementsErrorOrStringer(unaliased) {
		if !hasFmtStr {
			return "", false
		}
		if !verbsOK || len(verbs) == 0 {
			return fmt.Sprintf("cannot statically verify verb for top-level error/Stringer %q", argType.String()), true
		}
		allowWrap := fmtName == "Errorf" && implementsError(unaliased)
		for _, v := range verbs {
			if !isSafeStringerVerb(v, allowWrap) {
				return fmt.Sprintf("forbidden verb %%%c on top-level error/Stringer %q (only %%v/%%s/%%q/%%x/%%X allowed, plus %%w in fmt.Errorf only)", v, argType.String()), true
			}
		}
		return "", false
	}
	return typeFmtWhitelistViolation(unaliased, map[types.Type]bool{})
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

func isJSONMarshalObj(obj types.Object) bool {
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "encoding/json" {
		return false
	}
	return obj.Name() == "Marshal" || obj.Name() == "MarshalIndent"
}

func isStringOrErrorMethod(fn *ast.FuncDecl, info *types.Info) bool {
	if fn == nil || fn.Recv == nil || fn.Name == nil {
		return false
	}
	if fn.Name.Name != "String" && fn.Name.Name != "Error" {
		return false
	}
	obj, ok := info.Defs[fn.Name].(*types.Func)
	if !ok || obj == nil {
		return false
	}
	sig, ok := obj.Type().(*types.Signature)
	if !ok || sig == nil || sig.Params().Len() != 0 || sig.Results().Len() != 1 {
		return false
	}
	resBasic, ok := sig.Results().At(0).Type().(*types.Basic)
	return ok && resBasic.Kind() == types.String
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

	var walkNode func(n ast.Node, curFuncKey string, inStringOrError bool)
	walkNode = func(n ast.Node, curFuncKey string, inStringOrError bool) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.FuncDecl:
			nextKey := formatFuncKey(pkgName, node)
			nextInStrErr := isStringOrErrorMethod(node, info)
			if node.Type != nil {
				walkNode(node.Type, nextKey, nextInStrErr)
			}
			if node.Body != nil {
				walkNode(node.Body, nextKey, nextInStrErr)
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
						// P0 #6 / Round-12 P2 #6: Forbid json.NewDecoder / NewEncoder (prevents interface-wrapped Decode/Encode(any) bypasses).
						if name == "NewDecoder" || name == "Decoder" || name == "NewEncoder" || name == "Encoder" {
							addViolation(node.Pos(), fmt.Sprintf("forbidden encoding/json.%s (P0 #6: use json.Unmarshal/Marshal directly with concrete typed struct)", name))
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
			if b, isBuiltin := obj.(*types.Builtin); isBuiltin && b.Name() == "panic" {
				// Round-12 P2 #6: fmt's catchPanic formats panic values from String()/Error()
				// (and any helper they call) using %v, which leaks pointer addresses /
				// scheduling state for non-whitelisted types. Require every panic() argument
				// in consensus packages to satisfy strict typeFmtWhitelistViolation
				// (primitives/[]byte/[N]byte/primitive-only structs; no pointers/interfaces/sync.*).
				if len(node.Args) >= 1 {
					argType := info.TypeOf(node.Args[0])
					if reason, bad := typeFmtWhitelistViolation(argType, map[types.Type]bool{}); bad {
						if inStringOrError {
							addViolation(node.Args[0].Pos(), fmt.Sprintf("panic inside String/Error method %q: %s (Round-12 P2 #6)", curFuncKey, reason))
						} else {
							addViolation(node.Args[0].Pos(), fmt.Sprintf("panic: %s (Round-12 P2 #6)", reason))
						}
					}
				}
			}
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
				var fmtStr string
				hasFmtStr := false
				if fmtStrIdx >= 0 && fmtStrIdx < len(node.Args) {
					tv, ok := info.Types[node.Args[fmtStrIdx]]
					if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
						addViolation(node.Args[fmtStrIdx].Pos(), fmt.Sprintf("forbidden non-constant format string in fmt.%s (Round-9 P1 #5)", fmtName))
					} else {
						fmtStr = constant.StringVal(tv.Value)
						hasFmtStr = true
						if badVerb, bad := formatStringForbiddenVerb(fmtStr, fmtName); bad {
							addViolation(node.Args[fmtStrIdx].Pos(), fmt.Sprintf("forbidden %s format verb in fmt.%s (Round-11 P2 #7)", badVerb, fmtName))
						}
					}
				}
				if valArgStart >= 0 {
					var argVerbs map[int][]byte
					verbsOK := false
					if hasFmtStr {
						argVerbs, verbsOK = formatStringVerbsByArg(fmtStr)
					}
					for idx, arg := range node.Args[valArgStart:] {
						if argType := info.TypeOf(arg); argType != nil {
							if reason, bad := checkFmtArgWhitelist(fmtName, hasFmtStr, argVerbs[idx], verbsOK, argType); bad {
								addViolation(arg.Pos(), fmt.Sprintf("fmt.%s: %s (Round-11 P2 #7)", fmtName, reason))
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
			} else if isJSONMarshalObj(obj) {
				if len(node.Args) >= 1 {
					argType := info.TypeOf(node.Args[0])
					if containsEmptyInterface(argType, map[types.Type]bool{}) {
						addViolation(node.Pos(), fmt.Sprintf("forbidden encoding/json.%s on empty interface type %v (Round-12 P2 #6: use concrete typed struct)", obj.Name(), argType))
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
			walkNode(child, curFuncKey, inStringOrError)
			return false
		})
	}
	walkNode(root, "", false)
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
	return inspectPackageDirForPlatform(dir, "", "", fileFilter, exemptions, pkgEx, scanReachableHelpers)
}

func inspectPackageDirForPlatform(
	dir string,
	goos string,
	goarch string,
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
		if goarch == "" {
			goarch = "amd64"
		}
		matchCtx = build.Default
		matchCtx.GOOS = goos
		matchCtx.GOARCH = goarch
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
				return 0, 0, nil, nil, fmt.Errorf("match build tags %s (%s/%s): %w", filepath.Join(dir, name), goos, goarch, merr)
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

	imp, err := getImporterForPlatform(fset, goos, goarch)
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

func listTransitiveDepsForPlatform(goos, goarch string, pkgPatterns ...string) ([]goListPkg, error) {
	args := append([]string{"list", "-deps", "-json"}, pkgPatterns...)
	cmd := exec.Command("go", args...)
	if goos != "" {
		if goarch == "" {
			goarch = "amd64"
		}
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list -deps -json (%s/%s) %v: %w", goos, goarch, pkgPatterns, err)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	var pkgs []goListPkg
	for {
		var p goListPkg
		if err := dec.Decode(&p); err != nil {
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("decode go list json (%s/%s): %w", goos, goarch, err)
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

	// 1. Multi-platform dependency closure check across all CI GOOS x GOARCH targets (P0 #6 + Round-12 P1 #5).
	scanPlatforms := []struct{ goos, goarch string }{
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"darwin", "amd64"},
		{"darwin", "arm64"},
		{"windows", "amd64"},
	}
	var hostLocalPkgs []goListPkg
	for _, plat := range scanPlatforms {
		goos, goarch := plat.goos, plat.goarch
		deps, err := listTransitiveDepsForPlatform(goos, goarch, consensusRoots...)
		if err != nil {
			t.Fatalf("transitive dep scan (%s/%s) failed: %v", goos, goarch, err)
		}
		var localPkgs []goListPkg
		for _, pkg := range deps {
			if pkg.Standard {
				if pkg.ImportPath == "crypto/rand" {
					t.Errorf("P0 #6 VIOLATION (%s/%s): consensus transitive closure imports crypto/rand", goos, goarch)
				}
				continue
			}
			if !strings.HasPrefix(pkg.ImportPath, localModulePrefix) {
				t.Errorf("FORBIDDEN EXTERNAL DEPENDENCY (%s/%s): %s", goos, goarch, pkg.ImportPath)
				continue
			}
			localPkgs = append(localPkgs, pkg)
		}
		sort.Slice(localPkgs, func(i, j int) bool {
			return localPkgs[i].ImportPath < localPkgs[j].ImportPath
		})
		for _, pkg := range localPkgs {
			if len(pkg.SFiles)+len(pkg.CFiles)+len(pkg.CXXFiles)+len(pkg.MFiles)+len(pkg.HFiles)+len(pkg.CgoFiles) > 0 {
				t.Errorf("NATIVE/CGO/ASSEMBLY VIOLATION (%s/%s) in %s: S=%v C=%v Cgo=%v",
					goos, goarch, pkg.ImportPath, pkg.SFiles, pkg.CFiles, pkg.CgoFiles)
			}
			var pkgEx *fileExemption
			if pkg.ImportPath == "github.com/noegesis/noegesis/crypto" {
				pkgEx = &fileExemption{
					extraImports: cryptoPkgTransitiveAllowlist,
					rationale:    "FIPS 204 ML-DSA-65 primitive + sync/atomic strictly inside crypto/hash_metrics.go (no crypto/rand)",
				}
			}
			for _, impPath := range pkg.Imports {
				if reason, bad := checkAllowedConsensusImport(impPath, pkgEx); bad {
					t.Errorf("TRANSITIVE IMPORT VIOLATION (%s/%s) in %s: %s", goos, goarch, pkg.ImportPath, reason)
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
		var fileEx map[string]fileExemption
		if pkg.ImportPath == "github.com/noegesis/noegesis/crypto" {
			pkgEx = &fileExemption{
				extraImports: cryptoPkgExtraAllowlist,
				rationale:    "FIPS 204 ML-DSA-65 primitive (no crypto/rand)",
			}
			fileEx = cryptoFileExemptions
		}
		n, _, tpkg, violations, err := inspectPackageDir(pkg.Dir, nil, fileEx, pkgEx, false)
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
	// all CI GOOS x GOARCH targets (including arm64, Round-12 P1 #5) so platform-tagged
	// helpers (e.g. wal_dirsync_win.go) are type-checked and invariant-scanned everywhere.
	p2pDir := filepath.Join("..", "p2p")
	bftScanned := 0
	helpersScanned := 0
	for _, plat := range scanPlatforms {
		goos, goarch := plat.goos, plat.goarch
		bs, hs, _, bftViolations, err := inspectPackageDirForPlatform(
			p2pDir,
			goos,
			goarch,
			func(base string) bool { return strings.HasPrefix(base, "bft_") },
			p2pBFTExemptions,
			nil,
			true,
		)
		if err != nil {
			t.Fatalf("go/types invariant gate failed on p2p/bft_*.go (%s/%s): %v", goos, goarch, err)
		}
		if bs < 2 {
			t.Fatalf("expected at least 2 p2p/bft_*.go files (%s/%s), scanned %d", goos, goarch, bs)
		}
		if hs == 0 {
			t.Fatalf("expected p2p/bft_*.go transitive helper scanner to inspect >0 same-package helpers (%s/%s)", goos, goarch)
		}
		for _, v := range bftViolations {
			t.Errorf("P2P BFT INVARIANT VIOLATION (%s/%s): %s", goos, goarch, v)
		}
		if goos == "linux" && goarch == "amd64" {
			bftScanned = bs
			helpersScanned = hs
		}
	}
	totalScanned += bftScanned

	// Round-14/15 P0 #3/#4: Auto-derive ALL non-test packages in the repository
	// that import ledger or internal/counted directly or transitively (so no
	// new package holding *ledger.Chain or counted containers can be missed), and
	// forbid "reflect" and "unsafe" imports across every one of them.
	ledgerImport := "github.com/noegesis/noegesis/ledger"
	countedImport := "github.com/noegesis/noegesis/internal/counted"
	pkgFiles := make(map[string][]string)
	const module = "github.com/noegesis/noegesis/"
	importers := make(map[string][]string)
	if err := filepath.WalkDir("..", func(path string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		dir := filepath.Dir(path)
		pkgFiles[dir] = append(pkgFiles[dir], path)
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if perr != nil {
			return perr
		}
		for _, imp := range f.Imports {
			impPath, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				continue
			}
			if strings.HasPrefix(impPath, module) {
				rel, err := filepath.Rel("..", dir)
				if err != nil {
					return err
				}
				importer := module + filepath.ToSlash(rel)
				importers[impPath] = append(importers[impPath], importer)
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("walk repo for reflect/unsafe encapsulation gate: %v", err)
	}
	protected := reverseImportClosure(importers, ledgerImport, countedImport)
	var protectedDirs []string
	for dir := range pkgFiles {
		rel, err := filepath.Rel("..", dir)
		if err != nil {
			t.Fatal(err)
		}
		if protected[module+filepath.ToSlash(rel)] {
			protectedDirs = append(protectedDirs, dir)
		}
	}
	if len(protectedDirs) == 0 {
		t.Fatal("reflect/unsafe encapsulation gate discovered 0 packages importing ledger/counted")
	}
	sort.Strings(protectedDirs)
	for _, dir := range protectedDirs {
		for _, path := range pkgFiles[dir] {
			fset := token.NewFileSet()
			f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if perr != nil {
				t.Fatalf("parse %s for reflect/unsafe gate: %v", path, perr)
			}
			for _, imp := range f.Imports {
				impPath, uerr := strconv.Unquote(imp.Path.Value)
				if uerr != nil {
					continue
				}
				if impPath == "reflect" || impPath == "unsafe" {
					pos := fset.Position(imp.Pos())
					t.Errorf("ENCAPSULATION INVARIANT VIOLATION: %s:%d imports forbidden package %q (cannot bypass internal/counted encapsulation via reflect/unsafe)",
						path, pos.Line, impPath)
				}
			}
		}
	}

	t.Logf("P0 #6 consensus invariant gate passed across %d GOOS/GOARCH targets (amd64+arm64), %d local packages (%d non-test Go files + %d p2p/bft_*.go + %d reachable p2p helpers)",
		len(scanPlatforms), len(hostLocalPkgs), totalScanned-bftScanned, bftScanned, helpersScanned)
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

// reverseImportClosure includes the protected packages and every package
// that can reach them, even through a chain of facade packages.
func reverseImportClosure(importers map[string][]string, roots ...string) map[string]bool {
	seen := make(map[string]bool)
	queue := append([]string(nil), roots...)
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		if seen[path] {
			continue
		}
		seen[path] = true
		queue = append(queue, importers[path]...)
	}
	return seen
}

func TestR17EncapsulationIncludesIndirectLedgerUsers(t *testing.T) {
	users := reverseImportClosure(map[string][]string{
		"ledger": {"direct"}, "direct": {"bridge", "bridge"}, "bridge": {"indirect"}, "counted": {"index"}, "other": {"unrelated"},
	}, "ledger", "counted")
	if !users["indirect"] || !users["index"] || users["unrelated"] || len(users) != 6 {
		t.Fatalf("unexpected protected packages: %v", users)
	}
}
