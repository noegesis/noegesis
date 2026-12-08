package ledger

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// forbiddenConsensusImport returns true if importPath violates Consensus
// Invariants #1-#3 (Zero I/O, Zero Wall Clock, Zero Floats/Non-Determinism)
// from AGENTS.md §2 and docs/ARCHITECTURE-DIRECTION.md §2.
func forbiddenConsensusImport(importPath string) (string, bool) {
	switch importPath {
	case "net", "os", "io/ioutil", "io/fs", "path/filepath", "time", "math", "crypto/rand", "syscall", "plugin":
		return fmt.Sprintf("forbidden consensus import %q", importPath), true
	}
	for _, prefix := range []string{"net/", "os/", "math/rand"} {
		if strings.HasPrefix(importPath, prefix) {
			return fmt.Sprintf("forbidden consensus import %q (prefix %q)", importPath, prefix), true
		}
	}
	return "", false
}

// inspectConsensusAST statically audits a single Go source file for violations
// of Consensus Invariants #1-#3:
//   - No network or filesystem I/O imports (net, net/*, os, os/*, io/ioutil, io/fs, path/filepath, syscall)
//   - No wall-clock imports or calls (time, time.Now — including aliased imports)
//   - No floating-point / complex types or literals (float32, float64, complex64, complex128, token.FLOAT, token.IMAG, math)
//   - No nondeterministic RNG imports (math/rand*, crypto/rand)
func inspectConsensusAST(filename string, src any) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}

	var violations []string
	timeAliases := map[string]bool{"time": true}

	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s:%d: unquote import %s: %v", filename, fset.Position(imp.Pos()).Line, imp.Path.Value, err))
			continue
		}
		if importPath == "time" && imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			timeAliases[imp.Name.Name] = true
		}
		if reason, bad := forbiddenConsensusImport(importPath); bad {
			violations = append(violations, fmt.Sprintf("%s:%d: %s", filename, fset.Position(imp.Pos()).Line, reason))
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.FuncDecl:
			switch node.Name.Name {
			case "OverrideActiveExam", "OverrideFutureReality", "SetExamRoot":
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden out-of-block epoch mutator %q (Consensus Invariant #5)", filename, fset.Position(node.Pos()).Line, node.Name.Name))
			}
		case *ast.Ident:
			switch node.Name {
			case "float32", "float64", "complex64", "complex128":
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden floating-point type %q", filename, fset.Position(node.Pos()).Line, node.Name))
			}
		case *ast.BasicLit:
			if node.Kind == token.FLOAT || node.Kind == token.IMAG {
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden float literal %q", filename, fset.Position(node.Pos()).Line, node.Value))
			}
		case *ast.SelectorExpr:
			if ident, ok := node.X.(*ast.Ident); ok && timeAliases[ident.Name] && node.Sel.Name == "Now" {
				violations = append(violations, fmt.Sprintf("%s:%d: forbidden wall-clock call %s.Now", filename, fset.Position(node.Pos()).Line, ident.Name))
			}
		}
		return true
	})

	return violations, nil
}

// TestA4ConsensusInvariantsASTGate enforces Phase A4: every non-test Go source
// file in consensus packages (ledger/, protocol/, evalvm/) must pass the static
// AST gate with zero I/O, zero wall clock, zero floats, and zero whitelist
// exemptions.
func TestA4ConsensusInvariantsASTGate(t *testing.T) {
	consensusDirs := []string{
		filepath.Join("..", "ledger"),
		filepath.Join("..", "protocol"),
		filepath.Join("..", "evalvm"),
	}

	totalScanned := 0
	for _, dir := range consensusDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read consensus dir %s: %v", dir, err)
		}
		dirCount := 0
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(dir, name)
			violations, err := inspectConsensusAST(path, nil)
			if err != nil {
				t.Fatalf("AST gate failed to parse %s: %v", path, err)
			}
			for _, v := range violations {
				t.Errorf("CONSENSUS INVARIANT VIOLATION: %s", v)
			}
			dirCount++
			totalScanned++
		}
		if dirCount == 0 {
			t.Fatalf("expected at least 1 non-test Go file in %s, scanned 0", dir)
		}
	}
	t.Logf("AST consensus invariant gate passed cleanly across %d non-test Go files in ledger/, protocol/, evalvm/", totalScanned)
}

// TestA4AdversarialInvariantGateRejectsViolations verifies from an adversarial
// perspective that sneaking forbidden imports (including aliased imports),
// wall-clock calls, or floats into consensus source code is unconditionally
// rejected by inspectConsensusAST, while valid pure-integer code passes.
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
			name: "float32_literal",
			src:  "package evil\nfunc f() int { _ = 1.5; return 0 }\n",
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
	}

	for _, tc := range hostileCases {
		violations, err := inspectConsensusAST(tc.name+".go", tc.src)
		if err != nil {
			t.Fatalf("case %s parse error: %v", tc.name, err)
		}
		if len(violations) == 0 {
			t.Fatalf("adversarial case %s was NOT rejected by consensus AST gate!", tc.name)
		}
	}

	// Clean pure-integer consensus code (using math/bits) must pass with zero violations.
	cleanSrc := "package ok\nimport \"math/bits\"\nfunc f(x uint64) int { return bits.LeadingZeros64(x) }\n"
	violations, err := inspectConsensusAST("clean.go", cleanSrc)
	if err != nil {
		t.Fatalf("clean case parse error: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("clean pure-integer code was falsely flagged: %v", violations)
	}
}
