package ledger

import "testing"

// TestAuditR10FFmtGateGenericAndErrorEscapes: each source prints a heap address
// (nondeterministic across runs, verified with go run) yet must be rejected by
// the consensus fmt gate. Red = gate misses the escape.
func TestAuditR10FFmtGateGenericAndErrorEscapes(t *testing.T) {
	cases := []struct{ name, src string }{
		{"control_ptr_direct", "package evil\nimport \"fmt\"\nfunc f(x int) string { return fmt.Sprint(&x) }\n"},
		{"generic_any_typeparam", "package evil\nimport \"fmt\"\nfunc g[T any](v T) string { return fmt.Sprint(v) }\nfunc f(x int) string { return g(&x) }\n"},
		{"generic_ptr_constraint", "package evil\nimport \"fmt\"\nfunc g[T interface{ ~*int }](v T) string { return fmt.Sprintf(\"%d\", v) }\nfunc f(x int) string { return g(&x) }\n"},
		{"error_iface_percent_d", "package evil\nimport \"fmt\"\ntype E struct{ p *int }\nfunc (e *E) Error() string { return \"e\" }\nfunc f(x int) string { var e error = &E{&x}; return fmt.Sprintf(\"%d\", e) }\n"},
	}
	for _, tc := range cases {
		v, err := inspectSingleSourceForTest(tc.name+".go", tc.src, nil)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(v) == 0 {
			t.Errorf("fmt gate escape NOT rejected: %s", tc.name)
		}
	}
}
