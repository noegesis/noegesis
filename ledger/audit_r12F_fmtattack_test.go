package ledger

import "testing"

// TestAuditR12FFmtAllowlistAttacks: each "leak" case formats non-deterministic
// data at runtime (verified with go run, r12repro/F/rt/main.go) and should be
// rejected by the consensus fmt gate. Red = gate accepts the escape.
func TestAuditR12FFmtAllowlistAttacks(t *testing.T) {
	const pre = "package evil\nimport \"fmt\"\nvar gv int\n"
	leaks := []struct{ name, src string }{
		// fmt.catchPanic prints the panic value with %v: "%!v(PANIC=String method: 0x10065c2b0)".
		{"stringer_panics_with_pointer", pre + "type K int\nfunc (k K) String() string { panic(&gv) }\nfunc f() string { return fmt.Sprint(K(1)) }\n"},
		{"error_panics_with_pointer_errorf_w", pre + "type EP struct{ n int }\nfunc (e EP) Error() string { panic(&gv) }\nfunc f() error { return fmt.Errorf(\"wrap: %w\", EP{1}) }\n"},
		{"error_iface_panics_with_pointer_v", pre + "type EP struct{ n int }\nfunc (e EP) Error() string { panic(&gv) }\nfunc f() string { var e error = EP{1}; return fmt.Sprintf(\"%v\", e) }\n"},
		// sync.Mutex underlying = struct of int32/uint32 -> allowlisted; prints lock state {{{} {1 0}} 0}.
		{"struct_with_sync_mutex_state", "package evil\nimport (\"fmt\"; \"sync\")\ntype MS struct{ mu sync.Mutex; N int }\nfunc f(m *MS) string { return fmt.Sprintf(\"%v\", *m) }\n"},
		{"sync_rwmutex_direct", "package evil\nimport (\"fmt\"; \"sync\")\nvar mu sync.RWMutex\nfunc f() string { return fmt.Sprint(mu) }\n"},
	}
	// Should stay rejected (regression controls for other paths).
	mustReject := []struct{ name, src string }{
		{"method_value", pre + "type K int\nfunc (k K) String() string { return \"k\" }\nfunc f(k K) string { return fmt.Sprint(k.String) }\n"},
		{"method_expr", pre + "type K int\nfunc (k K) String() string { return \"k\" }\nfunc f() string { return fmt.Sprint(K.String) }\n"},
		{"appendf_ptr", pre + "func f(x int) []byte { return fmt.Appendf(nil, \"%v\", &x) }\n"},
		{"append_ptr", pre + "func f(x int) []byte { return fmt.Append(nil, &x) }\n"},
		{"appendln_any", pre + "func f(x int) []byte { var a any = &x; return fmt.Appendln(nil, a) }\n"},
		{"fprint_builder", "package evil\nimport (\"fmt\"; \"strings\")\nfunc f(x int) string { var b strings.Builder; fmt.Fprint(&b, x); return b.String() }\n"},
		{"fprintf_buffer", "package evil\nimport (\"fmt\"; \"bytes\")\nfunc f(x int) string { var b bytes.Buffer; fmt.Fprintf(&b, \"%d\", x); return b.String() }\n"},
		{"text_template", "package evil\nimport (\"text/template\"; \"strings\")\nfunc f(x int) string { var b strings.Builder; template.Must(template.New(\"\").Parse(\"{{.}}\")).Execute(&b, &x); return b.String() }\n"},
		{"appendf_percent_w", pre + "type EV struct{ n int }\nfunc (e EV) Error() string { return \"e\" }\nfunc f() []byte { return fmt.Appendf(nil, \"%w\", EV{1}) }\n"},
		{"sprintf_percent_w_indexed", pre + "type EV struct{ n int }\nfunc (e EV) Error() string { return \"e\" }\nfunc f() string { return fmt.Sprintf(\"%[1]w\", EV{1}) }\n"},
		{"stringer_percent_d", pre + "type TV struct{ p *int }\nfunc (t TV) String() string { return \"t\" }\nfunc f(x int) string { return fmt.Sprintf(\"%d\", TV{&x}) }\n"},
		{"ptr_recv_stringer_value_arg", pre + "type TV struct{ p *int }\nfunc (t *TV) String() string { return \"t\" }\nfunc f(x int) string { return fmt.Sprintf(\"%v\", TV{&x}) }\n"},
		{"embedded_unexported_stringer_field_struct", pre + "type TV struct{ p *int }\nfunc (t TV) String() string { return \"t\" }\ntype W struct{ TV }\ntype X struct{ w W }\nfunc f(x int) string { return fmt.Sprint(X{W{TV{&x}}}) }\n"},
		{"float_named", pre + "type F float64\nfunc f() string { return fmt.Sprint(F(1)) }\n"},
		{"uintptr_via_unsafe", "package evil\nimport (\"fmt\"; \"unsafe\")\nfunc f(x int) string { return fmt.Sprint(uintptr(unsafe.Pointer(&x))) }\n"},
		{"json_any", "package evil\nimport \"encoding/json\"\nfunc f(x int) []byte { var a any = &x; b, _ := json.Marshal(a); return b }\n"},
	}
	// Report-only: deterministic but not address-leaking (scope notes).
	report := []struct{ name, src string }{
		{"stringer_reads_global", pre + "type K int\nfunc (k K) String() string { gv++; return fmt.Sprint(gv) }\nfunc f() string { return fmt.Sprint(K(1)) }\n"},
		{"bigint_ptr_false_positive", "package evil\nimport (\"fmt\"; \"math/big\")\nfunc f(b *big.Int) string { return fmt.Sprintf(\"%s\", b) }\n"},
		{"named_int_stringer_percent_d_false_positive", pre + "type K int\nfunc (k K) String() string { return \"k\" }\nfunc f() string { return fmt.Sprintf(\"%d\", K(1)) }\n"},
		{"exported_error_field_false_positive", pre + "type EV struct{ n int }\nfunc (e EV) Error() string { return \"e\" }\ntype W struct{ Err error }\nfunc f() string { return fmt.Sprintf(\"%v\", W{EV{1}}) }\n"},
	}
	for _, tc := range leaks {
		v, err := inspectSingleSourceForTest(tc.name+".go", tc.src, nil)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if len(v) == 0 {
			t.Errorf("ESCAPE not rejected: %s", tc.name)
		} else {
			t.Logf("caught: %s: %s", tc.name, v[0])
		}
	}
	for _, tc := range mustReject {
		v, err := inspectSingleSourceForTest(tc.name+".go", tc.src, nil)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if len(v) == 0 {
			t.Errorf("REGRESSION not rejected: %s", tc.name)
		} else {
			t.Logf("ok-rejected: %s: %.140s", tc.name, v[0])
		}
	}
	for _, tc := range report {
		v, _ := inspectSingleSourceForTest(tc.name+".go", tc.src, nil)
		t.Logf("report %s: violations=%d %v", tc.name, len(v), v)
	}
}
