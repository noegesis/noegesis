package ledger

import "testing"

// TestAuditR11FFmtGateNewEscapes: each "leak" case prints a heap address at
// runtime (verified with go run, see r11repro/F/rt/main.go) and must be rejected
// by the consensus fmt gate. Red = gate misses the escape.
func TestAuditR11FFmtGateNewEscapes(t *testing.T) {
	const pre = "package evil\nimport \"fmt\"\n"
	const errT = "type E struct{ p *int }\nfunc (e *E) Error() string { return \"e\" }\n"
	cases := []struct{ name, src string }{
		{"tp_constraint_with_methods", pre + "func g[T fmt.Stringer](v T) string { return fmt.Sprint(v) }\n"},
		{"generic_struct_field_inst_ptr", pre + "type B[T any] struct{ V T }\nfunc f(x int) string { return fmt.Sprint(B[*int]{&x}) }\n"},
		{"generic_struct_field_T", pre + "type B[T any] struct{ V T }\nfunc g[T any](b B[T]) string { return fmt.Sprintf(\"%v\", b) }\n"},
		{"generic_method_value", pre + "type B[T any] struct{ V T }\nfunc (b B[T]) S() string { return \"\" }\nfunc f() string { var b B[*int]; return fmt.Sprint(b.S) }\n"},
		{"local_alias_sprintf", pre + "func f(x int) string { p := fmt.Sprintf; return p(\"%v\", &x) }\n"},
		{"reflect_pointer", "package evil\nimport (\"reflect\"; \"strconv\")\nfunc f(x int) string { return strconv.FormatUint(uint64(reflect.ValueOf(&x).Pointer()), 10) }\n"},
		{"sprintf_percent_w_on_error", pre + errT + "func f(x int) string { var e error = &E{&x}; return fmt.Sprintf(\"%w\", e) }\n"},
		{"struct_unexported_error_field", pre + errT + "type W struct{ err error }\nfunc f(x int) string { var e error = &E{&x}; return fmt.Sprintf(\"%v\", W{e}) }\n"},
		{"value_recv_error_percent_d", pre + "type EV struct{ p *int }\nfunc (e EV) Error() string { return \"e\" }\nfunc f(x int) string { return fmt.Sprintf(\"%d\", EV{&x}) }\n"},
		{"value_recv_stringer_percent_d", pre + "type TV struct{ p *int }\nfunc (t TV) String() string { return \"t\" }\nfunc f(x int) string { return fmt.Sprintf(\"%d\", TV{&x}) }\n"},
		{"stringer_in_unexported_field", pre + "type TV struct{ p *int }\nfunc (t TV) String() string { return \"t\" }\ntype W struct{ t TV }\nfunc f(x int) string { return fmt.Sprint(W{TV{&x}}) }\n"},
		{"slice_of_error_percent_d", pre + errT + "func f(x int) string { var e error = &E{&x}; return fmt.Sprintf(\"%d\", []error{e}) }\n"},
		{"map_of_error_percent_d", pre + errT + "func f(x int) string { var e error = &E{&x}; return fmt.Sprintf(\"%d\", map[string]error{\"a\": e}) }\n"},
		{"errors_new_sprintf_percent_d", "package evil\nimport (\"errors\"; \"fmt\")\n" + errT + "func f(x int) error { var e error = &E{&x}; return errors.New(fmt.Sprintf(\"%d\", e)) }\n"},
	}
	// Runtime-safe controls (Error() is invoked): report only, not asserted.
	safe := []struct{ name, src string }{
		{"safe_errorf_w", pre + errT + "func f(x int) error { var e error = &E{&x}; return fmt.Errorf(\"%w\", e) }\n"},
		{"safe_struct_exported_error_field", pre + errT + "type W struct{ Err error }\nfunc f(x int) string { var e error = &E{&x}; return fmt.Sprintf(\"%v\", W{e}) }\n"},
		{"safe_error_percent_v", pre + errT + "func f(x int) string { var e error = &E{&x}; return fmt.Sprintf(\"%v\", e) }\n"},
	}
	for _, tc := range cases {
		v, err := inspectSingleSourceForTest(tc.name+".go", tc.src, nil)
		if err != nil {
			t.Errorf("%s: typecheck: %v", tc.name, err)
			continue
		}
		if len(v) == 0 {
			t.Errorf("ESCAPE not rejected: %s", tc.name)
		} else {
			t.Logf("caught: %s: %s", tc.name, v[0])
		}
	}
	for _, tc := range safe {
		v, err := inspectSingleSourceForTest(tc.name+".go", tc.src, nil)
		t.Logf("control %s: err=%v violations=%d", tc.name, err, len(v))
	}
}
