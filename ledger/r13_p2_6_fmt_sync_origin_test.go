package ledger

import (
	"strings"
	"testing"
)

// TestR13_P2_6_FmtGateRejectsCustomTypesDerivedFromSyncByUnderlyingOrigin
// verifies Round-13 P2 #6 (#51 follow-up): custom types defined over sync /
// sync/atomic types (e.g. `type MyMu sync.Mutex`, multi-hop `type MyMu2 MyMu`,
// `type MyAtomic atomic.Int64`) are rejected directly by underlying struct-field
// package origin ("sync" / "sync/atomic" / "internal/sync"), without relying on
// stdlib internal `noCopy` fields.
func TestR13_P2_6_FmtGateRejectsCustomTypesDerivedFromSyncByUnderlyingOrigin(t *testing.T) {
	cases := []struct {
		name       string
		src        string
		wantSubstr string
	}{
		{
			name:       "derived_sync_mutex",
			src:        "package evil\nimport (\"fmt\"; \"sync\")\ntype MyMu sync.Mutex\nfunc f(m *MyMu) string { return fmt.Sprint(*m) }\n",
			wantSubstr: "type derived from sync",
		},
		{
			name:       "derived_multihop_sync_mutex",
			src:        "package evil\nimport (\"fmt\"; \"sync\")\ntype MyMu sync.Mutex\ntype MyMu2 MyMu\nfunc f(m *MyMu2) string { return fmt.Sprintf(\"%v\", *m) }\n",
			wantSubstr: "type derived from sync",
		},
		{
			name:       "derived_sync_rwmutex",
			src:        "package evil\nimport (\"fmt\"; \"sync\")\ntype MyRW sync.RWMutex\nfunc f(m *MyRW) string { return fmt.Sprint(*m) }\n",
			wantSubstr: "type derived from sync",
		},
		{
			name:       "derived_sync_once",
			src:        "package evil\nimport (\"fmt\"; \"sync\")\ntype MyOnce sync.Once\nfunc f(o *MyOnce) string { return fmt.Sprint(*o) }\n",
			wantSubstr: "type derived from sync",
		},
		{
			name:       "derived_sync_waitgroup",
			src:        "package evil\nimport (\"fmt\"; \"sync\")\ntype MyWG sync.WaitGroup\nfunc f(w *MyWG) string { return fmt.Sprint(*w) }\n",
			wantSubstr: "type derived from sync",
		},
		{
			name:       "derived_atomic_int64",
			src:        "package evil\nimport (\"fmt\"; \"sync/atomic\")\ntype MyAtom atomic.Int64\nfunc f(a *MyAtom) string { return fmt.Sprint(*a) }\n",
			wantSubstr: "type derived from sync/atomic",
		},
		{
			name:       "struct_wrapping_derived_sync_mutex",
			src:        "package evil\nimport (\"fmt\"; \"sync\")\ntype MyMu sync.Mutex\ntype Box struct{ lock MyMu; N int }\nfunc f(b *Box) string { return fmt.Sprintf(\"%v\", *b) }\n",
			wantSubstr: "type derived from sync",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			violations, err := inspectSingleSourceForTest(tc.name+".go", tc.src, nil)
			if err != nil {
				t.Fatalf("inspectSingleSourceForTest: %v", err)
			}
			if len(violations) == 0 {
				t.Fatalf("expected fmt gate violation for %s, got none", tc.name)
			}
			found := false
			for _, v := range violations {
				if strings.Contains(v, tc.wantSubstr) {
					found = true
					t.Logf("caught by origin rule: %s", v)
					break
				}
			}
			if !found {
				t.Fatalf("expected violation containing %q (direct underlying sync origin, not noCopy), got: %v", tc.wantSubstr, violations)
			}
		})
	}
}
