package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
)

func TestWalletStatusTier(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       uint32
		reject     bool
	}{
		{"edge", `{"tier_id":0,"epoch":1,"bootstrap_open":true,"bootstrap_difficulty_bits":12}`, evalvm.TierEdge().TierID, false},
		{"desktop", `{"tier_id":1}`, evalvm.TierDesktop().TierID, false},
		{"flagship", `{"tier_id":2}`, evalvm.TierFlagship().TierID, false},
		{"missing", `{"epoch":1}`, 0, true},
		{"null", `{"tier_id":null}`, 0, true},
		{"unknown", `{"tier_id":3}`, 0, true},
		{"invalid", `{"tier_id":"0"}`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/status" {
					http.NotFound(w, r)
					return
				}
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			got, err := queryNodeStatus(srv.URL)
			if tc.reject {
				if err == nil {
					t.Fatalf("accepted ambiguous or invalid tier as %d", got.TierID)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.TierID != tc.want || tierLimitsForID(got.TierID).TierID != tc.want {
				t.Fatalf("status tier %d, want %d", got.TierID, tc.want)
			}
			if tc.name == "edge" && (got.Epoch != 1 || !got.BootstrapOpen || got.BootstrapDifficulty != 12) {
				t.Fatalf("lost bootstrap parameters: %+v", got)
			}
		})
	}
}
