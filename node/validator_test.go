package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNodeValidatorStakeAPIAndMultiValidatorBFTRotation(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	dn.BaseTime = 1770000000
	dn.Chain.EnableDynamicStakedBFT()
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	// 1. Stake Alice (200 NOE) and VerifierBob (200 NOE) via HTTP API
	for _, acc := range []string{"Alice", "VerifierBob"} {
		body, _ := json.Marshal(map[string]any{"account": acc, "amount_noe": 200.0})
		resp, err := http.Post(srv.URL+"/api/validator/stake", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stake %s returned %d", acc, resp.StatusCode)
		}
		resp.Body.Close()
	}

	// 2. Inspect GET /api/validators -> BFT active with 2 validators (400 NOE total stake)
	resp, err := http.Get(srv.URL + "/api/validators")
	if err != nil {
		t.Fatal(err)
	}
	var vDTO struct {
		BFTActive      bool    `json:"bft_active"`
		ValidatorCount int     `json:"validator_count"`
		TotalStakeNOE  float64 `json:"total_stake_noe"`
		FeeProposerBps uint64  `json:"fee_proposer_share_bps"`
		FeeBurnBps     uint64  `json:"fee_burn_bps"`
		TotalPropFees  float64 `json:"total_proposer_fees"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&vDTO); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !vDTO.BFTActive || vDTO.ValidatorCount != 2 || vDTO.TotalStakeNOE != 400.0 || vDTO.FeeProposerBps != 5000 || vDTO.FeeBurnBps != 5000 {
		t.Fatalf("unexpected /api/validators payload: %+v", vDTO)
	}

	// 3. Produce 4 rotating BFT blocks (each carrying 2/3+ ML-DSA-65 QC)
	blks, err := dn.ProduceBlocks(4)
	if err != nil {
		t.Fatalf("ProduceBlocks under dynamic BFT failed: %v", err)
	}
	for _, blk := range blks {
		if blk.QC == nil || len(blk.QC.Votes) < 2 {
			t.Fatalf("expected 2-validator BFT QC on height %d, got %+v", blk.Header.Height, blk.QC)
		}
	}
	if err := dn.Chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain after HTTP BFT staking & rotation failed: %v", err)
	}
	t.Logf("NODE HTTP BFT VALIDATOR STAKING & ROTATION VERIFIED: vals=%d stake=%.0f NOE proposer_fees=%.6f NOE",
		vDTO.ValidatorCount, vDTO.TotalStakeNOE, vDTO.TotalPropFees)
}
