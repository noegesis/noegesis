package node

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postJSON(t *testing.T, url string, body any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	outBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s returned %d: %s", url, resp.StatusCode, string(outBytes))
	}
	var out map[string]any
	_ = json.Unmarshal(outBytes, &out)
	return out
}

func getJSON[T any](t *testing.T, url string) T {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s returned %d", url, resp.StatusCode)
	}
	var out T
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode %s: %v", url, err)
	}
	return out
}

func TestDevnetNodeHTTPFullEpochFlow(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	// 1. Embedded HTML dashboard renders
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Noegesis (NOE) · Local Devnet Node") {
		t.Fatalf("dashboard failed: status=%d", resp.StatusCode)
	}

	// 2. Initial Genesis status
	st := getJSON[StatusResponse](t, srv.URL+"/api/status")
	if st.Height != 0 || st.Epoch != 1 || !st.ChainVerified {
		t.Fatalf("unexpected genesis status: %+v", st)
	}

	// 3. Stage 1 Commit window: Fast transfer + Alice (bigram), Mallory (fraud), Spammer (spam)
	postJSON(t, srv.URL+"/api/tx/transfer", map[string]any{"from": "Alice", "to": "VerifierBob", "amount_noe": 10.0})
	postJSON(t, srv.URL+"/api/demo/commit", map[string]any{"miner": "Alice", "brain": "bigram"})
	postJSON(t, srv.URL+"/api/demo/commit", map[string]any{"miner": "Mallory", "brain": "fraud"})
	postJSON(t, srv.URL+"/api/demo/commit", map[string]any{"miner": "Spammer", "brain": "spam"})

	// Seal blocks 1..5 (H_exam = 5)
	postJSON(t, srv.URL+"/api/block/produce", map[string]any{"count": 5})

	// 4. Stage 3 Reveal window (6..8)
	postJSON(t, srv.URL+"/api/demo/reveal", map[string]any{"miner": "Alice"})
	postJSON(t, srv.URL+"/api/demo/reveal", map[string]any{"miner": "Mallory"})
	postJSON(t, srv.URL+"/api/demo/reveal", map[string]any{"miner": "Spammer"})
	postJSON(t, srv.URL+"/api/block/produce", map[string]any{"count": 3}) // Height 8 = H_reveal (Canary + Ranking run!)

	// 5. Stage 6 Challenge window (9..10): VerifierBob challenges Mallory
	postJSON(t, srv.URL+"/api/demo/challenge", map[string]any{"challenger": "VerifierBob"})
	postJSON(t, srv.URL+"/api/block/produce", map[string]any{"count": 2}) // Height 10 = H_final (Ratchet + Mint!)

	// 6. Verify final ratcheted state via API
	stAfter := getJSON[StatusResponse](t, srv.URL+"/api/status")
	if stAfter.Height != 10 || stAfter.Epoch != 2 || !stAfter.ChainVerified {
		t.Fatalf("unexpected post-epoch-1 status: %+v", stAfter)
	}
	if stAfter.BaselineName != "M1-Bigram-Linear" {
		t.Fatalf("expected ratcheted baseline M1-Bigram-Linear, got %s", stAfter.BaselineName)
	}
	if stAfter.TotalMintedNOE <= 0 || stAfter.TotalBurnedNOE <= 0 {
		t.Fatalf("expected positive minted & burned NOE, got minted=%f burned=%f", stAfter.TotalMintedNOE, stAfter.TotalBurnedNOE)
	}

	blocks := getJSON[[]BlockDTO](t, srv.URL+"/api/blocks")
	if len(blocks) != 11 {
		t.Fatalf("expected 11 blocks (0..10), got %d", len(blocks))
	}
	accounts := getJSON[[]AccountDTO](t, srv.URL+"/api/accounts")
	if len(accounts) != 6 {
		t.Fatalf("expected 6 demo accounts, got %d", len(accounts))
	}
}
