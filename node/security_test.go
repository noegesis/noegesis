package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// TestP0SecurityCrossOriginCSRFAndCustodialSigningBlocked verifies all
// AGENTS.md §2.8 HTTP security invariants from an attacker's perspective:
//  1. Cross-origin OPTIONS preflight & POST from evil.example are blocked (no ACAO *).
//  2. Custodial signing (`use_node_identity`) & HTTP private keys (`miner_seed_hex`)
//     are rejected across testnet and devnet.
//  3. Non-application/json POST (HTML <form> / text/plain CSRF) returns 415.
//  4. DNS rebinding (`Host: evil.example:8090`) returns 403.
//  5. Explicit CORS allowlist echoes ONLY the configured origin (never `*`).
//  6. Legitimate loopback client-signed TxBootstrapCommit via POST /api/tx/submit succeeds.
func TestP0SecurityCrossOriginCSRFAndCustodialSigningBlocked(t *testing.T) {
	tn, err := NewDevnetNodeWithConfig(Config{
		Network:       NetworkTestnet,
		GenesisAnchor: "noegesis-security-test",
		DataDir:       t.TempDir(),
	})
	if err != nil {
		t.Fatalf("init testnet: %v", err)
	}
	defer tn.Close()

	h := tn.Handler()

	// 1. Exact user repro: OPTIONS preflight from https://evil.example must NOT return ACAO * or 204.
	reqOpt := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8090/api/miner/bootstrap_commit", nil)
	reqOpt.Header.Set("Origin", "https://evil.example")
	reqOpt.Header.Set("Access-Control-Request-Method", "POST")
	reqOpt.Header.Set("Access-Control-Request-Headers", "content-type")
	recOpt := httptest.NewRecorder()
	h.ServeHTTP(recOpt, reqOpt)
	if recOpt.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin OPTIONS from evil.example, got %d (%s)", recOpt.Code, recOpt.Body.String())
	}
	if acao := recOpt.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("wildcard/cross-origin ACAO header leaked on rejected OPTIONS: %q", acao)
	}

	// 2. Exact user repro: cross-origin POST /api/miner/bootstrap_commit with use_node_identity=true.
	evilPayload := `{"use_node_identity":true,"arch_hash":"` + strings.Repeat("aa", 32) +
		`","weight_root":"` + strings.Repeat("bb", 32) + `","nonce_hex":"` + strings.Repeat("cc", 32) + `"}`
	reqEvilPost := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/miner/bootstrap_commit", bytes.NewBufferString(evilPayload))
	reqEvilPost.Header.Set("Origin", "https://evil.example")
	reqEvilPost.Header.Set("Content-Type", "application/json")
	recEvilPost := httptest.NewRecorder()
	h.ServeHTTP(recEvilPost, reqEvilPost)
	if recEvilPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST bootstrap_commit, got %d (%s)", recEvilPost.Code, recEvilPost.Body.String())
	}
	if acao := recEvilPost.Header().Get("Access-Control-Allow-Origin"); acao != "" {
		t.Fatalf("ACAO leaked on cross-origin POST: %q", acao)
	}

	// 3. Even same-origin / non-browser POST /api/miner/bootstrap_commit MUST reject custodial signing.
	reqLocalBoot := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/miner/bootstrap_commit", bytes.NewBufferString(evilPayload))
	reqLocalBoot.Header.Set("Content-Type", "application/json")
	recLocalBoot := httptest.NewRecorder()
	h.ServeHTTP(recLocalBoot, reqLocalBoot)
	if recLocalBoot.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on local custodial POST /api/miner/bootstrap_commit, got %d (%s)", recLocalBoot.Code, recLocalBoot.Body.String())
	}
	if len(tn.Chain.Mempool) != 0 || tn.Chain.ActiveEpoch.FreeSlotsUsed != 0 {
		t.Fatalf("blocked custodial requests mutated mempool=%d or free_slots=%d", len(tn.Chain.Mempool), tn.Chain.ActiveEpoch.FreeSlotsUsed)
	}

	// 4. Testnet rejects /api/miner/commit and /api/miner/reveal; devnet rejects miner_seed_hex & use_node_identity.
	for _, ep := range []string{"/api/miner/commit", "/api/miner/reveal"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090"+ep, bytes.NewBufferString(`{"miner_seed_hex":"`+strings.Repeat("11", 32)+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on testnet POST %s, got %d (%s)", ep, rec.Code, rec.Body.String())
		}
	}
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatalf("init devnet: %v", err)
	}
	defer dn.Close()
	for _, badBody := range []string{
		`{"miner_seed_hex":"` + strings.Repeat("11", 32) + `","arch_hash":"` + strings.Repeat("aa", 32) + `","weight_root":"` + strings.Repeat("bb", 32) + `","nonce_hex":"` + strings.Repeat("cc", 32) + `"}`,
		`{"use_node_identity":true,"arch_hash":"` + strings.Repeat("aa", 32) + `","weight_root":"` + strings.Repeat("bb", 32) + `","nonce_hex":"` + strings.Repeat("cc", 32) + `"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/miner/commit", bytes.NewBufferString(badBody))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		dn.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting forbidden fields on devnet /api/miner/commit, got %d (%s)", rec.Code, rec.Body.String())
		}
	}

	// 5. Simple-request CSRF (text/plain and form-urlencoded) rejected with 415 Unsupported Media Type.
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", ""} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/tx/submit", bytes.NewBufferString(`{"tx_base64":""}`))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("expected 415 for Content-Type %q on POST /api/tx/submit, got %d", ct, rec.Code)
		}
	}

	// 6. DNS rebinding attack: Host: evil.example:8090 rejected with 403 on both GET and POST.
	reqRebindGet := httptest.NewRequest(http.MethodGet, "http://evil.example:8090/api/status", nil)
	recRebindGet := httptest.NewRecorder()
	h.ServeHTTP(recRebindGet, reqRebindGet)
	if recRebindGet.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS rebinding GET Host=evil.example:8090, got %d", recRebindGet.Code)
	}
	reqRebindPost := httptest.NewRequest(http.MethodPost, "http://evil.example:8090/api/tx/submit", bytes.NewBufferString(`{"tx_base64":""}`))
	reqRebindPost.Header.Set("Content-Type", "application/json")
	recRebindPost := httptest.NewRecorder()
	h.ServeHTTP(recRebindPost, reqRebindPost)
	if recRebindPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS rebinding POST Host=evil.example:8090, got %d", recRebindPost.Code)
	}

	// 7. Explicit CORS allowlist: allows only exact listed origin, ignores wildcard '*'.
	tnCORS, err := NewDevnetNodeWithConfig(Config{
		Network:     NetworkTestnet,
		CORSOrigins: []string{"*", "https://trusted.example"},
	})
	if err != nil {
		t.Fatalf("init cors testnet: %v", err)
	}
	defer tnCORS.Close()

	reqAllow := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8090/api/tx/submit", nil)
	reqAllow.Header.Set("Origin", "https://trusted.example")
	recAllow := httptest.NewRecorder()
	tnCORS.Handler().ServeHTTP(recAllow, reqAllow)
	if recAllow.Code != http.StatusNoContent || recAllow.Header().Get("Access-Control-Allow-Origin") != "https://trusted.example" {
		t.Fatalf("expected 204 + exact ACAO for trusted origin, got %d ACAO=%q", recAllow.Code, recAllow.Header().Get("Access-Control-Allow-Origin"))
	}

	reqWildReject := httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:8090/api/tx/submit", nil)
	reqWildReject.Header.Set("Origin", "https://evil.example")
	recWildReject := httptest.NewRecorder()
	tnCORS.Handler().ServeHTTP(recWildReject, reqWildReject)
	if recWildReject.Code != http.StatusForbidden || recWildReject.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("wildcard '*' in CORSOrigins must be ignored; got %d ACAO=%q", recWildReject.Code, recWildReject.Header().Get("Access-Control-Allow-Origin"))
	}

	// 8. Legitimate client-signed TxBootstrapCommit over loopback JSON succeeds (200 OK).
	clientKP, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("sec-test-client", []byte("1")))
	if err != nil {
		t.Fatal(err)
	}
	archH := ncrypto.DomainHash("sec-arch", []byte("a"))
	weightR := ncrypto.DomainHash("sec-weight", []byte("w"))
	nonceH := ncrypto.DomainHash("sec-nonce", []byte("n"))
	reqBits, _, err := tn.Chain.ActiveEpoch.RequiredFreeEntryDifficulty(tn.Chain.BootstrapDifficultyBits)
	if err != nil {
		t.Fatal(err)
	}
	tierID := tn.Chain.Policy.Tier.TierID
	ep := tn.Chain.ActiveEpoch.Epoch
	commitH := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  clientKP.Address,
		Tier:       tierID,
		Epoch:      ep,
		ArchHash:   archH,
		WeightRoot: weightR,
		Nonce:      nonceH,
	})
	ticket := protocol.MineGenesisTicket(clientKP.Address, ep, tierID, commitH, reqBits)
	sc, err := ncrypto.SignCommitment(clientKP, tierID, ep, 0, commitH)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewBootstrapCommitTx(clientKP, sc, &ticket, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	rawTx, err := p2p.EncodeTx(tx)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"tx_base64": base64.StdEncoding.EncodeToString(rawTx)})
	reqGood := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/tx/submit", bytes.NewReader(body))
	reqGood.Header.Set("Content-Type", "application/json")
	recGood := httptest.NewRecorder()
	h.ServeHTTP(recGood, reqGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("expected 200 for legitimate client-signed TxBootstrapCommit, got %d (%s)", recGood.Code, recGood.Body.String())
	}
}
