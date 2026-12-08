package node

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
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

// TestP0MainnetUnconditionallyForbidsDemoSeedsAndSeparatesIdentity verifies:
//  1. Mainnet unconditionally rejects label validator seeds & -allow-insecure-demo-seeds.
//  2. Mainnet has empty DefaultDNSSeeds until live seeds exist.
//  3. Validator nodes expose distinct node_address and validator_address in /api/status.
func TestP0MainnetUnconditionallyForbidsDemoSeedsAndSeparatesIdentity(t *testing.T) {
	mainSpec, err := ResolveNetwork(NetworkMainnet)
	if err != nil {
		t.Fatalf("ResolveNetwork(mainnet): %v", err)
	}
	if len(mainSpec.DefaultDNSSeeds) != 0 {
		t.Fatalf("mainnet DefaultDNSSeeds must be empty before seed deployment, got %v", mainSpec.DefaultDNSSeeds)
	}

	cases := []Config{
		{Network: NetworkMainnet, ValidatorSeed: "x", AllowInsecureDemoSeeds: true},
		{Network: NetworkMainnet, BFTCommitteeSeeds: []string{"x"}, AllowInsecureDemoSeeds: true},
		{Network: NetworkMainnet, AllowInsecureDemoSeeds: true},
	}
	for i, cfg := range cases {
		if _, err := NewDevnetNodeWithConfig(cfg); err == nil || !strings.Contains(err.Error(), "unconditionally forbidden on mainnet") {
			t.Fatalf("case %d: expected mainnet to unconditionally reject demo seeds, got err=%v", i, err)
		}
	}

	// Testnet local demo with -allow-insecure-demo-seeds exposes distinct validator_address vs node_address.
	tn, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkTestnet,
		DataDir:                t.TempDir(),
		ValidatorSeed:          "demo-val-1",
		BFTCommitteeSeeds:      []string{"demo-val-1", "demo-val-2", "demo-val-3"},
		AllowInsecureDemoSeeds: true,
	})
	if err != nil {
		t.Fatalf("init testnet demo validator: %v", err)
	}
	defer tn.Close()

	rec := httptest.NewRecorder()
	tn.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status: %d %s", rec.Code, rec.Body.String())
	}
	var st StatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.ValidatorAddress == "" || st.NodeAddress == "" {
		t.Fatalf("expected both validator_address and node_address in /api/status, got %+v", st)
	}
	if st.ValidatorAddress == st.NodeAddress {
		t.Fatalf("expected distinct validator_address and node_address when using separate validator key")
	}
}

// TestP0MempoolWindowRejectionExpiryEvictionAndTxStatusAPI verifies:
//  1. Valid TxBootstrapCommit transitions pending -> included via GET /api/tx?id=...
//  2. Out-of-window TxBootstrapCommit after H_commit is rejected immediately with reason in GET /api/tx?id=...
//  3. A stale mempool tx crossing H_commit is evicted during ApplyBlock (zero zombie mempool txs).
func TestP0MempoolWindowRejectionExpiryEvictionAndTxStatusAPI(t *testing.T) {
	tn, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkTestnet,
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	tn.BaseTime = 1770000000

	h := tn.Handler()
	mkBootTx := func(kp *ncrypto.KeyPair, ep uint64, nonce uint64, tag string) *ledger.Tx {
		archH := ncrypto.DomainHash("arch", []byte(tag))
		weightR := ncrypto.DomainHash("weight", []byte(tag))
		nHash := ncrypto.DomainHash("nonce", []byte(tag))
		tier := tn.Chain.Policy.Tier.TierID
		diff, _, err := tn.Chain.ActiveEpoch.RequiredFreeEntryDifficulty(tn.Chain.BootstrapDifficultyBits)
		if err != nil {
			t.Fatal(err)
		}
		ch := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr:  kp.Address,
			Tier:       tier,
			Epoch:      ep,
			ArchHash:   archH,
			WeightRoot: weightR,
			Nonce:      nHash,
		})
		ticket := protocol.MineGenesisTicket(kp.Address, ep, tier, ch, diff)
		sc, err := ncrypto.SignCommitment(kp, tier, ep, 0, ch)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := ledger.NewBootstrapCommitTx(kp, sc, &ticket, 0, nonce)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}

	submit := func(tx *ledger.Tx) *httptest.ResponseRecorder {
		raw, err := p2p.EncodeTx(tx)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{"tx_base64": base64.StdEncoding.EncodeToString(raw)})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/api/tx/submit", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	getTx := func(id string) TxStatusRecord {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/tx?id="+id, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/tx?id=%s failed: %d %s", id, rec.Code, rec.Body.String())
		}
		var out TxStatusRecord
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 1. Valid in-window commit -> pending -> included
	kp1, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("m1", []byte("1")))
	tx1 := mkBootTx(kp1, 1, 0, "valid-ep1")
	if rec := submit(tx1); rec.Code != http.StatusOK {
		t.Fatalf("submit valid tx1: %d %s", rec.Code, rec.Body.String())
	}
	if st := getTx(tx1.ID().Hex()); st.Status != "pending" {
		t.Fatalf("expected tx1 status=pending, got %+v", st)
	}
	if _, err := tn.ProduceBlocks(1); err != nil {
		t.Fatal(err)
	}
	if st := getTx(tx1.ID().Hex()); st.Status != "included" || st.BlockHeight != 1 {
		t.Fatalf("expected tx1 status=included at height 1, got %+v", st)
	}

	// 2. Advance past H_commit (blocks 2..3 -> height=3 == H_commit; next block is 4 > H_commit)
	if _, err := tn.ProduceBlocks(2); err != nil {
		t.Fatal(err)
	}
	kp2, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("m2", []byte("2")))
	lateTx := mkBootTx(kp2, 1, 0, "late-ep1")
	if rec := submit(lateTx); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting late commit after H_commit, got %d %s", rec.Code, rec.Body.String())
	}
	if len(tn.Chain.Mempool) != 0 {
		t.Fatalf("late commit leaked into mempool: len=%d", len(tn.Chain.Mempool))
	}
	if st := getTx(lateTx.ID().Hex()); st.Status != "rejected" || !strings.Contains(st.Reason, "closed") {
		t.Fatalf("expected rejected tx status with window-closed reason, got %+v", st)
	}

	// 3. Adversarial ApplyBlock mempool eviction: simulate a stale commit already in mempool crossing H_commit
	follower, err := NewDevnetNodeWithConfig(Config{Network: NetworkTestnet, DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	// Replay blocks 1..2 on follower (height=2), then put kp2's Epoch 1 commit into follower mempool
	for i := 1; i <= 2; i++ {
		if err := follower.Chain.ApplyBlock(tn.Chain.Blocks[i]); err != nil {
			t.Fatalf("follower apply block %d: %v", i, err)
		}
	}
	if err := follower.Chain.SubmitTx(lateTx); err != nil {
		t.Fatalf("follower admit tx at height 2 (< H_commit=3): %v", err)
	}
	if len(follower.Chain.Mempool) != 1 {
		t.Fatalf("expected 1 mempool tx before H_commit")
	}
	// Block 3 (H_commit) does NOT include lateTx -> next block is #4 > H_commit -> ApplyBlock MUST evict lateTx!
	if err := follower.Chain.ApplyBlock(tn.Chain.Blocks[3]); err != nil {
		t.Fatalf("follower apply block 3: %v", err)
	}
	if len(follower.Chain.Mempool) != 0 {
		t.Fatalf("zombie mempool tx was NOT evicted after H_commit: len=%d", len(follower.Chain.Mempool))
	}
	if len(follower.Chain.LastDroppedTxs) != 1 || follower.Chain.LastDroppedTxs[0].TxID != lateTx.ID() {
		t.Fatalf("expected LastDroppedTxs to record evicted lateTx, got %+v", follower.Chain.LastDroppedTxs)
	}
}

// TestBrainProvenanceEndpointAttestsCommittedFacts verifies GET /api/brain/provenance
// returns network_id, genesis_hash, height, and a verifiable ML-DSA-65 attestation
// under ContextBrainProvenance (strictly separated from tx signing contexts).
func TestBrainProvenanceEndpointAttestsCommittedFacts(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()

	rec := httptest.NewRecorder()
	dn.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/brain/provenance", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/brain/provenance failed: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Network     string                      `json:"network"`
		NetworkID   string                      `json:"network_id"`
		GenesisHash string                      `json:"genesis_hash"`
		Attestation *BrainProvenanceAttestation `json:"attestation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Network != NetworkDevnet || out.NetworkID == "" || out.GenesisHash == "" || out.Attestation == nil {
		t.Fatalf("missing provenance fields: %+v", out)
	}
	if out.Attestation.Context != ContextBrainProvenance {
		t.Fatalf("unexpected attestation context %q", out.Attestation.Context)
	}
	pub, err := hex.DecodeString(out.Attestation.SignerPubKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	dig, err := hex.DecodeString(out.Attestation.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := hex.DecodeString(out.Attestation.SignatureHex)
	if err != nil {
		t.Fatal(err)
	}
	if err := ncrypto.Verify(pub, ContextBrainProvenance, dig, sig); err != nil {
		t.Fatalf("provenance ML-DSA-65 attestation failed verification: %v", err)
	}
}

// TestDashboardEscapesQuotes verifies node/dashboard.go's esc() helper escapes
// double and single quotes in addition to &, <, > so attribute contexts are safe.
func TestDashboardEscapesQuotes(t *testing.T) {
	if !strings.Contains(dashboardHTML, `.replace(/"/g,'&quot;').replace(/'/g,'&#39;')`) {
		t.Fatalf("dashboard esc() must escape double and single quotes")
	}
}

// TestInferenceEndpointsRejectCrossOriginAndBadHost verifies /v1/chat/completions
// and /api/brain/infer are protected by the same CSRF/Origin/Host/Content-Type
// middleware as state-changing endpoints so external sites cannot burn local CPU.
func TestInferenceEndpointsRejectCrossOriginAndBadHost(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	h := dn.Handler()

	for _, ep := range []string{"/v1/chat/completions", "/api/brain/infer"} {
		// Cross-origin POST -> 403
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090"+ep, strings.NewReader(`{"prompt":"hi"}`))
		req.Header.Set("Origin", "https://evil.example")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s cross-origin POST: got %d, want 403 (%s)", ep, rec.Code, rec.Body.String())
		}

		// DNS rebinding Host -> 403
		req2 := httptest.NewRequest(http.MethodPost, "http://attacker.example:8090"+ep, strings.NewReader(`{"prompt":"hi"}`))
		req2.Host = "attacker.example:8090"
		req2.Header.Set("Content-Type", "application/json")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("%s DNS rebinding Host: got %d, want 403 (%s)", ep, rec2.Code, rec2.Body.String())
		}

		// text/plain simple POST -> 415
		req3 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090"+ep, strings.NewReader(`{"prompt":"hi"}`))
		req3.Header.Set("Content-Type", "text/plain")
		rec3 := httptest.NewRecorder()
		h.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("%s text/plain POST: got %d, want 415 (%s)", ep, rec3.Code, rec3.Body.String())
		}
	}
}
