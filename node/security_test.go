package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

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
	comm, _, _ := testPublicGenesisCommittee(t, "p0-csrf-security")
	tn, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkTestnet,
		GenesisAnchor:    "noegesis-security-test",
		GenesisCommittee: comm,
		DataDir:          t.TempDir(),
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

	// 3. Even same-origin / non-browser requests to ALL removed custodial endpoints MUST return 404/405
	//    on BOTH testnet AND devnet (Consensus Invariant #8: zero devnet exception!).
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatalf("init devnet: %v", err)
	}
	defer dn.Close()
	removedCustodial := []string{
		"/api/miner/bootstrap_commit",
		"/api/miner/commit",
		"/api/miner/reveal",
		"/api/miner/train_epoch",
		"/api/block/produce",
		"/api/tx/transfer",
		"/api/validator/stake",
		"/api/validator/unstake",
	}
	for _, target := range []struct {
		name string
		h    http.Handler
	}{{"testnet", h}, {"devnet", dn.Handler()}} {
		for _, ep := range removedCustodial {
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090"+ep, bytes.NewBufferString(evilPayload))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			target.h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("expected 404/405 for removed custodial %s POST %s, got %d (%s)", target.name, ep, rec.Code, rec.Body.String())
			}
		}
	}
	if tn.Chain.MempoolCount() != 0 || tn.Chain.ActiveEpochFreeSlotsUsed() != 0 {
		t.Fatalf("blocked custodial requests mutated mempool=%d or free_slots=%d", tn.Chain.MempoolCount(), tn.Chain.ActiveEpochFreeSlotsUsed())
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
		Network:          NetworkTestnet,
		GenesisCommittee: comm,
		CORSOrigins:      []string{"*", "https://trusted.example"},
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
	reqBits, _, err := tn.Chain.ActiveEpochRequiredFreeEntryDifficulty()
	if err != nil {
		t.Fatal(err)
	}
	tierID := tn.Chain.Policy().Tier.TierID
	ep := tn.Chain.ActiveEpochNumber()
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
		RealityFeeds: map[string]string{
			"arxiv":  "https://export.arxiv.org/api/query",
			"github": "https://github.com/noegesis/noegesis/commits.atom",
		},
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
	comm, _, valKeyPath := testPublicGenesisCommittee(t, "p0-mempool-window")
	tn, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkTestnet,
		GenesisCommittee:       comm,
		ValidatorKeyFile:       valKeyPath,
		InitValidatorSignState: true,
		DataDir:                t.TempDir(),
		RealityFeeds: map[string]string{
			"arxiv":  "https://export.arxiv.org/api/query",
			"github": "https://github.com/noegesis/noegesis/commits.atom",
		},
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
		tier := tn.Chain.Policy().Tier.TierID
		diff, _, err := tn.Chain.ActiveEpochRequiredFreeEntryDifficulty()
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
	if tn.Chain.MempoolCount() != 0 {
		t.Fatalf("late commit leaked into mempool: len=%d", tn.Chain.MempoolCount())
	}
	if st := getTx(lateTx.ID().Hex()); st.Status != "rejected" || !strings.Contains(st.Reason, "closed") {
		t.Fatalf("expected rejected tx status with window-closed reason, got %+v", st)
	}

	// 3. Adversarial ApplyBlock mempool eviction: simulate a stale commit already in mempool crossing H_commit
	follower, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkTestnet,
		GenesisCommittee: comm,
		DataDir:          t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	// Replay blocks 1..2 on follower (height=2), then put kp2's Epoch 1 commit into follower mempool
	for i := 1; i <= 2; i++ {
		if err := follower.Chain.ApplyBlock(tn.Chain.BlocksSnapshot()[i]); err != nil {
			t.Fatalf("follower apply block %d: %v", i, err)
		}
	}
	if err := follower.Chain.SubmitTx(lateTx); err != nil {
		t.Fatalf("follower admit tx at height 2 (< H_commit=3): %v", err)
	}
	if follower.Chain.MempoolCount() != 1 {
		t.Fatalf("expected 1 mempool tx before H_commit")
	}
	// Block 3 (H_commit) does NOT include lateTx -> next block is #4 > H_commit -> ApplyBlock MUST evict lateTx!
	if err := follower.Chain.ApplyBlock(tn.Chain.BlocksSnapshot()[3]); err != nil {
		t.Fatalf("follower apply block 3: %v", err)
	}
	if follower.Chain.MempoolCount() != 0 {
		t.Fatalf("zombie mempool tx was NOT evicted after H_commit: len=%d", follower.Chain.MempoolCount())
	}
	if len(follower.Chain.LastDroppedTxs) != 1 || follower.Chain.LastDroppedTxs[0].TxID != lateTx.ID() {
		t.Fatalf("expected LastDroppedTxs to record evicted lateTx, got %+v", follower.Chain.LastDroppedTxs)
	}
}

// TestBrainProvenanceEndpointProvidesClientVerifiableChainProofWithoutSigning
// verifies P0 #6 (SPEC-003 §5.3 & AGENTS.md §2.8):
//  1. GET /api/brain/provenance NEVER signs with the node's validator or identity key
//     (returns no "attestation" field).
//  2. Instead it returns raw on-chain artifacts (finalized_header_hex, commit_tx_base64,
//     reveal_tx_base64, and finalized_qc when BFT is active) that a client can
//     independently verify without trusting the HTTP node.
func TestBrainProvenanceEndpointProvidesClientVerifiableChainProofWithoutSigning(t *testing.T) {
	dn, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                t.TempDir(),
		ValidatorSeed:          "prov-consensus-key-must-never-sign-http",
		BFTCommitteeSeeds:      []string{"prov-consensus-key-must-never-sign-http"},
		InitValidatorSignState: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	dn.BaseTime = 1770000000

	// Run a real client-signed Epoch 1 breakthrough so Gen #1 has on-chain TxCommit + TxReveal + H_final block.
	sum := clientTrainAndRunEpoch(t, dn, "Alice", "unigram")
	if !sum.Ratcheted {
		t.Fatalf("expected Epoch 1 breakthrough, got %+v", sum)
	}

	rec := httptest.NewRecorder()
	dn.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/brain/provenance?gen=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/brain/provenance failed: %d %s", rec.Code, rec.Body.String())
	}

	var rawMap map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatal(err)
	}
	if _, hasAtt := rawMap["attestation"]; hasAtt {
		t.Fatalf("P0 #6 violated: GET /api/brain/provenance MUST NOT return node-signed attestation")
	}

	type mpDTO struct {
		Index     int      `json:"index"`
		LeafCount int      `json:"leaf_count"`
		Siblings  []string `json:"siblings"`
		IsRight   []bool   `json:"is_right"`
	}
	var out struct {
		VerificationStatus   string `json:"verification_status"`
		Network              string `json:"network"`
		NetworkID            string `json:"network_id"`
		GenesisHash          string `json:"genesis_hash"`
		PolicyHash           string `json:"policy_hash"`
		ArchHash             string `json:"arch_hash"`
		WeightRoot           string `json:"weight_root"`
		CommitTxID           string `json:"commit_tx_id"`
		CommitBlockHeight    uint64 `json:"commit_block_height"`
		CommitBlockHash      string `json:"commit_block_hash"`
		CommitBlockHeaderHex string `json:"commit_block_header_hex"`
		CommitTxBase64       string `json:"commit_tx_base64"`
		CommitTxProof        *mpDTO `json:"commit_tx_proof"`
		RevealTxID           string `json:"reveal_tx_id"`
		RevealBlockHeight    uint64 `json:"reveal_block_height"`
		RevealBlockHash      string `json:"reveal_block_hash"`
		RevealBlockHeaderHex string `json:"reveal_block_header_hex"`
		RevealTxBase64       string `json:"reveal_tx_base64"`
		RevealTxProof        *mpDTO `json:"reveal_tx_proof"`
		FinalizedBlockHeight uint64 `json:"finalized_block_height"`
		FinalizedBlockHash   string `json:"finalized_block_hash"`
		FinalizedHeaderHex   string `json:"finalized_header_hex"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.VerificationStatus != "unverified_node_response" {
		t.Fatalf("expected verification_status=unverified_node_response, got %q", out.VerificationStatus)
	}
	if out.Network != NetworkDevnet || out.NetworkID == "" || out.GenesisHash == "" || out.PolicyHash == "" {
		t.Fatalf("missing chain anchor fields: %+v", out)
	}
	if out.CommitTxBase64 == "" || out.RevealTxBase64 == "" || out.FinalizedHeaderHex == "" ||
		out.CommitBlockHeaderHex == "" || out.CommitTxProof == nil ||
		out.RevealBlockHeaderHex == "" || out.RevealTxProof == nil {
		t.Fatalf("missing client-verifiable chain proof artifacts (including commit/reveal TxRoot proofs): %+v", out)
	}

	// Client-side Step 1: Verify BlockHeader hash and baseline roots from raw finalized_header_hex.
	hdrBytes, err := hex.DecodeString(out.FinalizedHeaderHex)
	if err != nil {
		t.Fatalf("decode finalized_header_hex: %v", err)
	}
	computedHdrHash := ncrypto.DomainHash(ledger.DomainBlockHeader, hdrBytes).Hex()
	if computedHdrHash != out.FinalizedBlockHash {
		t.Fatalf("client header hash mismatch: computed %s != reported %s", computedHdrHash, out.FinalizedBlockHash)
	}
	decFinalHdr, err := ledger.DecodeBlockHeader(hdrBytes)
	if err != nil {
		t.Fatalf("decode finalized_header_hex: %v", err)
	}
	if decFinalHdr.BaselineArchHash.Hex() != out.ArchHash || decFinalHdr.BaselineWeightRoot.Hex() != out.WeightRoot {
		t.Fatalf("client header baseline roots do not match reported ArchHash/WeightRoot")
	}

	// Client-side Step 2: Decode and cryptographically verify both on-chain ML-DSA-65 transactions,
	// verify their TxRoot Merkle inclusion proofs against commit/reveal block headers,
	// and assert the reveal's brain + nonce match the pre-cutoff blind commitment C_i.
	verifyTxInclusion := func(label, hdrHex, blkHash string, txID ncrypto.Hash, proof *mpDTO) {
		t.Helper()
		hb, err := hex.DecodeString(hdrHex)
		if err != nil {
			t.Fatalf("%s decode header hex: %v", label, err)
		}
		if ncrypto.DomainHash(ledger.DomainBlockHeader, hb).Hex() != blkHash {
			t.Fatalf("%s header hash mismatch", label)
		}
		decHdr, err := ledger.DecodeBlockHeader(hb)
		if err != nil {
			t.Fatalf("%s decode header: %v", label, err)
		}
		sibs := make([]ncrypto.Hash, len(proof.Siblings))
		for i, s := range proof.Siblings {
			sb, err := hex.DecodeString(s)
			if err != nil || len(sb) != 32 {
				t.Fatalf("%s bad sibling[%d]: %v", label, i, err)
			}
			copy(sibs[i][:], sb)
		}
		mp := &ncrypto.MerkleProof{
			Index:     proof.Index,
			LeafCount: proof.LeafCount,
			Siblings:  sibs,
			IsRight:   proof.IsRight,
		}
		if !ncrypto.VerifyMerkleProofAt(decHdr.TxRoot, txID, mp.Index, int(decHdr.TxCount), mp) {
			t.Fatalf("%s TxRoot Merkle inclusion proof failed", label)
		}
	}

	rawCommit, err := base64.StdEncoding.DecodeString(out.CommitTxBase64)
	if err != nil {
		t.Fatal(err)
	}
	commitTx, err := p2p.DecodeTx(rawCommit)
	if err != nil {
		t.Fatalf("decode commit_tx: %v", err)
	}
	if err := ledger.VerifyTx(commitTx); err != nil {
		t.Fatalf("client VerifyTx(commit_tx) failed: %v", err)
	}
	if commitTx.ID().Hex() != out.CommitTxID {
		t.Fatalf("commit_tx ID mismatch: %s != %s", commitTx.ID().Hex(), out.CommitTxID)
	}
	verifyTxInclusion("commit", out.CommitBlockHeaderHex, out.CommitBlockHash, commitTx.ID(), out.CommitTxProof)

	rawReveal, err := base64.StdEncoding.DecodeString(out.RevealTxBase64)
	if err != nil {
		t.Fatal(err)
	}
	revealTx, err := p2p.DecodeTx(rawReveal)
	if err != nil {
		t.Fatalf("decode reveal_tx: %v", err)
	}
	if err := ledger.VerifyTx(revealTx); err != nil {
		t.Fatalf("client VerifyTx(reveal_tx) failed: %v", err)
	}
	if revealTx.ID().Hex() != out.RevealTxID {
		t.Fatalf("reveal_tx ID mismatch: %s != %s", revealTx.ID().Hex(), out.RevealTxID)
	}
	verifyTxInclusion("reveal", out.RevealBlockHeaderHex, out.RevealBlockHash, revealTx.ID(), out.RevealTxProof)
	expectedCommit := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  revealTx.Reveal.MinerAddr,
		Tier:       revealTx.Reveal.Tier,
		Epoch:      revealTx.Reveal.Epoch,
		ArchHash:   revealTx.Reveal.Brain.ArchHash(),
		WeightRoot: revealTx.Reveal.Brain.WeightRoot(),
		Nonce:      revealTx.Reveal.Nonce,
	})
	if expectedCommit != commitTx.Commitment.Commitment {
		t.Fatalf("client blind commitment check failed: reveal does not match pre-cutoff commit")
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

// TestP0_6_MutatingChainGetterReturnsDoesNotMutateChainState verifies Architect P0 #6
// (Consensus Invariant #5): mutating structs, slices, or nested pointers returned by
// ANY exported getter on ledger.Chain MUST NOT alter live chain state or StateRoot.
func TestP0_6_MutatingChainGetterReturnsDoesNotMutateChainState(t *testing.T) {
	dn, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                t.TempDir(),
		ValidatorSeed:          "p06-getter-val",
		BFTCommitteeSeeds:      []string{"p06-getter-val"},
		InitValidatorSignState: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()

	// Submit a valid tx to mempool so MempoolSnapshot() is non-empty too.
	aliceKP, err := DevnetDemoKeyPair("Alice")
	if err != nil {
		t.Fatal(err)
	}
	carolKP, err := DevnetDemoKeyPair("Carol")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 10*protocol.NoetsPerNOE, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dn.Chain.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}

	rootBefore := dn.Chain.ComputeStateRoot()
	tipHashBefore := dn.Chain.Tip().Hash()
	valHashBefore := dn.Chain.Validators().Hash()
	baseArchBefore := dn.Chain.ActiveEpochBaseline().ArchHash()
	baseWeightBefore := dn.Chain.ActiveEpochBaseline().WeightRoot()
	memSnapBefore := dn.Chain.MempoolSnapshot()
	if len(memSnapBefore) != 1 {
		t.Fatalf("expected 1 mempool tx, got %d", len(memSnapBefore))
	}
	memTxIDBefore := memSnapBefore[0].ID()

	// Aggressively mutate EVERY exported getter's returned value!
	if vs := dn.Chain.Validators(); vs != nil && len(vs.Validators) > 0 {
		vs.Validators[0].VotingPower = 999_999_999
		vs.Validators[0].ProposerPriority = -123456
		if len(vs.Validators[0].PubKey) > 0 {
			vs.Validators[0].PubKey[0] ^= 0xFF
		}
		vs.TotalPower = 1
	}
	if bvs := dn.Chain.BootstrapValidators(); bvs != nil && len(bvs.Validators) > 0 {
		bvs.Validators[0].VotingPower = 1
	}
	if tip := dn.Chain.Tip(); tip != nil {
		tip.Header.Height = 999
		tip.Header.StateRoot[0] ^= 0xFF
		if len(tip.ProposerPubKey) > 0 {
			tip.ProposerPubKey[0] ^= 0xFF
		}
	}
	if b0, ok := dn.Chain.BlockAt(0); ok && b0 != nil {
		b0.Header.Height = 777
		b0.Header.Epoch = 99
	}
	if snaps := dn.Chain.BlocksSnapshot(); len(snaps) > 0 {
		snaps[0].Header.Height = 555
		snaps[0] = nil
	}
	if mp := dn.Chain.MempoolSnapshot(); len(mp) > 0 {
		mp[0].Amount = 0
		mp[0].Fee = 0
		if len(mp[0].Signature) > 0 {
			mp[0].Signature[0] ^= 0xFF
		}
	}
	if base := dn.Chain.ActiveEpochBaseline(); base != nil {
		base.Name = "CORRUPTED"
		if base.Program != nil && len(base.Program.RegisterDims) > 0 {
			base.Program.RegisterDims[0] = 99999
		}
		if base.Weights != nil && len(base.Weights.Tensors) > 0 && len(base.Weights.Tensors[0].Values) > 0 {
			base.Weights.Tensors[0].Values[0] ^= 0x7FFFFFFF
		}
	}
	if man := dn.Chain.ActiveEpochBaselineManifest(); man != nil {
		man.Name = "CORRUPTED"
		if len(man.ChunkHashes) > 0 {
			man.ChunkHashes[0][0] ^= 0xFF
		}
	}

	// Verify ZERO live chain state changed!
	if got := dn.Chain.ComputeStateRoot(); got != rootBefore {
		t.Fatalf("StateRoot mutated via getter return value: before=%s after=%s", rootBefore.Short(), got.Short())
	}
	if got := dn.Chain.Tip().Hash(); got != tipHashBefore {
		t.Fatalf("Tip block hash mutated via getter return value: before=%s after=%s", tipHashBefore.Short(), got.Short())
	}
	if got := dn.Chain.Validators().Hash(); got != valHashBefore {
		t.Fatalf("Validators mutated via getter return value: before=%s after=%s", valHashBefore.Short(), got.Short())
	}
	if got := dn.Chain.ActiveEpochBaseline().ArchHash(); got != baseArchBefore {
		t.Fatalf("Baseline ArchHash mutated via getter return value")
	}
	if got := dn.Chain.ActiveEpochBaseline().WeightRoot(); got != baseWeightBefore {
		t.Fatalf("Baseline WeightRoot mutated via getter return value")
	}
	if mpAfter := dn.Chain.MempoolSnapshot(); len(mpAfter) != 1 || mpAfter[0].ID() != memTxIDBefore {
		t.Fatalf("Mempool tx mutated via MempoolSnapshot return value")
	}
	if err := dn.Chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain failed after getter mutations: %v", err)
	}

	// Round-5 #9 extended write-aliasing coverage:
	// 1. DevnetNode MUST NOT export a mutable Store field (unexported `store`).
	if f, ok := reflect.TypeOf(DevnetNode{}).FieldByName("Store"); ok && f.IsExported() {
		t.Fatalf("DevnetNode.Store must be unexported (Consensus Invariant #5)")
	}

	// 2. ProduceBlocks through an entire epoch + H_exam+1 so FullExam, CanaryExam,
	//    EpochHistory, and ProduceBlocks return values are all populated.
	produced, err := dn.ProduceBlocks(16)
	if err != nil {
		t.Fatalf("ProduceBlocks(16): %v", err)
	}
	if len(produced) != 16 {
		t.Fatalf("expected 16 produced blocks, got %d", len(produced))
	}
	rootAfter16 := dn.Chain.ComputeStateRoot()
	tipHashAfter16 := dn.Chain.Tip().Hash()
	epHistBefore := dn.Chain.EpochHistorySnapshot()
	if len(epHistBefore) < 1 {
		t.Fatalf("expected >= 1 finalized epoch in EpochHistorySnapshot after 16 blocks")
	}
	ep0BurnBefore := epHistBefore[0].TotalBurnedInEpoch
	ep0BaseBefore := epHistBefore[0].BaselineAfterName
	fullExamBefore := dn.Chain.ActiveEpochFullExam()
	if fullExamBefore == nil || len(fullExamBefore.Tokens) == 0 {
		t.Fatalf("expected non-empty ActiveEpochFullExam at height 16 (Epoch 2 after H_exam+1)")
	}
	fullExamHashBefore := fullExamBefore.Hash()
	canaryExamBefore := dn.Chain.ActiveEpochCanaryExam()
	if canaryExamBefore == nil || len(canaryExamBefore.Tokens) == 0 {
		t.Fatalf("expected non-empty ActiveEpochCanaryExam at height 16")
	}
	canaryExamHashBefore := canaryExamBefore.Hash()

	// Mutate ProduceBlocks returned slice & blocks aggressively
	for i := range produced {
		produced[i].Header.Height = 99999
		produced[i].Header.StateRoot[0] ^= 0xFF
		if len(produced[i].ProposerSig) > 0 {
			produced[i].ProposerSig[0] ^= 0xFF
		}
		if len(produced[i].Txs) > 0 {
			produced[i].Txs[0].Amount = 0
		}
		produced[i] = nil
	}
	// Mutate EpochHistorySnapshot & EpochSummaryAt
	epHistMut := dn.Chain.EpochHistorySnapshot()
	epHistMut[0].TotalBurnedInEpoch = 999_999_999
	epHistMut[0].BaselineAfterName = "CORRUPTED"
	epHistMut[0] = nil
	if s0, ok := dn.Chain.EpochSummaryAt(0); ok && s0 != nil {
		s0.TotalBurnedInEpoch = 888_888_888
		s0.BaselineAfterName = "CORRUPTED2"
	}
	// Mutate ActiveEpochFullExam & ActiveEpochCanaryExam
	fullMut := dn.Chain.ActiveEpochFullExam()
	fullMut.Name = "CORRUPTED"
	fullMut.Tokens[0] ^= 0xFF
	canaryMut := dn.Chain.ActiveEpochCanaryExam()
	canaryMut.Name = "CORRUPTED"
	canaryMut.Tokens[0] ^= 0xFF

	// Verify live chain state is completely unaffected
	if got := dn.Chain.ComputeStateRoot(); got != rootAfter16 {
		t.Fatalf("StateRoot mutated after ProduceBlocks/EpochHistory/Exam mutations")
	}
	if got := dn.Chain.Tip().Hash(); got != tipHashAfter16 {
		t.Fatalf("Tip block hash mutated after ProduceBlocks return mutation")
	}
	epHistAfter := dn.Chain.EpochHistorySnapshot()
	if epHistAfter[0].TotalBurnedInEpoch != ep0BurnBefore || epHistAfter[0].BaselineAfterName != ep0BaseBefore {
		t.Fatalf("EpochHistory mutated via getter return value")
	}
	if got := dn.Chain.ActiveEpochFullExam().Hash(); got != fullExamHashBefore {
		t.Fatalf("ActiveEpochFullExam mutated via getter return value")
	}
	if got := dn.Chain.ActiveEpochCanaryExam().Hash(); got != canaryExamHashBefore {
		t.Fatalf("ActiveEpochCanaryExam mutated via getter return value")
	}
	if err := dn.Chain.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain failed after ProduceBlocks/EpochHistory/Exam mutations: %v", err)
	}

	// 3. ApplyBlock clones input before storing: mutating caller's *Block after ApplyBlock
	//    must NOT corrupt the follower chain.
	follower, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                t.TempDir(),
		ValidatorSeed:          "p06-getter-val",
		BFTCommitteeSeeds:      []string{"p06-getter-val"},
		InitValidatorSignState: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer follower.Close()
	blk1, ok := dn.Chain.BlockAt(1)
	if !ok {
		t.Fatal("BlockAt(1) missing")
	}
	blk1OrigHash := blk1.Hash()
	if err := follower.Chain.ApplyBlock(blk1); err != nil {
		t.Fatalf("follower ApplyBlock(1): %v", err)
	}
	blk1.Header.Height = 77777
	blk1.Header.StateRoot[0] ^= 0xFF
	if len(blk1.ProposerSig) > 0 {
		blk1.ProposerSig[0] ^= 0xFF
	}
	if got := follower.Chain.Tip().Hash(); got != blk1OrigHash {
		t.Fatalf("ApplyBlock stored caller's mutable pointer: tip hash=%s want=%s", got.Short(), blk1OrigHash.Short())
	}
	if err := follower.Chain.VerifyChain(); err != nil {
		t.Fatalf("follower VerifyChain failed after mutating ApplyBlock input: %v", err)
	}

	// 4. EnableBFT MUST be rejected once Height() > 0.
	attackerKP, err := ValidatorKeyFromSeed("p06-attacker-val")
	if err != nil {
		t.Fatal(err)
	}
	attackerVS, err := ledger.NewValidatorSet([]ledger.Validator{{
		Address:     attackerKP.Address,
		PubKey:      attackerKP.PublicKeyBytes(),
		VotingPower: 100 * protocol.NoetsPerNOE,
	}})
	if err != nil {
		t.Fatal(err)
	}
	valHashBeforeEnable := follower.Chain.Validators().Hash()
	if err := follower.Chain.EnableBFT(attackerVS); err == nil {
		t.Fatalf("EnableBFT succeeded at height %d (> 0); must return error", follower.Chain.Height())
	}
	if got := follower.Chain.Validators().Hash(); got != valHashBeforeEnable {
		t.Fatalf("rejected EnableBFT at height > 0 mutated live Validators")
	}
}

type failingDeadlineSSEWriter struct {
	header      http.Header
	status      int
	deadlineSet bool
}

func (w *failingDeadlineSSEWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *failingDeadlineSSEWriter) WriteHeader(code int) { w.status = code }
func (w *failingDeadlineSSEWriter) Write(p []byte) (int, error) {
	return 0, errors.New("simulated stalled SSE write timeout")
}
func (w *failingDeadlineSSEWriter) Flush() {}
func (w *failingDeadlineSSEWriter) SetWriteDeadline(_ time.Time) error {
	w.deadlineSet = true
	return nil
}

// TestP1_9_ValidatorSeedRejectsRawHexAndKeyFileRequires0600 verifies Architect P1 #9:
//  1. -validator-seed / ValidatorKeyFromSeed rejects raw 64-hex private seeds (accepts demo labels only).
//  2. ValidatorKeyFromFile rejects world/group-readable key files (e.g. 0644) and accepts 0600 files.
func TestP1_9_ValidatorSeedRejectsRawHexAndKeyFileRequires0600(t *testing.T) {
	rawHex := strings.Repeat("ab", 32)
	if _, err := ValidatorKeyFromSeed(rawHex); !errors.Is(err, ErrRawSeedForbiddenInFlag) {
		t.Fatalf("ValidatorKeyFromSeed(64-hex) = %v, want ErrRawSeedForbiddenInFlag", err)
	}
	if _, err := ValidatorKeyFromSeed("0x" + rawHex); !errors.Is(err, ErrRawSeedForbiddenInFlag) {
		t.Fatalf("ValidatorKeyFromSeed(0x+64-hex) = %v, want ErrRawSeedForbiddenInFlag", err)
	}
	if _, err := ValidatorKeyFromSeed("demo-validator-1"); err != nil {
		t.Fatalf("ValidatorKeyFromSeed(demo label) failed: %v", err)
	}

	dir := t.TempDir()
	securePath := filepath.Join(dir, "secure.key")
	if err := os.WriteFile(securePath, []byte(rawHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if kp, err := ValidatorKeyFromFile(securePath); err != nil || kp == nil {
		t.Fatalf("ValidatorKeyFromFile(0600) failed: kp=%v err=%v", kp, err)
	}

	// Round-5 #10: fstat rejects non-regular files (directories).
	if _, err := ValidatorKeyFromFile(dir); !errors.Is(err, ErrInsecureKeyFileOwner) {
		t.Fatalf("ValidatorKeyFromFile(directory) = %v, want ErrInsecureKeyFileOwner", err)
	}

	// Round-8 P2 #12: Unix POSIX permission, UID, O_NOFOLLOW (symlink), O_NONBLOCK (FIFO),
	// and node-identity.json hardening assertions; explicitly t.Skip on Windows.
	t.Run("unix_key_file_permissions_uid_nofollow_nonblock_and_node_identity", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX file mode (0600), UID ownership, O_NOFOLLOW, and O_NONBLOCK FIFO checks are not enforced on Windows")
		}
		insecurePath := filepath.Join(dir, "insecure.key")
		if err := os.WriteFile(insecurePath, []byte(rawHex+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Ensure exact 0644 regardless of umask.
		if err := os.Chmod(insecurePath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidatorKeyFromFile(insecurePath); !errors.Is(err, ErrInsecureKeyFilePermissions) {
			t.Fatalf("ValidatorKeyFromFile(0644) = %v, want ErrInsecureKeyFilePermissions", err)
		}
		if err := checkKeyFileUID(uint32(os.Geteuid())+1, os.Geteuid(), securePath); !errors.Is(err, ErrInsecureKeyFileOwner) {
			t.Fatalf("checkKeyFileUID(mismatched) = %v, want ErrInsecureKeyFileOwner", err)
		}
		if err := checkKeyFileUID(uint32(os.Geteuid()), os.Geteuid(), securePath); err != nil {
			t.Fatalf("checkKeyFileUID(matching) failed: %v", err)
		}

		// O_NOFOLLOW must reject a symlink even when pointing to a valid 0600 key file.
		symlinkPath := filepath.Join(dir, "symlink.key")
		if err := os.Symlink(securePath, symlinkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := ValidatorKeyFromFile(symlinkPath); !errors.Is(err, ErrInsecureKeyFileOwner) {
			t.Fatalf("ValidatorKeyFromFile(symlink) = %v, want ErrInsecureKeyFileOwner", err)
		}

		// O_NONBLOCK must reject a FIFO immediately without hanging on open().
		fifoPath := filepath.Join(dir, "hang.fifo")
		if err := createTestFIFO(fifoPath); err != nil {
			t.Fatalf("mkfifo: %v", err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := ValidatorKeyFromFile(fifoPath)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrInsecureKeyFileOwner) {
				t.Fatalf("ValidatorKeyFromFile(FIFO) = %v, want ErrInsecureKeyFileOwner", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("ValidatorKeyFromFile(FIFO) blocked instead of failing immediately with O_NONBLOCK")
		}

		// node-identity.json must enforce the exact same 0600/UID/O_NOFOLLOW/O_NONBLOCK checks.
		idDir := t.TempDir()
		ds := &DiskStore{Dir: idDir}
		if _, _, err := ds.LoadOrCreateNodeIdentity(); err != nil {
			t.Fatalf("initial LoadOrCreateNodeIdentity: %v", err)
		}
		idPath := filepath.Join(idDir, nodeIdentityFile)
		if err := os.Chmod(idPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ds.LoadOrCreateNodeIdentity(); !errors.Is(err, ErrInsecureKeyFilePermissions) {
			t.Fatalf("LoadOrCreateNodeIdentity(0644) = %v, want ErrInsecureKeyFilePermissions", err)
		}
		if err := os.Chmod(idPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ds.LoadOrCreateNodeIdentity(); err != nil {
			t.Fatalf("LoadOrCreateNodeIdentity(0600 restored) failed: %v", err)
		}

		// Symlink node-identity.json must be rejected.
		symDir := t.TempDir()
		if err := os.Symlink(idPath, filepath.Join(symDir, nodeIdentityFile)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := (&DiskStore{Dir: symDir}).LoadOrCreateNodeIdentity(); !errors.Is(err, ErrInsecureKeyFileOwner) {
			t.Fatalf("LoadOrCreateNodeIdentity(symlink) = %v, want ErrInsecureKeyFileOwner", err)
		}
	})
}

// TestP1_10_SlowlorisBodyReadTimeoutTerminatesStalledPOST verifies Round-5 #10:
// the node HTTP middleware sets a read deadline on POST request bodies so a
// Slowloris attacker who sends headers and stalls mid-body is terminated promptly.
func TestP1_10_SlowlorisBodyReadTimeoutTerminatesStalledPOST(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	dn.bodyReadTimeout = 250 * time.Millisecond

	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	hostAddr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", hostAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	req := "POST /api/tx/submit HTTP/1.1\r\n" +
		"Host: " + hostAddr + "\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 2048\r\n" +
		"\r\n{\"tx_base64\":\""
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	start := time.Now()
	n, rerr := conn.Read(buf)
	elapsed := time.Since(start)
	if rerr != nil && elapsed >= 1800*time.Millisecond {
		t.Fatalf("Slowloris POST body was not terminated by bodyReadTimeout (elapsed=%v, err=%v)", elapsed, rerr)
	}
	if n > 0 && !strings.Contains(string(buf[:n]), "400 Bad Request") {
		t.Fatalf("expected 400 Bad Request on body read timeout, got %q", string(buf[:n]))
	}
}

// TestP1_9_SSEPerIPCapAndWriteTimeout verifies Architect P1 #9:
//  1. /synapse/stream enforces per-IP concurrent caps (429 for excess streams from
//     the same IPv4 or IPv6 /64 prefix, while a distinct IP still connects cleanly).
//  2. Each SSE frame write sets a write deadline via http.ResponseController and
//     exits promptly when a write fails/times out (releasing both global and per-IP slots).
func TestP1_9_SSEPerIPCapAndWriteTimeout(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	dn.maxSSEClients = 10
	dn.maxSSEClientsPerIP = 2
	dn.sseWriteTimeout = 100 * time.Millisecond

	// 1. Verify write-deadline plumbing + prompt exit on stalled/failing writer.
	fw := &failingDeadlineSSEWriter{}
	reqFail := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/synapse/stream", nil)
	reqFail.RemoteAddr = "203.0.113.10:40000"
	dn.handleSynapseStream(fw, reqFail)
	if !fw.deadlineSet {
		t.Fatalf("handleSynapseStream did not set per-write deadline via ResponseController")
	}
	if dn.sseClients.Load() != 0 {
		t.Fatalf("failed SSE writer leaked global slot: sseClients=%d", dn.sseClients.Load())
	}

	// 2. Verify IPv6 /64 aggregation key.
	if k1, k2 := sseClientIPKey("[2001:db8:abcd:1::1]:1234"), sseClientIPKey("[2001:db8:abcd:1::9999]:5678"); k1 != k2 || k1 != "2001:db8:abcd:1::/64" {
		t.Fatalf("IPv6 /64 aggregation mismatch: k1=%q k2=%q", k1, k2)
	}

	// 3. Open 2 concurrent SSE streams from IP A -> 3rd stream from same IP A MUST get 429,
	//    while IP B MUST still succeed (200)!
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancel1()
	defer cancel2()
	defer cancelB()

	done := make(chan struct{}, 3)
	startStream := func(ctx context.Context, remote string) {
		go func() {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/synapse/stream", nil).WithContext(ctx)
			req.RemoteAddr = remote
			rec := httptest.NewRecorder()
			dn.handleSynapseStream(rec, req)
			done <- struct{}{}
		}()
	}
	startStream(ctx1, "198.51.100.5:1001")
	startStream(ctx2, "198.51.100.5:1002")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && dn.sseClients.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if dn.sseClients.Load() != 2 {
		t.Fatalf("expected 2 active SSE streams from IP A, got %d", dn.sseClients.Load())
	}

	// 3rd stream from same IP A MUST be rejected with 429!
	req3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/synapse/stream", nil)
	req3.RemoteAddr = "198.51.100.5:1003"
	rec3 := httptest.NewRecorder()
	dn.handleSynapseStream(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd SSE stream from same IP got %d, want 429 (%s)", rec3.Code, rec3.Body.String())
	}

	// Distinct IP B MUST still be accepted (global cap=10)!
	startStream(ctxB, "198.51.100.6:2001")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && dn.sseClients.Load() < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	if dn.sseClients.Load() != 3 {
		t.Fatalf("distinct IP B should be admitted while IP A is capped, sseClients=%d", dn.sseClients.Load())
	}

	cancel1()
	cancel2()
	cancelB()
	for i := 0; i < 3; i++ {
		<-done
	}
	if dn.sseClients.Load() != 0 {
		t.Fatalf("expected 0 active SSE streams after cancel, got %d", dn.sseClients.Load())
	}
}
