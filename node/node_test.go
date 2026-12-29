package node

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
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

func TestBrainDownloadGenerationMatchesProvenance(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	dn.BaseTime = 1770000000
	if sum := clientTrainAndRunEpoch(t, dn, "Alice", "unigram"); !sum.Ratcheted {
		t.Fatal("need two distinct generations")
	}

	handler := dn.Handler()
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090"+path, nil))
		return rec
	}
	for _, query := range []string{
		"?gen=-1", "?gen=2", "?gen=abc", "?gen=999999999999999999999",
		"?gen=", "?gen=0&gen=1", "?gen=%ZZ",
	} {
		download := get("/api/brain/download" + query)
		proof := get("/api/brain/provenance" + query)
		if download.Code != http.StatusBadRequest || proof.Code != http.StatusBadRequest ||
			download.Header().Get("Content-Disposition") != "" || !bytes.Equal(download.Body.Bytes(), proof.Body.Bytes()) {
			t.Errorf("%s: download status %d, proof status %d, disposition %q", query, download.Code, proof.Code, download.Header().Get("Content-Disposition"))
		}
	}
	for _, tc := range []struct {
		query string
		index int
	}{{"?gen=0", 0}, {"?gen=1", 1}, {"", 1}} {
		download := get("/api/brain/download" + tc.query)
		want, err := miner.EncodeBrain(dn.loadSnapshot().Lineage[tc.index].Brain)
		if err != nil {
			t.Fatal(err)
		}
		if download.Code != http.StatusOK || !bytes.Equal(download.Body.Bytes(), want) {
			t.Errorf("%q: expected exact generation %d, status %d", tc.query, tc.index, download.Code)
		}
	}
}

func TestSuperintelligenceStudioEvolutionAndExternalMinerAPI(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	dn.BaseTime = 1770000000
	// Use deterministic, immutable, disjoint train/reality corpora so unrelated edits
	// to repo markdown docs never shift the devnet 192-byte canary window.
	var trainBuf, realityBuf strings.Builder
	for i := 0; i < 12; i++ {
		trainBuf.WriteString("Noegesis deterministic integer evaluation virtual machine proves intelligence through verifiable compression of unseen reality streams. ")
		trainBuf.WriteString("Miners commit cryptographic hashes before cutoff height and reveal open weights after post-cutoff exam derivation. ")
		realityBuf.WriteString("Noegesis deterministic consensus verification scores open weights on unseen reality streams using pure integer arithmetic. ")
		realityBuf.WriteString("Miners commit cryptographic digests before cutoff height and reveal open weights after exam derivation without floating point drift. ")
	}
	dn.TrainCorpus = []byte(trainBuf.String())
	dn.RealityCorpus = []byte(realityBuf.String())
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	// 1. Local node dashboard HTML renders
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Local Node Dashboard") {
		t.Fatalf("node dashboard failed: status=%d", resp.StatusCode)
	}

	// 2. Live pure-int inference on Gen 0 (8.000 bpb uniform)
	inf0 := postJSON(t, srv.URL+"/api/brain/infer", map[string]any{
		"prompt":     "Noegesis: Proof of Intelligence ",
		"max_tokens": 24,
	})
	bpb0 := inf0["prompt_bits_per_byte"].(float64)
	if bpb0 < 7.9 || bpb0 > 8.1 {
		t.Fatalf("expected ~8.000 bpb for uniform Gen 0, got %.3f", bpb0)
	}

	// 3. Client-signed Epoch 1: Unigram beats Gen 0 uniform via POST /api/tx/submit (zero custodial HTTP signing).
	sum1 := clientTrainAndRunEpoch(t, dn, "Alice", "unigram")
	if !sum1.Breakthrough || !sum1.Ratcheted {
		t.Fatalf("expected Unigram breakthrough in Epoch 1, got %+v", sum1)
	}

	// 4. External Miner API: download active .noe baseline, train external Bigram brain,
	//    sign TxCommit + TxReveal locally on the client side, broadcast via POST /api/tx/submit!
	dlResp, err := http.Get(srv.URL + "/api/brain/download")
	if err != nil {
		t.Fatal(err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	dlResp.Body.Close()
	if _, err := miner.DecodeBrain(dlBytes); err != nil {
		t.Fatalf("downloaded .noe failed to decode: %v", err)
	}

	extBrain := miner.TrainByteBigram("External-PyTorch-Bigram", dn.TrainCorpus, 1.5)
	if _, err := miner.EncodeBrain(extBrain); err != nil {
		t.Fatal(err)
	}
	nonce := ncrypto.DomainHash("ext-nonce", []byte("pytorch-miner-ep2"))
	minerKP := clientMustDemoKey(t, "PyTorchMiner")

	dn.mu.RLock()
	ep2 := dn.Chain.ActiveEpochNumber()
	tier2 := dn.Chain.Policy().Tier
	minBond2 := dn.Chain.Policy().MinBondNoets
	dn.mu.RUnlock()

	cHash2 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  minerKP.Address,
		Tier:       tier2.TierID,
		Epoch:      ep2,
		ArchHash:   extBrain.ArchHash(),
		WeightRoot: extBrain.WeightRoot(),
		Nonce:      nonce,
	})
	sc2, err := ncrypto.SignCommitment(minerKP, tier2.TierID, ep2, minBond2, cHash2)
	if err != nil {
		t.Fatal(err)
	}
	commitTx2, err := ledger.NewCommitTx(minerKP, sc2, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	clientSubmitTxOverHTTP(t, srv.URL, commitTx2)

	// Advance to H_exam+1 (6 blocks) so ExamPayload is sealed inside Block #16
	if _, err := dn.ProduceBlocks(6); err != nil {
		t.Fatalf("ProduceBlocks(6): %v", err)
	}

	// Confirm post-cutoff exam API is now available
	exam := getJSON[map[string]any](t, srv.URL+"/api/exam/current")
	if !exam["available"].(bool) {
		t.Fatalf("expected post-cutoff exam available at H_exam+1")
	}

	// Client-signed TxReveal submitted via POST /api/tx/submit
	dn.mu.RLock()
	cRes2, err := evalvm.Evaluate(extBrain, dn.CanaryExams[ep2], tier2)
	if err != nil {
		dn.mu.RUnlock()
		t.Fatal(err)
	}
	fRes2, err := evalvm.Evaluate(extBrain, dn.FullExams[ep2], tier2)
	dn.mu.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	rev2, err := protocol.SignReveal(minerKP, tier2.TierID, ep2, extBrain, nonce, cRes2.LossInt64, fRes2.LossInt64, fRes2.TraceRoot, fRes2.StepCheckpoints)
	if err != nil {
		t.Fatal(err)
	}
	revTx2, err := ledger.NewRevealTx(minerKP, rev2, DefaultBaseFee, 1)
	if err != nil {
		t.Fatal(err)
	}
	clientSubmitTxOverHTTP(t, srv.URL, revTx2)
	if bpb := miner.MicroNatsToBitsPerByte(fRes2.LossInt64); bpb >= 6.0 {
		t.Fatalf("expected external bigram < 6.0 bpb, got %.3f", bpb)
	}

	// Advance to H_final (4 remaining blocks)
	if _, err := dn.ProduceBlocks(4); err != nil {
		t.Fatalf("ProduceBlocks(4): %v", err)
	}

	// 5. Verify Gen 2 (External-PyTorch-Bigram) took over the global superintelligence & lowered live prompt bpb!
	st := getJSON[StatusResponse](t, srv.URL+"/api/status")
	if st.Generation != 2 || st.BaselineName != "External-PyTorch-Bigram" || !st.ChainVerified {
		t.Fatalf("unexpected final status: %+v | ep2=%+v", st, *dn.Chain.EpochHistorySnapshot()[1])
	}
	inf2 := postJSON(t, srv.URL+"/api/brain/infer", map[string]any{
		"prompt":     "Noegesis: Proof of Intelligence ",
		"max_tokens": 24,
	})
	bpb2 := inf2["prompt_bits_per_byte"].(float64)
	if bpb2 >= bpb0-2.0 {
		t.Fatalf("expected live prompt bpb to drop dramatically (Gen0=%.3f -> Gen2=%.3f)", bpb0, bpb2)
	}

	lineage := getJSON[[]BrainGeneration](t, srv.URL+"/api/brain/lineage")
	if len(lineage) != 3 {
		t.Fatalf("expected 3 generations in lineage (Gen0, Gen1, Gen2), got %d", len(lineage))
	}

	// 6. Verify content-addressed storage stats, epoch GC, and live Merkle DAS proof API
	stStats := getJSON[map[string]any](t, srv.URL+"/api/storage/stats")
	if stStats["live_chunks"].(float64) < 1 || stStats["cumulative_gc_chunks"].(float64) < 1 {
		t.Fatalf("expected active CAS chunks and reclaimed GC chunks across epochs, got %+v", stStats)
	}
	proof := getJSON[map[string]any](t, srv.URL+"/api/storage/proof?index=0")
	if !proof["verified"].(bool) {
		t.Fatalf("expected live Merkle DAS chunk proof verified=true, got %+v", proof)
	}

	// 7. Phase A1 invariant: off-consensus bounty mutation endpoints MUST be removed
	// even on devnet so chain.Ledger is never mutated outside applyTx/applyBlock.
	stateBefore := dn.Chain.ComputeStateRoot()
	for _, ep := range []string{"/api/bounties/create", "/api/bounties/settle"} {
		resp, err := http.Post(srv.URL+ep, "application/json", bytes.NewBufferString(`{"sponsor":"VerifierBob","id":1}`))
		if err != nil {
			t.Fatalf("POST %s: %v", ep, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("Phase A1 violated: POST %s returned %d, want 404/405", ep, resp.StatusCode)
		}
	}
	if dn.Chain.ComputeStateRoot() != stateBefore {
		t.Fatalf("Phase A1 violated: off-consensus HTTP bounty call mutated chain StateRoot")
	}
	bList := getJSON[[]map[string]any](t, srv.URL+"/api/bounties")
	if len(bList) != 0 {
		t.Fatalf("expected empty read-only /api/bounties list, got %+v", bList)
	}
	stFinal := getJSON[StatusResponse](t, srv.URL+"/api/status")
	if !stFinal.ChainVerified {
		t.Fatalf("ledger conservation failed")
	}

	// 8. Verify OpenAI-compatible /v1/models and /v1/chat/completions endpoints
	modelsRes := getJSON[map[string]any](t, srv.URL+"/v1/models")
	if modelsRes["object"].(string) != "list" || len(modelsRes["data"].([]any)) < 3 {
		t.Fatalf("unexpected /v1/models payload: %+v", modelsRes)
	}
	chatRes := postJSON(t, srv.URL+"/v1/chat/completions", map[string]any{
		"model":      "noegesis-latest",
		"max_tokens": 16,
		"messages": []map[string]string{
			{"role": "user", "content": "Noegesis: Proof of Intelligence "},
		},
	})
	if chatRes["object"].(string) != "chat.completion" {
		t.Fatalf("unexpected /v1/chat/completions response: %+v", chatRes)
	}
	noeMeta := chatRes["noegesis"].(map[string]any)
	if int(noeMeta["generation"].(float64)) != 2 || !noeMeta["pure_integer"].(bool) {
		t.Fatalf("expected OpenAI response backed by Gen 2 pure-integer brain, got %+v", noeMeta)
	}

	t.Logf("LIVE SUPERINTELLIGENCE VERIFIED: Gen0(%.3f bpb) -> Gen1(%.3f bpb) -> Gen2 %s (%.3f bpb) | Live prompt bpb: %.3f -> %.3f | CAS live=%v chunks, GC=%v | Phase A1 L3 off-chain mutation removed | OpenAI /v1/chat/completions OK",
		lineage[0].BitsPerByte, lineage[1].BitsPerByte, lineage[2].Name, lineage[2].BitsPerByte, bpb0, bpb2, stStats["live_chunks"], stStats["cumulative_gc_chunks"])
}

// TestA1AdversarialBountyEndpointsCannotMutateLedger verifies from an attacker's
// perspective that calling legacy off-consensus bounty HTTP endpoints on devnet
// is rejected and cannot alter chain.Ledger balances or state root.
func TestA1AdversarialBountyEndpointsCannotMutateLedger(t *testing.T) {
	n, err := NewDevnetNode()
	if err != nil {
		t.Fatalf("NewDevnetNode: %v", err)
	}
	defer n.Close()
	srv := httptest.NewServer(n.Handler())
	defer srv.Close()

	beforeRoot := n.Chain.ComputeStateRoot()
	beforeBal := n.Chain.BalanceOf(n.AccountAddrs["VerifierBob"])

	attacks := []struct {
		path string
		body string
	}{
		{"/api/bounties/create", `{"sponsor":"VerifierBob","title":"evil","mode":"compression","reward_noe":500,"exam_text":"attack"}`},
		{"/api/bounties/settle", `{"id":1}`},
	}
	for _, atk := range attacks {
		resp, err := http.Post(srv.URL+atk.path, "application/json", bytes.NewBufferString(atk.body))
		if err != nil {
			t.Fatalf("POST %s: %v", atk.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("attacker POST %s got HTTP %d, expected 404/405", atk.path, resp.StatusCode)
		}
	}
	if got := n.Chain.ComputeStateRoot(); got != beforeRoot {
		t.Fatalf("state root mutated by off-consensus HTTP call: %s != %s", got.Short(), beforeRoot.Short())
	}
	if got := n.Chain.BalanceOf(n.AccountAddrs["VerifierBob"]); got != beforeBal {
		t.Fatalf("VerifierBob balance mutated outside applyTx/applyBlock: %d != %d", got, beforeBal)
	}
}
