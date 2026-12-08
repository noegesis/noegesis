package node

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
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

func TestSuperintelligenceStudioEvolutionAndExternalMinerAPI(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	dn.BaseTime = 1770000000
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	// 1. Studio HTML renders
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Living Open Superintelligence Studio") {
		t.Fatalf("studio dashboard failed: status=%d", resp.StatusCode)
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

	// 3. One-click Epoch 1: Unigram beats Gen 0 uniform
	sum1 := postJSON(t, srv.URL+"/api/miner/train_epoch", map[string]any{
		"miner": "Alice",
		"arch":  "unigram",
	})
	if !sum1["Breakthrough"].(bool) || !sum1["Ratcheted"].(bool) {
		t.Fatalf("expected Unigram breakthrough in Epoch 1, got %+v", sum1)
	}

	// 4. External Miner API (exact flow used by sdk/python/noegesis_miner.py):
	// Download active .noe baseline, train an external Bigram brain, Commit -> H_exam -> Reveal .noe -> H_final!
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
	extNOE, err := miner.EncodeBrain(extBrain)
	if err != nil {
		t.Fatal(err)
	}
	nonce := ncrypto.DomainHash("ext-nonce", []byte("pytorch-miner-ep2"))
	nonceHex := hex.EncodeToString(nonce[:])

	postJSON(t, srv.URL+"/api/miner/commit", map[string]any{
		"miner":       "PyTorchMiner",
		"arch_hash":   extBrain.ArchHash().Hex(),
		"weight_root": extBrain.WeightRoot().Hex(),
		"nonce_hex":   nonceHex,
	})
	// Advance to H_exam (5 blocks)
	postJSON(t, srv.URL+"/api/block/produce", map[string]any{"count": 5})

	// Confirm post-cutoff exam API is now available
	exam := getJSON[map[string]any](t, srv.URL+"/api/exam/current")
	if !exam["available"].(bool) {
		t.Fatalf("expected post-cutoff exam available at H_exam")
	}

	// Upload .noe binary in Reveal window
	revRes := postJSON(t, srv.URL+"/api/miner/reveal", map[string]any{
		"miner":        "PyTorchMiner",
		"brain_base64": base64.StdEncoding.EncodeToString(extNOE),
		"nonce_hex":    nonceHex,
	})
	if revRes["bits_per_byte"].(float64) >= 6.0 {
		t.Fatalf("expected external bigram < 6.0 bpb, got %v", revRes["bits_per_byte"])
	}

	// Advance to H_final (5 blocks)
	postJSON(t, srv.URL+"/api/block/produce", map[string]any{"count": 5})

	// 5. Verify Gen 2 (External-PyTorch-Bigram) took over the global superintelligence & lowered live prompt bpb!
	st := getJSON[StatusResponse](t, srv.URL+"/api/status")
	if st.Generation != 2 || st.BaselineName != "External-PyTorch-Bigram" || !st.ChainVerified {
		t.Fatalf("unexpected final status: %+v", st)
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

	// 7. Verify Layer 3 NOE Market Bounty API (Create Commit-Escrow -> Reveal & Settle -> Payout & Conservation)
	createdB := postJSON(t, srv.URL+"/api/bounties/create", map[string]any{
		"sponsor":             "VerifierBob",
		"title":               "Layer 3 Domain Compression Bounty",
		"mode":                "compression",
		"reward_noe":          75.0,
		"max_loss_micro_nats": 4_500_000,
		"exam_text":           "Noegesis: Proof of Intelligence replaces thermodynamic PoW with verifiable negentropy.",
	})
	settledB := postJSON(t, srv.URL+"/api/bounties/settle", map[string]any{
		"id": createdB["id"],
	})
	if settledB["status"].(string) != string(protocol.BountyPaid) || settledB["winner"].(string) == "" {
		t.Fatalf("expected Layer 3 bounty to settle & pay out, got %+v", settledB)
	}
	bList := getJSON[[]map[string]any](t, srv.URL+"/api/bounties")
	if len(bList) != 1 || bList[0]["status"].(string) != string(protocol.BountyPaid) {
		t.Fatalf("expected 1 paid bounty in /api/bounties, got %+v", bList)
	}
	stFinal := getJSON[StatusResponse](t, srv.URL+"/api/status")
	if !stFinal.ChainVerified {
		t.Fatalf("ledger conservation failed after Layer 3 bounty payout")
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

	t.Logf("LIVE SUPERINTELLIGENCE VERIFIED: Gen0(%.3f bpb) -> Gen1(%.3f bpb) -> Gen2 %s (%.3f bpb) | Live prompt bpb: %.3f -> %.3f | CAS live=%v chunks, GC=%v | L3 Bounty Winner=%s (%s) | OpenAI /v1/chat/completions OK",
		lineage[0].BitsPerByte, lineage[1].BitsPerByte, lineage[2].Name, lineage[2].BitsPerByte, bpb0, bpb2, stStats["live_chunks"], stStats["cumulative_gc_chunks"], settledB["winner"], settledB["winner_brain"])
}
