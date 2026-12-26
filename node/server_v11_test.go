package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

func checkStatusV11(t *testing.T, n *SyncNodeV11, want *ledger.ExecutionStateV11) StatusResponse {
	t.Helper()
	w := httptest.NewRecorder()
	n.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/status", nil))
	var status StatusResponse
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || w.Code != http.StatusOK {
		t.Fatalf("status: %d, %v", w.Code, err)
	}
	tip := want.TipHeader()
	validators := want.State.Committee.Validators.Validators
	if status.Height != tip.Height || status.TipHash != tip.Hash().Hex() || status.StateRoot != tip.StateRoot.Hex() ||
		status.ValidatorCount != len(validators) || len(status.ValidatorSigning) != len(validators) {
		t.Fatalf("wrong status at height %d: %s", tip.Height, w.Body)
	}
	for i, v := range validators {
		got := status.ValidatorSigning[i]
		if got.Address != v.Address.String() || (got.LastSignedHeight != nil && (*got.LastSignedHeight == 0 || *got.LastSignedHeight > tip.Height)) {
			t.Fatalf("invalid signer %d: %+v", i, got)
		}
	}
	return status
}

func TestV11_22_StatusAfterSyncAndRestart(t *testing.T) {
	key := v11GenTestKey(t, "status-validator")
	raw, state := syncGenesisV11(t, key, 0)
	const network = "noegesis-testnet-1"
	sourceDir := t.TempDir()
	tip := certifiedHistoryFixtureV11(t, sourceDir, state, key, 3)
	open := func(dir string) *SyncNodeV11 {
		t.Helper()
		n, err := OpenSyncNodeV11(dir, network, raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		return n
	}
	source := open(sourceDir)
	clientDir := t.TempDir()
	client := open(clientDir)
	genesis := checkStatusV11(t, client, state)
	if genesis.CurrentRound != nil || genesis.CurrentStep != nil || genesis.ValidatorSigning[0].LastSignedHeight != nil {
		t.Fatal("observer reported a round or signature at genesis")
	}
	if err := source.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(source.Addr()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for client.Height() < tip.Height() {
		if time.Now().After(deadline) {
			t.Fatalf("observer stopped at %d", client.Height())
		}
		time.Sleep(10 * time.Millisecond)
	}
	checkSigner := func(n *SyncNodeV11) {
		t.Helper()
		status := checkStatusV11(t, n, tip)
		if h := status.ValidatorSigning[0].LastSignedHeight; h == nil || *h != tip.Height() {
			t.Fatalf("missing verified QC height %d", tip.Height())
		}
	}
	checkSigner(client)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := open(clientDir)
	checkSigner(restarted)
	server := httptest.NewServer(restarted.Handler())
	defer server.Close()
	sample, err := fetchNodeStatusSample(context.Background(), server.Client(), 2*time.Second, server.URL)
	if err != nil || sample.ProtocolVersion != 11 || sample.Height != tip.Height() {
		t.Fatalf("compare-nodes status: %+v, %v", sample, err)
	}
	for _, h := range []ledger.BlockHeaderV11{state.TipHeader(), tip.TipHeader()} {
		block, err := fetchNodeBlockCommitment(context.Background(), server.Client(), 2*time.Second, server.URL, h.Height)
		if err != nil || block.StateRoot != h.StateRoot.Hex() || block.Hash != h.Hash().Hex() || block.GenesisHash != sample.GenesisHash {
			t.Fatalf("compare-nodes commitment at %d: %+v, %v", h.Height, block, err)
		}
	}
	for query, code := range map[string]int{"height=1&height=2": 400, "height=-1": 400, "height=4": 404} {
		w := httptest.NewRecorder()
		restarted.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/block?"+query, nil))
		if w.Code != code {
			t.Fatalf("%s: got %d, want %d", query, w.Code, code)
		}
	}
}

func TestV11_22_HTTPSubmission(t *testing.T) {
	key := v11GenTestKey(t, "http-validator")
	raw, state := syncGenesisV11(t, key, 0)
	n, err := OpenSyncNodeV11(t.TempDir(), "noegesis-testnet-1", raw)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	exam := &ledger.BlockExamPayload{Name: "sync", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)}
	commit, _, _ := liveTransactionsV11(t, state, exam)
	encode := func(tx *ledger.Tx) string {
		t.Helper()
		raw, err := p2p.EncodeTx(tx)
		if err != nil {
			t.Fatal(err)
		}
		return `{"tx_base64":"` + base64.StdEncoding.EncodeToString(raw) + `"}`
	}
	handler := n.Handler()
	submit := func(body, contentType, host, origin string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/tx/submit", strings.NewReader(body))
		r.Host = host
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Access-Control-Allow-Origin") == "*" {
			t.Fatalf("status=%d want=%d body=%s", w.Code, want, w.Body)
		}
		return w
	}
	const host, media = "127.0.0.1", "application/json"
	valid := encode(commit)
	submit(valid, media, "evil.example", "", 403)
	submit(valid, media, host, "https://evil.example", 403)
	submit(valid, "text/plain", host, "", 415)
	submit(valid+`{}`, media, host, "", 400)
	submit(`{"seed":"private",`+valid[1:], media, host, "", 400)
	submit(valid+strings.Repeat(" ", 8<<20), media, host, "", 400)
	forged := commit.Clone()
	forged.Signature[0] ^= 1
	submit(encode(forged), media, host, "", 400)
	if n.peer.PendingTxCountV11() != 0 {
		t.Fatal("rejected request entered the pool")
	}
	id, err := commit.WTxID()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		w := submit(valid, media, host, "", 200)
		var response struct {
			ID    string `json:"wtxid"`
			Count int    `json:"mempool_count"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.ID != id.Hex() || response.Count != 1 {
			t.Fatalf("unexpected submission: %s (%v)", w.Body, err)
		}
	}
}

func checkLiveExportV11(t *testing.T, n *SyncNodeV11, want []byte, tip ledger.BlockHeaderV11) {
	t.Helper()
	handler := n.Handler()
	get := func(path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/brain/"+path, nil))
		if w.Code != want {
			t.Fatalf("%s: %d want %d", path, w.Code, want)
		}
		return w
	}
	for _, path := range []string{"download", "download?gen=1"} {
		w := get(path, 200)
		if !bytes.Equal(w.Body.Bytes(), want) || w.Header().Get("Content-Type") != "application/octet-stream" {
			t.Fatal("download did not match the certified winner")
		}
	}
	get("download?gen=1&gen=0", 400)
	get("download?gen=2", 400)
	get("provenance?gen=0", 404)
	w := get("provenance?gen=1", 200)
	var proof ProvenanceV11
	if err := json.Unmarshal(w.Body.Bytes(), &proof); err != nil || proof.CheckpointHeight != tip.Height ||
		proof.CheckpointBlockHash != tip.Hash().Hex() || proof.VerificationStatus != "unverified_node_response" {
		t.Fatalf("wrong proof: %v", err)
	}
	n.exportSlot <- struct{}{}
	get("download?gen=1", 503)
	<-n.exportSlot
	// A damaged record must not be served as a certified model or proof.
	path := filepath.Join(n.history.dir, blockNameV11(tip.Height))
	frame, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	frame[len(frame)-1] ^= 1
	if err := os.WriteFile(path, frame, 0600); err != nil {
		t.Fatal(err)
	}
	get("download?gen=1", 500)
	get("provenance?gen=1", 500)
	frame[len(frame)-1] ^= 1
	if err := os.WriteFile(path, frame, 0600); err != nil {
		t.Fatal(err)
	}
	get("download?gen=1", 200)

}
