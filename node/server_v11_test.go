package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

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
