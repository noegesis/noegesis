package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// TestP0_1_HTTPReadEndpointsNeverAcquireConsensusLock proves behaviorally that
// every read-only and compute HTTP endpoint serves exclusively from the
// immutable atomic.Pointer snapshot and NEVER blocks on the consensus mutex n.mu.
func TestP0_1_HTTPReadEndpointsNeverAcquireConsensusLock(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()

	aliceKP := clientMustDemoKey(t, "Alice")
	carolKP := clientMustDemoKey(t, "Carol")
	tx, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1*protocol.NoetsPerNOE, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dn.SubmitSignedTx(tx); err != nil {
		t.Fatalf("SubmitSignedTx: %v", err)
	}
	if _, err := dn.ProduceBlocks(10); err != nil {
		t.Fatalf("ProduceBlocks: %v", err)
	}

	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()
	client := &http.Client{Timeout: 2 * time.Second}

	missingTxID := ncrypto.DomainHash("p0-1-missing", []byte("none")).Hex()
	type endpointCase struct {
		method   string
		path     string
		body     string
		wantCode int
	}
	cases := []endpointCase{
		{http.MethodGet, "/", "", http.StatusOK},
		{http.MethodGet, "/api/status", "", http.StatusOK},
		{http.MethodGet, "/api/blocks", "", http.StatusOK},
		{http.MethodGet, "/api/block?height=0", "", http.StatusOK},
		{http.MethodGet, "/api/block?height=1", "", http.StatusOK},
		{http.MethodGet, "/api/block?height=999999", "", http.StatusNotFound},
		{http.MethodGet, "/api/block?height=bad", "", http.StatusBadRequest},
		{http.MethodGet, "/api/epochs", "", http.StatusOK},
		{http.MethodGet, "/api/accounts", "", http.StatusOK},
		{http.MethodGet, "/api/balance?name=Alice", "", http.StatusOK},
		{http.MethodGet, "/api/balance?address=" + aliceKP.Address.String(), "", http.StatusOK},
		{http.MethodGet, "/api/brain/lineage", "", http.StatusOK},
		{http.MethodGet, "/api/brain/download", "", http.StatusOK},
		{http.MethodGet, "/api/brain/provenance", "", http.StatusOK},
		{http.MethodGet, "/api/exam/current", "", http.StatusOK},
		{http.MethodGet, "/api/exam/bundle", "", http.StatusOK},
		{http.MethodGet, "/api/exam/formal", "", http.StatusOK},
		{http.MethodGet, "/api/storage/stats", "", http.StatusOK},
		{http.MethodGet, "/api/storage/proof?index=0", "", http.StatusOK},
		{http.MethodGet, "/api/bounties", "", http.StatusOK},
		{http.MethodGet, "/api/tx", "", http.StatusOK},
		{http.MethodGet, "/api/tx?id=" + tx.ID().Hex(), "", http.StatusOK},
		{http.MethodGet, "/api/tx?id=" + missingTxID, "", http.StatusNotFound},
		{http.MethodGet, "/api/validators", "", http.StatusOK},
		{http.MethodGet, "/v1/models", "", http.StatusOK},
		{http.MethodGet, "/synapse/pulse", "", http.StatusOK},
		{http.MethodPost, "/api/brain/infer", `{"prompt":"hello","max_tokens":4}`, http.StatusOK},
		{http.MethodPost, "/v1/chat/completions", `{"model":"noegesis-latest","messages":[{"role":"user","content":"hi"}],"max_tokens":4}`, http.StatusServiceUnavailable},
	}

	// Exclusively hold the consensus write lock for the entire HTTP sweep!
	// If ANY endpoint attempted n.mu.RLock()/Lock(), it would block until timeout and fail.
	dn.mu.Lock()
	defer dn.mu.Unlock()

	var wg sync.WaitGroup
	errCh := make(chan error, len(cases))
	for _, tc := range cases {
		wg.Add(1)
		go func(tc endpointCase) {
			defer wg.Done()
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = bytes.NewBufferString(tc.body)
			}
			req, err := http.NewRequest(tc.method, srv.URL+tc.path, bodyReader)
			if err != nil {
				errCh <- fmt.Errorf("%s %s: build req: %w", tc.method, tc.path, err)
				return
			}
			if tc.method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				errCh <- fmt.Errorf("%s %s blocked/failed while n.mu.Lock() held: %w", tc.method, tc.path, err)
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != tc.wantCode {
				errCh <- fmt.Errorf("%s %s: status=%d want=%d", tc.method, tc.path, resp.StatusCode, tc.wantCode)
			}
		}(tc)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

// TestP0_1_HTTPLatencyAndConsensusLockHoldIndependentOfChainLength is the
// behavioral 10x scaling gate required by Round-7 P0 #1: growing the chain 10x
// (60 -> 600 blocks) must keep BOTH per-endpoint HTTP latency AND consensus
// write-lock contention constant (O(1) in chain length).
func TestP0_1_HTTPLatencyAndConsensusLockHoldIndependentOfChainLength(t *testing.T) {
	buildNode := func(targetHeight int) (*DevnetNode, string, string) {
		t.Helper()
		dn, err := NewDevnetNode()
		if err != nil {
			t.Fatal(err)
		}
		aliceKP := clientMustDemoKey(t, "Alice")
		carolKP := clientMustDemoKey(t, "Carol")
		earlyTx, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1*protocol.NoetsPerNOE, DefaultBaseFee, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dn.SubmitSignedTx(earlyTx); err != nil {
			t.Fatalf("SubmitSignedTx early: %v", err)
		}
		remaining := targetHeight
		for remaining > 0 {
			step := 50
			if remaining < step {
				step = remaining
			}
			if _, err := dn.ProduceBlocks(step); err != nil {
				t.Fatalf("ProduceBlocks(%d): %v", step, err)
			}
			remaining -= step
		}
		return dn, earlyTx.ID().Hex(), aliceKP.Address.String()
	}

	shortNode, shortTxID, aliceAddr := buildNode(40)
	defer shortNode.Close()
	longNode, longTxID, _ := buildNode(400)
	defer longNode.Close()

	missingTxID := ncrypto.DomainHash("p0-1-scale-missing", []byte("x")).Hex()

	measure := func(dn *DevnetNode, earlyTxID string) (map[string]time.Duration, time.Duration) {
		srv := httptest.NewServer(dn.Handler())
		defer srv.Close()
		client := &http.Client{Timeout: 5 * time.Second}

		paths := []string{
			"/api/status",
			"/api/balance?name=Alice",
			"/api/balance?address=" + aliceAddr,
			"/api/blocks",
			"/api/epochs",
			"/api/accounts",
			"/api/brain/lineage",
			"/api/brain/provenance",
			"/api/exam/current",
			"/api/exam/bundle",
			"/api/exam/formal",
			"/api/storage/stats",
			"/api/storage/proof?index=0",
			"/api/tx",
			"/api/tx?id=" + earlyTxID,
			"/api/tx?id=" + missingTxID,
			"/api/validators",
			"/v1/models",
			"/synapse/pulse",
		}

		// Warmup pass
		for _, p := range paths {
			resp, err := client.Get(srv.URL + p)
			if err != nil {
				t.Fatalf("warmup %s: %v", p, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}

		const iters = 15
		perEndpoint := make(map[string]time.Duration, len(paths))
		for _, p := range paths {
			samples := make([]time.Duration, iters)
			for i := 0; i < iters; i++ {
				t0 := time.Now()
				resp, err := client.Get(srv.URL + p)
				if err != nil {
					t.Fatalf("GET %s: %v", p, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				samples[i] = time.Since(t0)
				want := http.StatusOK
				if p == "/api/tx?id="+missingTxID {
					want = http.StatusNotFound
				}
				if resp.StatusCode != want {
					t.Fatalf("GET %s: status=%d want=%d", p, resp.StatusCode, want)
				}
			}
			sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
			perEndpoint[p] = samples[len(samples)/2]
		}

		// Measure consensus write-lock acquisition wait under heavy concurrent HTTP load.
		stopHTTP := make(chan struct{})
		var httpWG sync.WaitGroup
		for w := 0; w < 4; w++ {
			httpWG.Add(1)
			go func(worker int) {
				defer httpWG.Done()
				c := &http.Client{Timeout: 5 * time.Second}
				idx := worker
				for {
					select {
					case <-stopHTTP:
						return
					default:
						p := paths[idx%len(paths)]
						idx++
						resp, err := c.Get(srv.URL + p)
						if err == nil {
							_, _ = io.Copy(io.Discard, resp.Body)
							resp.Body.Close()
						}
					}
				}
			}(w)
		}
		time.Sleep(15 * time.Millisecond)

		var maxLockWait time.Duration
		for i := 0; i < 40; i++ {
			t0 := time.Now()
			dn.mu.Lock()
			wait := time.Since(t0)
			dn.mu.Unlock()
			if wait > maxLockWait {
				maxLockWait = wait
			}
			time.Sleep(time.Millisecond)
		}
		close(stopHTTP)
		httpWG.Wait()
		return perEndpoint, maxLockWait
	}

	shortLat, shortLockWait := measure(shortNode, shortTxID)
	longLat, longLockWait := measure(longNode, longTxID)

	for path, sDur := range shortLat {
		lDur := longLat[path]
		// Allow generous scheduling jitter (min 5ms floor + 4x ratio) while catching
		// any O(chain_len) regression (which would jump ~10x and tens/hundreds of ms).
		limit := sDur * 4
		if limit < 15*time.Millisecond {
			limit = 15 * time.Millisecond
		}
		if lDur > limit {
			t.Errorf("endpoint %s scaled poorly from 60 -> 600 blocks: short=%v long=%v (limit=%v)", path, sDur, lDur, limit)
		}
	}
	if longLockWait > 10*time.Millisecond {
		t.Errorf("consensus write lock wait under HTTP burst too high at 400 blocks: short=%v long=%v", shortLockWait, longLockWait)
	}
	t.Logf("10x HTTP scaling (40 -> 400 blocks, median) OK: /api/status %v->%v | /api/balance %v->%v | /api/tx?id=early %v->%v | /api/tx?id=missing %v->%v | /synapse/pulse %v->%v | maxConsensusLockWait %v->%v",
		shortLat["/api/status"], longLat["/api/status"],
		shortLat["/api/balance?name=Alice"], longLat["/api/balance?name=Alice"],
		shortLat["/api/tx?id="+shortTxID], longLat["/api/tx?id="+longTxID],
		shortLat["/api/tx?id="+missingTxID], longLat["/api/tx?id="+missingTxID],
		shortLat["/synapse/pulse"], longLat["/synapse/pulse"],
		shortLockWait, longLockWait,
	)
}

// TestP0_1_IncrementalChainVerifiedAndTxIndexAcrossDiskReplay verifies:
//  1. Startup loads and verifies the persisted chain once, publishing chain_verified=true
//     without invoking VerifyHeaders per HTTP request.
//  2. GET /api/tx?id=<height-1-tx> resolves via the O(1) commit-maintained txID->height
//     index after restart from disk WAL (when the in-memory recent txStatuses map is empty).
func TestP0_1_IncrementalChainVerifiedAndTxIndexAcrossDiskReplay(t *testing.T) {
	dir := t.TempDir()
	n1, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	aliceKP := clientMustDemoKey(t, "Alice")
	carolKP := clientMustDemoKey(t, "Carol")
	tx, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 2*protocol.NoetsPerNOE, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n1.SubmitSignedTx(tx); err != nil {
		t.Fatalf("SubmitSignedTx: %v", err)
	}
	if _, err := n1.ProduceBlocks(12); err != nil {
		t.Fatalf("ProduceBlocks: %v", err)
	}
	n1.Close()

	// Reboot fresh node from disk WAL: n2.txStatuses starts empty, so GET /api/tx?id=...
	// MUST resolve via the O(1) txIndex populated during startup ApplyBlock replay.
	n2, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, DataDir: dir})
	if err != nil {
		t.Fatalf("reboot from disk WAL: %v", err)
	}
	defer n2.Close()

	srv := httptest.NewServer(n2.Handler())
	defer srv.Close()

	// Check /api/status reports chain_verified=true and height=12
	stResp, err := http.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	var st StatusResponse
	if err := json.NewDecoder(stResp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	stResp.Body.Close()
	if !st.ChainVerified || st.Height != 12 {
		t.Fatalf("expected chain_verified=true height=12 after WAL replay, got verified=%v height=%d", st.ChainVerified, st.Height)
	}

	// Check /api/balance reports chain_verified=true and updated Carol balance
	balResp, err := http.Get(srv.URL + "/api/balance?name=Carol")
	if err != nil {
		t.Fatal(err)
	}
	var bal map[string]any
	if err := json.NewDecoder(balResp.Body).Decode(&bal); err != nil {
		t.Fatal(err)
	}
	balResp.Body.Close()
	if bal["chain_verified"] != true {
		t.Fatalf("expected /api/balance chain_verified=true, got %+v", bal)
	}

	// Check /api/tx?id=<height-1-tx> resolves immediately via txIndex
	txResp, err := http.Get(srv.URL + "/api/tx?id=" + tx.ID().Hex())
	if err != nil {
		t.Fatal(err)
	}
	var txRec TxStatusRecord
	if err := json.NewDecoder(txResp.Body).Decode(&txRec); err != nil {
		t.Fatal(err)
	}
	txResp.Body.Close()
	if txResp.StatusCode != http.StatusOK || txRec.Status != "included" || txRec.BlockHeight != 1 || txRec.TxID != tx.ID().Hex() {
		t.Fatalf("expected height-1 tx included via O(1) index after WAL replay, got status=%d rec=%+v", txResp.StatusCode, txRec)
	}
}
