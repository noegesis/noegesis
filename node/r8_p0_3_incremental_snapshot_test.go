package node

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// TestR8_P0_3_SubmitAndDropNeverRepublishCommittedSnapshot verifies that:
//  1. POST /api/tx/submit (both accepted and rejected) NEVER republishes the
//     committed chain snapshot (committedPublishSeq stays unchanged).
//  2. P2P OnTxDropped NEVER republishes the committed chain snapshot.
//  3. mempool_count, pending_nonce, and recent tx statuses are served live from
//     the independent small mempoolSnapshot without acquiring n.mu.
func TestR8_P0_3_SubmitAndDropNeverRepublishCommittedSnapshot(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()

	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	aliceKP := clientMustDemoKey(t, "Alice")
	carolKP := clientMustDemoKey(t, "Carol")

	seqBefore := dn.committedPublishSeq.Load()
	snapBefore := dn.loadSnapshot()

	// 1. Valid POST /api/tx/submit must NOT republish committed nodeSnapshot.
	txValid, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1*protocol.NoetsPerNOE, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	clientSubmitTxOverHTTP(t, srv.URL, txValid)
	if got := dn.committedPublishSeq.Load(); got != seqBefore {
		t.Fatalf("POST /api/tx/submit republished committed snapshot: seq=%d want=%d", got, seqBefore)
	}
	if dn.loadSnapshot() != snapBefore {
		t.Fatal("POST /api/tx/submit replaced committed snapshot pointer")
	}

	// Verify /api/status & /api/balance observe the new mempool state immediately.
	resp, err := http.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	var st StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if st.MempoolCount != 1 {
		t.Fatalf("expected mempool_count=1 after submit, got %d", st.MempoolCount)
	}

	balResp, err := http.Get(srv.URL + "/api/balance?address=" + aliceKP.Address.String())
	if err != nil {
		t.Fatal(err)
	}
	var bal map[string]any
	if err := json.NewDecoder(balResp.Body).Decode(&bal); err != nil {
		t.Fatal(err)
	}
	balResp.Body.Close()
	if bal["nonce"].(float64) != 0 || bal["pending_nonce"].(float64) != 1 {
		t.Fatalf("expected nonce=0 pending_nonce=1, got %+v", bal)
	}

	// 2. Rejected POST /api/tx/submit (bad nonce) must NOT republish committed snapshot.
	txBadNonce, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1*protocol.NoetsPerNOE, DefaultBaseFee, 999)
	if err != nil {
		t.Fatal(err)
	}
	rawBad, _ := p2p.EncodeTx(txBadNonce)
	bodyBad, _ := json.Marshal(map[string]string{"tx_base64": base64.StdEncoding.EncodeToString(rawBad)})
	badResp, err := http.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(bodyBad))
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode == http.StatusOK {
		t.Fatal("expected rejected tx to return non-200")
	}
	if got := dn.committedPublishSeq.Load(); got != seqBefore {
		t.Fatalf("rejected POST /api/tx/submit republished committed snapshot: seq=%d want=%d", got, seqBefore)
	}

	// 3. Simulated P2P OnTxDropped must NOT republish committed snapshot.
	fakeDropID := ncrypto.DomainHash("r8-p0-3-drop", []byte("dropped-tx"))
	dn.mu.Lock()
	dn.recordDroppedTxsLocked("BFT/P2P", []ledger.TxRejection{{
		TxID:   fakeDropID,
		Type:   ledger.TxTransfer,
		Sender: aliceKP.Address,
		Nonce:  77,
		Height: 1,
		Epoch:  1,
		Reason: "evicted-test",
	}})
	dn.publishMempoolSnapshotLocked()
	dn.mu.Unlock()
	if got := dn.committedPublishSeq.Load(); got != seqBefore {
		t.Fatalf("OnTxDropped republished committed snapshot: seq=%d want=%d", got, seqBefore)
	}

	// Dropped tx status must be visible via /api/tx?id=...
	txResp, err := http.Get(srv.URL + "/api/tx?id=" + fakeDropID.Hex())
	if err != nil {
		t.Fatal(err)
	}
	var dropRec TxStatusRecord
	if err := json.NewDecoder(txResp.Body).Decode(&dropRec); err != nil {
		t.Fatal(err)
	}
	txResp.Body.Close()
	if txResp.StatusCode != http.StatusOK || dropRec.Status != "rejected" {
		t.Fatalf("expected dropped tx status=rejected, got code=%d rec=%+v", txResp.StatusCode, dropRec)
	}

	// 4. Producing a block MUST republish committed snapshot exactly once.
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatal(err)
	}
	if got := dn.committedPublishSeq.Load(); got != seqBefore+1 {
		t.Fatalf("ProduceBlocks(1) committedPublishSeq=%d want=%d", got, seqBefore+1)
	}
}

// TestR8_P0_3_IncludedTxNeverOverwrittenByRejected verifies that an already-included
// transaction can NEVER be overwritten by "rejected", even after it is evicted from
// the bounded 1024-entry txStatuses ring and then re-submitted or reported as dropped.
func TestR8_P0_3_IncludedTxNeverOverwrittenByRejected(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()

	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	aliceKP := clientMustDemoKey(t, "Alice")
	carolKP := clientMustDemoKey(t, "Carol")
	tx1, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1*protocol.NoetsPerNOE, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	clientSubmitTxOverHTTP(t, srv.URL, tx1)
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatal(err)
	}

	// Evict tx1 from the bounded 1024-entry recent txStatuses ring.
	dn.mu.Lock()
	for i := 0; i < maxTrackedTxStatuses+64; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i))
		h := ncrypto.DomainHash("evict-ring", buf[:])
		dn.recordTxStatusLocked(h, &TxStatusRecord{
			TxID:   h.Hex(),
			Status: "rejected",
			Reason: "noise",
		})
	}
	dn.publishMempoolSnapshotLocked()
	dn.mu.Unlock()

	// Attack 1: Replay the already-included tx1 via POST /api/tx/submit (fails with ErrInvalidNonce).
	raw, _ := p2p.EncodeTx(tx1)
	body, _ := json.Marshal(map[string]string{"tx_base64": base64.StdEncoding.EncodeToString(raw)})
	repResp, err := http.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	repResp.Body.Close()
	if repResp.StatusCode == http.StatusOK {
		t.Fatal("expected replayed tx1 to fail mempool submission")
	}

	// Attack 2: Deliver a stale P2P OnTxDropped callback for tx1.
	dn.mu.Lock()
	dn.recordDroppedTxsLocked("BFT/P2P", []ledger.TxRejection{{
		TxID:   tx1.ID(),
		Type:   tx1.Type,
		Sender: tx1.Sender,
		Nonce:  tx1.Nonce,
		Height: 2,
		Epoch:  1,
		Reason: "stale-drop",
	}})
	dn.publishMempoolSnapshotLocked()
	dn.mu.Unlock()

	// GET /api/tx?id=<tx1> MUST STILL report status="included" at block_height=1!
	txResp, err := http.Get(srv.URL + "/api/tx?id=" + tx1.ID().Hex())
	if err != nil {
		t.Fatal(err)
	}
	var rec TxStatusRecord
	if err := json.NewDecoder(txResp.Body).Decode(&rec); err != nil {
		t.Fatal(err)
	}
	txResp.Body.Close()
	if txResp.StatusCode != http.StatusOK || rec.Status != "included" || rec.BlockHeight != 1 {
		t.Fatalf("included tx1 was overwritten! code=%d rec=%+v", txResp.StatusCode, rec)
	}
}

// TestR8_P0_3_TxLookupLimitHeightPruning verifies height-segmented eviction
// (go-ethereum --txlookuplimit semantics) in the node's persistent txIndex trie.
func TestR8_P0_3_TxLookupLimitHeightPruning(t *testing.T) {
	dn, err := NewDevnetNodeWithConfig(Config{
		Network:       NetworkDevnet,
		TxLookupLimit: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()

	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	aliceKP := clientMustDemoKey(t, "Alice")
	carolKP := clientMustDemoKey(t, "Carol")

	txEarly, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1*protocol.NoetsPerNOE, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	clientSubmitTxOverHTTP(t, srv.URL, txEarly)
	if _, err := dn.ProduceBlocks(10); err != nil {
		t.Fatal(err)
	}

	txLate, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1*protocol.NoetsPerNOE, DefaultBaseFee, 1)
	if err != nil {
		t.Fatal(err)
	}
	clientSubmitTxOverHTTP(t, srv.URL, txLate)
	if _, err := dn.ProduceBlocks(3); err != nil {
		t.Fatal(err)
	}

	// Evict recent ring so GET /api/tx relies strictly on committed TxIndex.
	dn.mu.Lock()
	dn.txStatuses = make(map[ncrypto.Hash]*TxStatusRecord)
	dn.txStatusRingPos = 0
	dn.txStatusRingLen = 0
	dn.recentTxRingPos = 0
	dn.recentTxRingLen = 0
	dn.recentTxStatusesDirty = false
	dn.recentTxStatuses = nil
	dn.publishMempoolSnapshotLocked()
	dn.mu.Unlock()

	// At tip=13 with TxLookupLimit=8, height 1 is pruned (1 <= 13-8=5), height 11 is retained.
	rEarly, err := http.Get(srv.URL + "/api/tx?id=" + txEarly.ID().Hex())
	if err != nil {
		t.Fatal(err)
	}
	rEarly.Body.Close()
	if rEarly.StatusCode != http.StatusNotFound {
		t.Fatalf("expected height-1 tx evicted past TxLookupLimit=8 at height 13, got status %d", rEarly.StatusCode)
	}

	rLate, err := http.Get(srv.URL + "/api/tx?id=" + txLate.ID().Hex())
	if err != nil {
		t.Fatal(err)
	}
	var lateRec TxStatusRecord
	if err := json.NewDecoder(rLate.Body).Decode(&lateRec); err != nil {
		t.Fatal(err)
	}
	rLate.Body.Close()
	if rLate.StatusCode != http.StatusOK || lateRec.Status != "included" || lateRec.BlockHeight != 11 {
		t.Fatalf("expected height-11 tx retained in TxIndex, got code=%d rec=%+v", rLate.StatusCode, lateRec)
	}
}

// TestR9_P0_2_FullMempool4096SubmitAndDropAreO1UnderLock verifies Round-10 P0 #4:
// with a full 4,096-tx mempool populated by 4,096 DISTINCT senders (forcing
// indexed min-heap eviction on every higher-fee probe), POST /api/tx/submit and
// P2P OnTxDropped stay O(log N) under consensus lock n.mu (no linear sender
// scan, no MempoolSummary scan, no full txStatuses copy).
func TestR9_P0_2_FullMempool4096SubmitAndDropAreO1UnderLock(t *testing.T) {
	proposerKP, err := devnetKey("devnet-proposer")
	if err != nil {
		t.Fatal(err)
	}
	carolKP := clientMustDemoKey(t, "Carol")

	const numSenders = 4096 // 4,096 distinct senders (1 tx each) -> full pending mempool
	const probeWarmup = 3
	const probeRounds = 15
	totalProbes := 2 * (probeWarmup + probeRounds)
	senders := auditR10CKeys(t, "r10-p0-4-distinct-mp-sender", numSenders+totalProbes)
	fillKPs := senders[:numSenders]
	probeKPs := senders[numSenders:]

	netSpec, err := ResolveNetwork(NetworkDevnet)
	if err != nil {
		t.Fatal(err)
	}
	netSpec.Schedule.CommitBlocks = 50
	netSpec.Policy = netSpec.Policy.WithPhaseDurations(netSpec.Schedule.ToPhaseDurations())

	genBalances := make(map[ncrypto.Address]uint64, len(senders)+1)
	genBalances[carolKP.Address] = 100 * protocol.NoetsPerNOE
	for _, kp := range senders {
		genBalances[kp.Address] = 1000 * protocol.NoetsPerNOE
	}

	chain, err := ledger.NewChain(netSpec.Schedule, netSpec.Policy, proposerKP, genBalances, miner.NewByteUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	dn := &DevnetNode{
		Network:       netSpec,
		Chain:         chain,
		Proposer:      proposerKP,
		AccountAddrs:  map[string]ncrypto.Address{"Carol": carolKP.Address},
		AccOrder:      []string{"Carol"},
		CanaryExams:   make(map[uint64]*evalvm.Exam),
		FullExams:     make(map[uint64]*evalvm.Exam),
		ExamBundles:   make(map[uint64]*miner.RealityBundle),
		txStatuses:    make(map[ncrypto.Hash]*TxStatusRecord),
		chainVerified: true,
		BaseTime:      1700000000,
	}
	dn.mu.Lock()
	dn.publishCommittedSnapshotLocked()
	dn.publishMempoolSnapshotLocked()
	dn.mu.Unlock()

	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()
	client := &http.Client{Timeout: 5 * time.Second}

	baseTxs := auditR10CSign(t, fillKPs, carolKP.Address, DefaultBaseFee, func(int) uint64 { return 0 })
	probeTxs := auditR10CSign(t, probeKPs, carolKP.Address, DefaultBaseFee*3, func(int) uint64 { return 0 })
	probePayloads := make([][]byte, len(probeTxs))
	for i, tx := range probeTxs {
		raw, rerr := p2p.EncodeTx(tx)
		if rerr != nil {
			t.Fatal(rerr)
		}
		probePayloads[i], _ = json.Marshal(map[string]string{
			"tx_base64": base64.StdEncoding.EncodeToString(raw),
		})
	}

	type submitProbeReport struct {
		wallMedian      time.Duration
		workPerTx       ledger.WorkCounters
		maxEvictTouched uint64
		totalEvictSteps uint64
	}
	measureSubmit := func(offset int) submitProbeReport {
		t.Helper()
		for i := 0; i < probeWarmup; i++ {
			resp, err := client.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(probePayloads[offset+i]))
			if err != nil {
				t.Fatalf("submit warmup %d: %v", offset+i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("submit warmup %d status=%d", offset+i, resp.StatusCode)
			}
		}
		const subBatchSize = 5
		subBatchCount := probeRounds / subBatchSize
		batchDurs := make([]time.Duration, 0, subBatchCount)
		wcBefore := ledger.SnapshotWorkCounters()
		var maxEvict, sumEvict uint64
		for b := 0; b < subBatchCount; b++ {
			bStart := time.Now()
			for j := 0; j < subBatchSize; j++ {
				idx := offset + probeWarmup + b*subBatchSize + j
				resp, err := client.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(probePayloads[idx]))
				if err != nil {
					t.Fatalf("submit probe %d: %v", idx, err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("submit probe %d status=%d", idx, resp.StatusCode)
				}
				st := dn.Chain.LastSubmitTxStats()
				if st.EvictionTouched > maxEvict {
					maxEvict = st.EvictionTouched
				}
				sumEvict += st.EvictionTouched
			}
			batchDurs = append(batchDurs, time.Since(bStart)/subBatchSize)
		}
		wcDelta := ledger.SnapshotWorkCounters().Delta(wcBefore)
		sort.Slice(batchDurs, func(i, j int) bool { return batchDurs[i] < batchDurs[j] })
		return submitProbeReport{
			wallMedian:      batchDurs[len(batchDurs)/2],
			workPerTx:       wcDelta,
			maxEvictTouched: maxEvict,
			totalEvictSteps: sumEvict,
		}
	}

	// Stage 1: Fill 64 distinct senders with MaxMempoolSize=64 so every probe
	// exercises full-pool eviction at N=64 (apples-to-apples with N=4,096).
	dn.Chain.MaxMempoolSize = 64
	for i := 0; i < 64; i++ {
		if _, err := dn.SubmitSignedTx(baseTxs[i]); err != nil {
			t.Fatalf("seed tx %d: %v", i, err)
		}
	}
	runtime.GC()
	smallSubmit := measureSubmit(0)

	// Stage 2: Raise cap to 4,096 and fill mempool to full capacity (4,096/4,096 distinct senders).
	dn.Chain.MaxMempoolSize = ledger.DefaultMaxMempoolSize
	for i := 64; i < len(baseTxs); i++ {
		if dn.Chain.PendingMempoolCount() >= ledger.DefaultMaxMempoolSize {
			break
		}
		if _, err := dn.SubmitSignedTx(baseTxs[i]); err != nil {
			break
		}
	}
	if dn.Chain.PendingMempoolCount() != ledger.DefaultMaxMempoolSize {
		t.Fatalf("expected full mempool %d, got %d", ledger.DefaultMaxMempoolSize, dn.Chain.PendingMempoolCount())
	}
	runtime.GC()
	fullSubmit := measureSubmit(probeWarmup + probeRounds)

	// Also measure OnTxDropped deterministic execution-point work at full 4,096-sender mempool.
	dropDurs := make([]time.Duration, 0, 10)
	dropWCBefore := ledger.SnapshotWorkCounters()
	for i := 0; i < 10; i++ {
		rej := []ledger.TxRejection{{
			TxID:   ncrypto.DomainHash("r9-drop", []byte{byte(i)}),
			Type:   ledger.TxTransfer,
			Sender: probeKPs[0].Address,
			Nonce:  uint64(1000 + i),
			Reason: "test drop",
			Height: 1,
			Epoch:  1,
		}}
		t0 := time.Now()
		dn.mu.Lock()
		dn.recordDroppedTxsLocked("TEST", rej)
		dn.storeMempoolSnapshotLocked()
		dn.mu.Unlock()
		dropDurs = append(dropDurs, time.Since(t0))
	}
	dropWC := ledger.SnapshotWorkCounters().Delta(dropWCBefore)
	sort.Slice(dropDurs, func(i, j int) bool { return dropDurs[i] < dropDurs[j] })
	dropMedian := dropDurs[len(dropDurs)/2]

	var wallRatio float64
	if smallSubmit.wallMedian > 0 {
		wallRatio = float64(fullSubmit.wallMedian) / float64(smallSubmit.wallMedian)
	}
	if smallSubmit.workPerTx.Trie32NodeVisits == 0 {
		t.Fatalf("degenerate zero Trie32NodeVisits baseline at M=64")
	}
	trieSubmitRatio := float64(fullSubmit.workPerTx.Trie32NodeVisits) / float64(smallSubmit.workPerTx.Trie32NodeVisits)
	evictRatio := float64(fullSubmit.totalEvictSteps) / float64(smallSubmit.totalEvictSteps)

	// Round-12 P0 #3 (B1/B2): Wall-clock timings are diagnostic log-only; all
	// hard gates assert real execution-point deterministic work counters.
	t.Logf("Round-12 P0 #3 full-mempool O(log N) distinct-sender report (wall-clock log-only):")
	t.Logf("  wall: submit@64=%v | submit@4096=%v (ratio=%.2fx) | OnTxDropped@4096=%v",
		smallSubmit.wallMedian, fullSubmit.wallMedian, wallRatio, dropMedian)
	t.Logf("  work@64   (%d submits): verify=%d txID=%d byID=%d blocks=%d acct=%d evictSum=%d(max=%d) trieVisits=%d",
		probeRounds, smallSubmit.workPerTx.VerifySigCalls, smallSubmit.workPerTx.TxIDComputes, smallSubmit.workPerTx.MempoolByIDSteps,
		smallSubmit.workPerTx.BlockIterSteps, smallSubmit.workPerTx.AccountTableSteps,
		smallSubmit.totalEvictSteps, smallSubmit.maxEvictTouched, smallSubmit.workPerTx.Trie32NodeVisits)
	t.Logf("  work@4096 (%d submits): verify=%d txID=%d byID=%d blocks=%d acct=%d evictSum=%d(max=%d) trieVisits=%d | trieRatio=%.2fx evictRatio=%.2fx",
		probeRounds, fullSubmit.workPerTx.VerifySigCalls, fullSubmit.workPerTx.TxIDComputes, fullSubmit.workPerTx.MempoolByIDSteps,
		fullSubmit.workPerTx.BlockIterSteps, fullSubmit.workPerTx.AccountTableSteps,
		fullSubmit.totalEvictSteps, fullSubmit.maxEvictTouched, fullSubmit.workPerTx.Trie32NodeVisits, trieSubmitRatio, evictRatio)
	t.Logf("  OnTxDropped@4096 (10 calls): byID=%d blocks=%d acct=%d trieVisits=%d (%.1f/call)",
		dropWC.MempoolByIDSteps, dropWC.BlockIterSteps, dropWC.AccountTableSteps, dropWC.Trie32NodeVisits, float64(dropWC.Trie32NodeVisits)/10.0)

	if smallSubmit.workPerTx.VerifySigCalls != probeRounds || fullSubmit.workPerTx.VerifySigCalls != probeRounds {
		t.Errorf("expected exact 1 ML-DSA verify per submit: @64=%d @4096=%d want=%d",
			smallSubmit.workPerTx.VerifySigCalls, fullSubmit.workPerTx.VerifySigCalls, probeRounds)
	}
	if smallSubmit.workPerTx.TxIDComputes != fullSubmit.workPerTx.TxIDComputes || fullSubmit.workPerTx.TxIDComputes > 3*probeRounds {
		t.Errorf("expected O(1) Tx.ID() computes per HTTP submit (independent of pool size): @64=%d @4096=%d limit=%d",
			smallSubmit.workPerTx.TxIDComputes, fullSubmit.workPerTx.TxIDComputes, 3*probeRounds)
	}
	if smallSubmit.workPerTx.MempoolByIDSteps != 0 || fullSubmit.workPerTx.MempoolByIDSteps != 0 ||
		smallSubmit.workPerTx.MempoolAcctSteps != 0 || fullSubmit.workPerTx.MempoolAcctSteps != 0 {
		t.Errorf("POST /api/tx/submit scanned mempool linearly: @64=(byID=%d,acct=%d) @4096=(byID=%d,acct=%d) (want 0)",
			smallSubmit.workPerTx.MempoolByIDSteps, smallSubmit.workPerTx.MempoolAcctSteps,
			fullSubmit.workPerTx.MempoolByIDSteps, fullSubmit.workPerTx.MempoolAcctSteps)
	}
	if smallSubmit.workPerTx.BlockIterSteps != 0 || fullSubmit.workPerTx.BlockIterSteps != 0 ||
		smallSubmit.workPerTx.AccountTableSteps != 0 || fullSubmit.workPerTx.AccountTableSteps != 0 {
		t.Errorf("POST /api/tx/submit unexpectedly scanned blocks/accounts: @64=(blk=%d,acct=%d) @4096=(blk=%d,acct=%d)",
			smallSubmit.workPerTx.BlockIterSteps, smallSubmit.workPerTx.AccountTableSteps,
			fullSubmit.workPerTx.BlockIterSteps, fullSubmit.workPerTx.AccountTableSteps)
	}
	if fullSubmit.maxEvictTouched > 48 { // <= 4 * log2(4096)
		t.Errorf("full-mempool eviction touched %d > 48 (4*log2(4096))", fullSubmit.maxEvictTouched)
	}
	if evictRatio > 2.5 {
		t.Errorf("full-mempool eviction steps grew super-logarithmically across 64x pool size: %.2fx > 2.5x", evictRatio)
	}
	if trieSubmitRatio > 2.0 {
		t.Errorf("POST /api/tx/submit Trie32 node visits grew super-logarithmically across 64x pool size: %.2fx > 2.0x (@64=%d, @4096=%d)",
			trieSubmitRatio, smallSubmit.workPerTx.Trie32NodeVisits, fullSubmit.workPerTx.Trie32NodeVisits)
	}
	if dropWC.MempoolByIDSteps != 0 || dropWC.MempoolAcctSteps != 0 || dropWC.BlockIterSteps != 0 || dropWC.AccountTableSteps != 0 {
		t.Errorf("OnTxDropped scanned mempool/blocks/accounts linearly: %+v", dropWC)
	}
	if dropWC.Trie32NodeVisits > 640 { // <= 64 node visits per drop across 10 calls
		t.Errorf("OnTxDropped@4096 Trie32 node visits too high: %d across 10 calls (limit 640)", dropWC.Trie32NodeVisits)
	}
}

// TestR8_P0_3_RealisticScale2kTo200kAccountsAnd100kHistoricalTxs is the mandatory
// realistic-scale behavioral test updated per Round-11 Discipline #2 & P0 #3:
//   - Generates 100,352 REAL signed TxTransfer transactions (98 blocks x 1,024 txs
//     in non-race; 10 blocks x 1,024 = 10,240 under -race unless NOEGESIS_FULL_100K_SCALE=1)
//     and replays every block onto the measured follower node through REAL Chain.ApplyBlock.
//   - Scales historical txs (1,024 -> 100,352) and accounts (2,000 -> 200,000) and
//     gates strictly on deterministic runtime TotalAlloc byte ratios (<= 1.5x)
//     across ProduceBlockWithExam (history), publishCommittedSnapshotLocked
//     (history + accounts), and POST /api/tx/submit (accounts), logging wall-clock
//     medians and IQRs as diagnostic reports only.
func TestR8_P0_3_RealisticScale2kTo200kAccountsAnd100kHistoricalTxs(t *testing.T) {
	aliceKP := clientMustDemoKey(t, "Alice")
	carolKP := clientMustDemoKey(t, "Carol")
	proposerKP, err := devnetKey("devnet-proposer")
	if err != nil {
		t.Fatal(err)
	}

	// Build real signed TxTransfers across 16 senders (64/block <= DefaultMaxMempoolPerSender=64)
	// packed into real blocks of 1,024 txs (<= MaxBlockTxs=2048, ~5.5 MiB/block <= MaxBlockTxBytes=8 MiB).
	// Non-race runs execute 98 blocks = 100,352 real on-chain txs through consensus.
	// Under -race (where pure-Go ML-DSA-65 instrumentation slows each verify ~15-20x),
	// default CI runtime uses 10 blocks = 10,240 real on-chain txs (while keeping
	// full 2k -> 200k account scaling and <= 1.5x deterministic ratio gates) unless
	// NOEGESIS_FULL_100K_SCALE=1 is set.
	const histSenders = 16
	const noncesPerBlockPerSender = 64
	histBlocks := 98 // 98 * 1,024 = 100,352 real ApplyBlock on-chain txs
	histCheckBlocks := 98
	if testRaceEnabled && os.Getenv("NOEGESIS_FULL_100K_SCALE") != "1" {
		histBlocks = 10 // 10 * 1,024 = 10,240 real ApplyBlock on-chain txs under -race (~30s CI budget)
		histCheckBlocks = 10
	}
	txsPerHistSender := histBlocks * noncesPerBlockPerSender
	const txsPerBlock = histSenders * noncesPerBlockPerSender // 1,024

	histKPs := make([]*ncrypto.KeyPair, histSenders)
	for i := range histKPs {
		var seed [8]byte
		binary.BigEndian.PutUint64(seed[:], uint64(50000+i))
		kp, kerr := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r9-hist-sender", seed[:]))
		if kerr != nil {
			t.Fatal(kerr)
		}
		histKPs[i] = kp
	}

	// blockTxs[b] holds 1,024 real signed TxTransfers: 64 contiguous nonces from each of the 16 senders.
	blockTxs := make([][]*ledger.Tx, histBlocks)
	for b := 0; b < histBlocks; b++ {
		blockTxs[b] = make([]*ledger.Tx, txsPerBlock)
	}
	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	var wg sync.WaitGroup
	perWorker := (histSenders + workers - 1) / workers
	for w := 0; w < workers; w++ {
		s0 := w * perWorker
		s1 := s0 + perWorker
		if s1 > histSenders {
			s1 = histSenders
		}
		if s0 >= s1 {
			continue
		}
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for s := start; s < end; s++ {
				for b := 0; b < histBlocks; b++ {
					for k := 0; k < noncesPerBlockPerSender; k++ {
						nonce := uint64(b*noncesPerBlockPerSender + k)
						tx, terr := ledger.NewTransferTx(histKPs[s], carolKP.Address, 10, DefaultBaseFee, nonce)
						if terr != nil {
							panic(terr)
						}
						blockTxs[b][s*noncesPerBlockPerSender+k] = tx
					}
				}
			}
		}(s0, s1)
	}
	wg.Wait()
	sampleEarlyHistID := blockTxs[0][0].ID()

	type scaleMetrics struct {
		publishMedian     time.Duration
		publishP25        time.Duration
		publishP75        time.Duration
		produceMedian     time.Duration
		produceP25        time.Duration
		produceP75        time.Duration
		submitMedian      time.Duration
		balanceMedian     time.Duration
		txLookupEarly     time.Duration
		txLookupLate      time.Duration
		publishAllocBytes uint64
		produceAllocBytes uint64
		submitAllocBytes  uint64
		submitWork        ledger.WorkCounters
		produceWork       ledger.WorkCounters
		publishWork       ledger.WorkCounters
		indexedTxs        int
	}

	type preparedScaleNode struct {
		dn               *DevnetNode
		followerChain    *ledger.Chain
		numHistBlocks    int
		indexedTxs       int
		txsPerHistSender int
	}
	prepareNode := func(numAccounts, numHistBlocks int) (*preparedScaleNode, error) {
		netSpec, err := ResolveNetwork(NetworkDevnet)
		if err != nil {
			return nil, err
		}
		// Keep all historical blocks + measurement rounds inside Epoch 1 Commit stage.
		netSpec.Schedule.CommitBlocks = uint64(numHistBlocks + 80)
		netSpec.Policy = netSpec.Policy.WithPhaseDurations(netSpec.Schedule.ToPhaseDurations())

		genBalances := make(map[ncrypto.Address]uint64, numAccounts+histSenders+2)
		genBalances[aliceKP.Address] = 100_000 * protocol.NoetsPerNOE
		genBalances[carolKP.Address] = 100_000 * protocol.NoetsPerNOE
		for _, kp := range histKPs {
			genBalances[kp.Address] = 1000 * protocol.NoetsPerNOE
		}
		for i := 0; i < numAccounts; i++ {
			var seed [8]byte
			binary.BigEndian.PutUint64(seed[:], uint64(i+1))
			addr := ncrypto.Address(ncrypto.DomainHash("r8-scale-acct", seed[:]))
			genBalances[addr] = 1 * protocol.NoetsPerNOE
		}

		// Produce numHistBlocks real blocks on srcChain AND replay EVERY single
		// historical block onto followerChain via real Chain.ApplyBlock(blk) so
		// all historical state on the measured node genuinely passed through ApplyBlock.
		srcChain, err := ledger.NewChain(netSpec.Schedule, netSpec.Policy, proposerKP, genBalances, miner.NewByteUniformBrain())
		if err != nil {
			return nil, fmt.Errorf("NewChain(%d accts): %w", numAccounts, err)
		}
		followerChain, err := ledger.NewChain(netSpec.Schedule, netSpec.Policy, proposerKP, genBalances, miner.NewByteUniformBrain())
		if err != nil {
			return nil, fmt.Errorf("NewChain follower(%d accts): %w", numAccounts, err)
		}
		followerChain.SetTxLookupLimit(ledger.TxLookupUnlimited)

		dn := &DevnetNode{
			Network:       netSpec,
			Chain:         followerChain,
			Proposer:      proposerKP,
			AccountAddrs:  map[string]ncrypto.Address{"Alice": aliceKP.Address, "Carol": carolKP.Address},
			AccOrder:      []string{"Alice", "Carol"},
			CanaryExams:   make(map[uint64]*evalvm.Exam),
			FullExams:     make(map[uint64]*evalvm.Exam),
			ExamBundles:   make(map[uint64]*miner.RealityBundle),
			txStatuses:    make(map[ncrypto.Hash]*TxStatusRecord),
			txLookupLimit: ledger.TxLookupUnlimited,
			chainVerified: true,
			BaseTime:      1700000000,
			Lineage: []BrainGeneration{{
				Generation: 0,
				Name:       "Genesis",
				Winner:     "Genesis",
				Brain:      miner.NewByteUniformBrain(),
			}},
		}
		dn.mu.Lock()
		dn.publishCommittedSnapshotLocked()
		dn.publishMempoolSnapshotLocked()
		dn.mu.Unlock()

		for b := 0; b < numHistBlocks; b++ {
			for _, tx := range blockTxs[b] {
				if err := srcChain.SubmitTx(tx); err != nil {
					return nil, fmt.Errorf("seed hist block %d SubmitTx: %w", b+1, err)
				}
			}
			ts := dn.BaseTime + int64(b+1)
			blk, err := srcChain.ProduceBlockWithExam(proposerKP, ts, nil)
			if err != nil {
				return nil, fmt.Errorf("seed hist block %d ProduceBlockWithExam: %w", b+1, err)
			}
			if len(blk.Txs) != txsPerBlock {
				return nil, fmt.Errorf("hist block %d expected %d txs, got %d", b+1, txsPerBlock, len(blk.Txs))
			}
			if err := followerChain.ApplyBlock(blk); err != nil {
				return nil, fmt.Errorf("follower ApplyBlock(hist block %d) failed: %w", b+1, err)
			}
		}
		// Release producer chain before measuring follower steady-state allocations/latency.
		srcChain = nil
		dn.mu.Lock()
		dn.publishCommittedSnapshotLocked()
		dn.publishMempoolSnapshotLocked()
		dn.mu.Unlock()

		wantIndexed := numHistBlocks * txsPerBlock
		indexedTxs := dn.txIndexTrie.Len()
		if indexedTxs < wantIndexed {
			return nil, fmt.Errorf("expected >= %d real indexed on-chain txs, got %d", wantIndexed, indexedTxs)
		}
		wantSenderNonce := uint64(numHistBlocks * (txsPerHistSender / histBlocks))
		if gotNonce := followerChain.NextNonce(histKPs[0].Address); gotNonce != wantSenderNonce {
			return nil, fmt.Errorf("expected real sender nonce %d, got %d", wantSenderNonce, gotNonce)
		}
		return &preparedScaleNode{
			dn:               dn,
			followerChain:    followerChain,
			numHistBlocks:    numHistBlocks,
			indexedTxs:       indexedTxs,
			txsPerHistSender: txsPerHistSender,
		}, nil
	}

	measurePrepared := func(p *preparedScaleNode) scaleMetrics {
		t.Helper()
		dn := p.dn
		followerChain := p.followerChain
		numHistBlocks := p.numHistBlocks
		indexedTxs := p.indexedTxs

		srv := httptest.NewServer(dn.Handler())
		defer srv.Close()
		client := &http.Client{Timeout: 5 * time.Second}

		runtime.GC()

		// Phase 1: Measure steady-state POST /api/tx/submit over a contiguous batch
		// of 4 senders x 48 txs = 192 real HTTP submissions.
		const (
			submitWarmup     = 4
			submitSenders    = 4
			submitPerSender  = 48
			totalSubmitProbe = submitSenders * submitPerSender
		)
		warmupPayloads := make([][]byte, 0, submitWarmup)
		for i := 0; i < submitWarmup; i++ {
			tx, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1000, DefaultBaseFee, uint64(i))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := p2p.EncodeTx(tx)
			if err != nil {
				t.Fatal(err)
			}
			p, _ := json.Marshal(map[string]string{"tx_base64": base64.StdEncoding.EncodeToString(raw)})
			warmupPayloads = append(warmupPayloads, p)
		}
		probePayloads := make([][]byte, 0, totalSubmitProbe)
		for s := 0; s < submitSenders; s++ {
			baseNonce := followerChain.NextNonce(histKPs[s].Address)
			for k := 0; k < submitPerSender; k++ {
				tx, err := ledger.NewTransferTx(histKPs[s], carolKP.Address, 1000, DefaultBaseFee, baseNonce+uint64(k))
				if err != nil {
					t.Fatal(err)
				}
				raw, err := p2p.EncodeTx(tx)
				if err != nil {
					t.Fatal(err)
				}
				p, _ := json.Marshal(map[string]string{"tx_base64": base64.StdEncoding.EncodeToString(raw)})
				probePayloads = append(probePayloads, p)
			}
		}

		for i, payload := range warmupPayloads {
			resp, err := client.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(payload))
			if err != nil {
				t.Fatalf("submit warmup %d: %v", i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("submit warmup %d status=%d", i, resp.StatusCode)
			}
		}

		// Flush setup garbage before timing HTTP submits and take the median across
		// 6 sub-batches of 32 submits so a single GC mark cycle on a 200k-account
		// -race heap does not skew the measurement.
		runtime.GC()
		seqBefore := dn.committedPublishSeq.Load()
		var msSub0, msSub1 runtime.MemStats
		runtime.ReadMemStats(&msSub0)
		wcSub0 := ledger.SnapshotWorkCounters()
		const subBatchSize = 32
		subBatchCount := totalSubmitProbe / subBatchSize
		subBatchDurs := make([]time.Duration, 0, subBatchCount)
		for b := 0; b < subBatchCount; b++ {
			tSubBatch := time.Now()
			for j := 0; j < subBatchSize; j++ {
				i := b*subBatchSize + j
				resp, err := client.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(probePayloads[i]))
				if err != nil {
					t.Fatalf("submit probe %d: %v", i, err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("submit probe %d status=%d", i, resp.StatusCode)
				}
			}
			subBatchDurs = append(subBatchDurs, time.Since(tSubBatch)/subBatchSize)
		}
		submitWork := ledger.SnapshotWorkCounters().Delta(wcSub0)
		runtime.ReadMemStats(&msSub1)
		submitAllocBytes := uint64(0)
		if msSub1.TotalAlloc > msSub0.TotalAlloc {
			submitAllocBytes = (msSub1.TotalAlloc - msSub0.TotalAlloc) / totalSubmitProbe
		}
		if dn.committedPublishSeq.Load() != seqBefore {
			t.Fatalf("POST /api/tx/submit batch unexpectedly republished committed snapshot")
		}
		sort.Slice(subBatchDurs, func(i, j int) bool { return subBatchDurs[i] < subBatchDurs[j] })
		submitAvg := subBatchDurs[len(subBatchDurs)/2]

		// Commit the submitted batch in 1 block so Alice nonce advances to submitWarmup.
		dn.mu.Lock()
		tsInit := dn.BaseTime + int64(dn.Chain.Height()+1)
		blkInit, err := dn.Chain.ProduceBlockWithExam(dn.Proposer, tsInit, nil)
		if err != nil || blkInit == nil || len(blkInit.Txs) != submitWarmup+totalSubmitProbe {
			dn.mu.Unlock()
			t.Fatalf("commit submit batch: err=%v blk=%v", err, blkInit)
		}
		dn.recordBlockExamLocked(blkInit)
		dn.recordBlockTxsLocked(blkInit)
		dn.syncLineageLocked()
		dn.publishCommittedSnapshotLocked()
		dn.storeMempoolSnapshotLocked()
		dn.mu.Unlock()

		// Phase 2: Measure BOTH real block production AND per-block
		// publishCommittedSnapshotLocked() + storeMempoolSnapshotLocked()
		// EXACTLY ONCE per distinct committed block height (zero same-block
		// repetition, so per-height O(N) regressions like AUDIT_MUT=pubgated
		// cannot be diluted, Round-10 P0 #4).
		const (
			pubWarmup = 3
			pubRounds = 25
		)
		pubDurs := make([]time.Duration, 0, pubRounds)
		prodDurs := make([]time.Duration, 0, pubRounds)
		balanceDurs := make([]time.Duration, 0, pubRounds)
		var totalPubAlloc, totalProdAlloc uint64
		var totalProdWork, totalPubWork ledger.WorkCounters

		for r := 0; r < pubWarmup+pubRounds; r++ {
			nonce := uint64(submitWarmup + r)
			tx, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1000, DefaultBaseFee, nonce)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := dn.SubmitSignedTx(tx); err != nil {
				t.Fatalf("SubmitSignedTx publish round %d: %v", r, err)
			}

			dn.mu.Lock()
			ts := dn.BaseTime + int64(dn.Chain.Height()+1)
			var mProd0, mProd1 runtime.MemStats
			var wcProd0 ledger.WorkCounters
			if r >= pubWarmup {
				runtime.ReadMemStats(&mProd0)
				wcProd0 = ledger.SnapshotWorkCounters()
			}
			tProd := time.Now()
			blk, err := dn.Chain.ProduceBlockWithExam(dn.Proposer, ts, nil)
			prodElapsed := time.Since(tProd)
			if r >= pubWarmup {
				dProd := ledger.SnapshotWorkCounters().Delta(wcProd0)
				totalProdWork.BlockIterSteps += dProd.BlockIterSteps
				totalProdWork.MempoolByIDSteps += dProd.MempoolByIDSteps
				totalProdWork.MempoolAcctSteps += dProd.MempoolAcctSteps
				totalProdWork.AccountTableSteps += dProd.AccountTableSteps
				totalProdWork.TxIndexIterSteps += dProd.TxIndexIterSteps
				totalProdWork.VerifySigCalls += dProd.VerifySigCalls
				totalProdWork.TxIDComputes += dProd.TxIDComputes
				totalProdWork.Trie32NodeVisits += dProd.Trie32NodeVisits
				runtime.ReadMemStats(&mProd1)
				if mProd1.TotalAlloc > mProd0.TotalAlloc {
					totalProdAlloc += mProd1.TotalAlloc - mProd0.TotalAlloc
				}
			}
			if err != nil || blk == nil || len(blk.Txs) != 1 {
				dn.mu.Unlock()
				t.Fatalf("ProduceBlockWithExam round %d: err=%v blk=%v", r, err, blk)
			}
			dn.recordBlockExamLocked(blk)
			dn.recordBlockTxsLocked(blk)
			dn.syncLineageLocked()
			var mPub0, mPub1 runtime.MemStats
			var wcPub0 ledger.WorkCounters
			if r >= pubWarmup {
				runtime.ReadMemStats(&mPub0)
				wcPub0 = ledger.SnapshotWorkCounters()
			}
			tPub := time.Now()
			dn.publishCommittedSnapshotLocked()
			dn.storeMempoolSnapshotLocked()
			pubElapsed := time.Since(tPub)
			if r >= pubWarmup {
				dPub := ledger.SnapshotWorkCounters().Delta(wcPub0)
				totalPubWork.BlockIterSteps += dPub.BlockIterSteps
				totalPubWork.MempoolByIDSteps += dPub.MempoolByIDSteps
				totalPubWork.MempoolAcctSteps += dPub.MempoolAcctSteps
				totalPubWork.AccountTableSteps += dPub.AccountTableSteps
				totalPubWork.TxIndexIterSteps += dPub.TxIndexIterSteps
				totalPubWork.VerifySigCalls += dPub.VerifySigCalls
				totalPubWork.TxIDComputes += dPub.TxIDComputes
				totalPubWork.Trie32NodeVisits += dPub.Trie32NodeVisits
				runtime.ReadMemStats(&mPub1)
				if mPub1.TotalAlloc > mPub0.TotalAlloc {
					totalPubAlloc += mPub1.TotalAlloc - mPub0.TotalAlloc
				}
			}
			dn.mu.Unlock()

			tBal := time.Now()
			bResp, err := client.Get(srv.URL + "/api/balance?address=" + aliceKP.Address.String())
			balElapsed := time.Since(tBal)
			if err != nil {
				t.Fatal(err)
			}
			var balOut map[string]any
			if err := json.NewDecoder(bResp.Body).Decode(&balOut); err != nil {
				t.Fatal(err)
			}
			bResp.Body.Close()
			if uint64(balOut["nonce"].(float64)) != nonce+1 {
				t.Fatalf("balance nonce=%v want=%d", balOut["nonce"], nonce+1)
			}

			if r >= pubWarmup {
				pubDurs = append(pubDurs, pubElapsed)
				prodDurs = append(prodDurs, prodElapsed)
				balanceDurs = append(balanceDurs, balElapsed)
			}
		}

		lookup := func(id ncrypto.Hash) time.Duration {
			t0 := time.Now()
			resp, err := client.Get(srv.URL + "/api/tx?id=" + id.Hex())
			el := time.Since(t0)
			if err != nil {
				t.Fatal(err)
			}
			var rec TxStatusRecord
			_ = json.NewDecoder(resp.Body).Decode(&rec)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || rec.Status != "included" {
				t.Fatalf("real historical tx %s lookup failed: status=%d rec=%+v", id.Short(), resp.StatusCode, rec)
			}
			return el
		}
		earlyDur := lookup(sampleEarlyHistID)
		lateDur := lookup(blockTxs[numHistBlocks-1][txsPerBlock-1].ID())

		quartiles := func(ds []time.Duration) (p25, med, p75 time.Duration) {
			cp := append([]time.Duration(nil), ds...)
			sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
			n := len(cp)
			return cp[n/4], cp[n/2], cp[(3*n)/4]
		}
		pubP25, pubMed, pubP75 := quartiles(pubDurs)
		prodP25, prodMed, prodP75 := quartiles(prodDurs)
		_, balMed, _ := quartiles(balanceDurs)
		return scaleMetrics{
			publishMedian:     pubMed,
			publishP25:        pubP25,
			publishP75:        pubP75,
			produceMedian:     prodMed,
			produceP25:        prodP25,
			produceP75:        prodP75,
			submitMedian:      submitAvg,
			balanceMedian:     balMed,
			txLookupEarly:     earlyDur,
			txLookupLate:      lateDur,
			publishAllocBytes: totalPubAlloc / pubRounds,
			produceAllocBytes: totalProdAlloc / pubRounds,
			submitAllocBytes:  submitAllocBytes,
			submitWork:        submitWork,
			produceWork:       totalProdWork,
			publishWork:       totalPubWork,
			indexedTxs:        indexedTxs,
		}
	}

	// Dimension A (fixed 2k accounts, 1k -> 100k real ApplyBlock historical txs):
	// guards that BOTH block production (ProduceBlockWithExam) AND HTTP snapshot
	// publishing do NOT grow with historical tx count.
	// Dimension B (100x accounts 2k -> 200k + 100k real ApplyBlock historical txs):
	// guards that per-block incremental snapshot publish (1x/block, zero repeat
	// dilution) and POST /api/tx/submit remain O(touched * log N) / O(log N).
	// Seed the two 100k-tx chains concurrently during setup only, then measure all
	// three nodes strictly sequentially with zero background goroutines so
	// runtime.MemStats.TotalAlloc reflects only the measured node.
	var prepSmall, prepHistLarge, prepLarge *preparedScaleNode
	var errSmall, errHistLarge, errLarge error
	var prepWG sync.WaitGroup
	prepWG.Add(2)
	go func() {
		defer prepWG.Done()
		prepHistLarge, errHistLarge = prepareNode(2_000, histCheckBlocks)
	}()
	go func() {
		defer prepWG.Done()
		prepLarge, errLarge = prepareNode(200_000, histBlocks)
	}()
	prepSmall, errSmall = prepareNode(2_000, 1)
	prepWG.Wait()
	if errSmall != nil {
		t.Fatalf("prepare small: %v", errSmall)
	}
	if errHistLarge != nil {
		t.Fatalf("prepare histLarge: %v", errHistLarge)
	}
	if errLarge != nil {
		t.Fatalf("prepare large: %v", errLarge)
	}

	small := measurePrepared(prepSmall)
	prepSmall = nil
	histLarge := measurePrepared(prepHistLarge)
	prepHistLarge = nil
	large := measurePrepared(prepLarge)
	prepLarge = nil

	if small.publishAllocBytes == 0 || small.produceAllocBytes == 0 || small.submitAllocBytes == 0 {
		t.Fatalf("degenerate zero deterministic allocation baseline: pub=%dB prod=%dB sub=%dB",
			small.publishAllocBytes, small.produceAllocBytes, small.submitAllocBytes)
	}
	if small.publishWork.Trie32NodeVisits == 0 || small.produceWork.Trie32NodeVisits == 0 || small.submitWork.Trie32NodeVisits == 0 {
		t.Fatalf("degenerate zero Trie32NodeVisits baseline: pub=%d prod=%d sub=%d",
			small.publishWork.Trie32NodeVisits, small.produceWork.Trie32NodeVisits, small.submitWork.Trie32NodeVisits)
	}
	histProdAllocRatio := float64(histLarge.produceAllocBytes) / float64(small.produceAllocBytes)
	histPubAllocRatio := float64(histLarge.publishAllocBytes) / float64(small.publishAllocBytes)
	pubAllocRatio := float64(large.publishAllocBytes) / float64(small.publishAllocBytes)
	subAllocRatio := float64(large.submitAllocBytes) / float64(small.submitAllocBytes)

	histProdTrieRatio := float64(histLarge.produceWork.Trie32NodeVisits) / float64(small.produceWork.Trie32NodeVisits)
	histPubTrieRatio := float64(histLarge.publishWork.Trie32NodeVisits) / float64(small.publishWork.Trie32NodeVisits)
	pubTrieRatio := float64(large.publishWork.Trie32NodeVisits) / float64(small.publishWork.Trie32NodeVisits)
	subTrieRatio := float64(large.submitWork.Trie32NodeVisits) / float64(small.submitWork.Trie32NodeVisits)
	histProdAcctRatio := float64(histLarge.produceWork.AccountTableSteps) / float64(small.produceWork.AccountTableSteps)

	var histProdWallRatio, histPubWallRatio, pubWallRatio, subWallRatio float64
	if small.produceMedian > 0 {
		histProdWallRatio = float64(histLarge.produceMedian) / float64(small.produceMedian)
	}
	if small.publishMedian > 0 {
		histPubWallRatio = float64(histLarge.publishMedian) / float64(small.publishMedian)
		pubWallRatio = float64(large.publishMedian) / float64(small.publishMedian)
	}
	if small.submitMedian > 0 {
		subWallRatio = float64(large.submitMedian) / float64(small.submitMedian)
	}

	t.Logf("Round-12 P0 #3 realistic scale report (real ApplyBlock history, 1x publish/block over 25 distinct blocks; real execution-point WorkCounters + alloc gates, wall-clock log-only):")
	t.Logf("  [  2k accts, %6d real ApplyBlock txs] publishAlloc=%dB (wall %v IQR %v..%v) | produceAlloc=%dB (wall %v IQR %v..%v) | submitAlloc=%dB (wall %v) | balanceHTTP=%v | lookupEarly=%v | lookupLate=%v",
		small.indexedTxs, small.publishAllocBytes, small.publishMedian, small.publishP25, small.publishP75, small.produceAllocBytes, small.produceMedian, small.produceP25, small.produceP75, small.submitAllocBytes, small.submitMedian, small.balanceMedian, small.txLookupEarly, small.txLookupLate)
	t.Logf("    work: prod(blk=%d,byID=%d,acct=%d,trie=%d) pub(blk=%d,byID=%d,acct=%d,trie=%d) sub(blk=%d,byID=%d,acct=%d,trie=%d)",
		small.produceWork.BlockIterSteps, small.produceWork.MempoolByIDSteps, small.produceWork.AccountTableSteps, small.produceWork.Trie32NodeVisits,
		small.publishWork.BlockIterSteps, small.publishWork.MempoolByIDSteps, small.publishWork.AccountTableSteps, small.publishWork.Trie32NodeVisits,
		small.submitWork.BlockIterSteps, small.submitWork.MempoolByIDSteps, small.submitWork.AccountTableSteps, small.submitWork.Trie32NodeVisits)
	t.Logf("  [  2k accts, %6d real ApplyBlock txs] publishAlloc=%dB (wall %v IQR %v..%v) | produceAlloc=%dB (wall %v IQR %v..%v) | submitAlloc=%dB (wall %v) | balanceHTTP=%v | lookupEarly=%v | lookupLate=%v",
		histLarge.indexedTxs, histLarge.publishAllocBytes, histLarge.publishMedian, histLarge.publishP25, histLarge.publishP75, histLarge.produceAllocBytes, histLarge.produceMedian, histLarge.produceP25, histLarge.produceP75, histLarge.submitAllocBytes, histLarge.submitMedian, histLarge.balanceMedian, histLarge.txLookupEarly, histLarge.txLookupLate)
	t.Logf("    work: prod(blk=%d,byID=%d,acct=%d,trie=%d) pub(blk=%d,byID=%d,acct=%d,trie=%d) sub(blk=%d,byID=%d,acct=%d,trie=%d)",
		histLarge.produceWork.BlockIterSteps, histLarge.produceWork.MempoolByIDSteps, histLarge.produceWork.AccountTableSteps, histLarge.produceWork.Trie32NodeVisits,
		histLarge.publishWork.BlockIterSteps, histLarge.publishWork.MempoolByIDSteps, histLarge.publishWork.AccountTableSteps, histLarge.publishWork.Trie32NodeVisits,
		histLarge.submitWork.BlockIterSteps, histLarge.submitWork.MempoolByIDSteps, histLarge.submitWork.AccountTableSteps, histLarge.submitWork.Trie32NodeVisits)
	t.Logf("  [200k accts, %6d real ApplyBlock txs] publishAlloc=%dB (wall %v IQR %v..%v) | produceAlloc=%dB (wall %v IQR %v..%v) | submitAlloc=%dB (wall %v) | balanceHTTP=%v | lookupEarly=%v | lookupLate=%v",
		large.indexedTxs, large.publishAllocBytes, large.publishMedian, large.publishP25, large.publishP75, large.produceAllocBytes, large.produceMedian, large.produceP25, large.produceP75, large.submitAllocBytes, large.submitMedian, large.balanceMedian, large.txLookupEarly, large.txLookupLate)
	t.Logf("    work: prod(blk=%d,byID=%d,acct=%d,trie=%d) pub(blk=%d,byID=%d,acct=%d,trie=%d) sub(blk=%d,byID=%d,acct=%d,trie=%d)",
		large.produceWork.BlockIterSteps, large.produceWork.MempoolByIDSteps, large.produceWork.AccountTableSteps, large.produceWork.Trie32NodeVisits,
		large.publishWork.BlockIterSteps, large.publishWork.MempoolByIDSteps, large.publishWork.AccountTableSteps, large.publishWork.Trie32NodeVisits,
		large.submitWork.BlockIterSteps, large.submitWork.MempoolByIDSteps, large.submitWork.AccountTableSteps, large.submitWork.Trie32NodeVisits)
	t.Logf("  History-scale ratios (2k accts, %d / %d txs): produce(alloc=%.2fx, trie=%.2fx, acct=%.2fx, wall=%.2fx) | publish(alloc=%.2fx, trie=%.2fx, wall=%.2fx)",
		histLarge.indexedTxs, small.indexedTxs, histProdAllocRatio, histProdTrieRatio, histProdAcctRatio, histProdWallRatio, histPubAllocRatio, histPubTrieRatio, histPubWallRatio)
	t.Logf("  Account+history ratios (200k / 2k): publish(alloc=%.2fx, trie=%.2fx, wall=%.2fx) | submit(alloc=%.2fx, trie=%.2fx, wall=%.2fx)",
		pubAllocRatio, pubTrieRatio, pubWallRatio, subAllocRatio, subTrieRatio, subWallRatio)

	// Hard execution-point work-counter gates (Round-12/13/14 P0 #3 B2):
	// 1. ProduceBlockWithExam must have EXACTLY 1 BlockLog read per block
	//    (commitFromClone's forEachBlock(oldBlockCount) = 25 across 25 blocks),
	//    STRICTLY ZERO byID mempool scans (MempoolByIDSteps == 0), ZERO txIndex
	//    scans, and identical AccountNonceMap steps across all 3 scales.
	const wantProdBlockSteps uint64 = 25
	if small.produceWork.BlockIterSteps != wantProdBlockSteps ||
		histLarge.produceWork.BlockIterSteps != wantProdBlockSteps ||
		large.produceWork.BlockIterSteps != wantProdBlockSteps {
		t.Errorf("ProduceBlockWithExam BlockIterSteps != exact %d (1/block * 25): small=%d histLarge=%d large=%d",
			wantProdBlockSteps, small.produceWork.BlockIterSteps, histLarge.produceWork.BlockIterSteps, large.produceWork.BlockIterSteps)
	}
	if small.produceWork.MempoolByIDSteps != 0 || histLarge.produceWork.MempoolByIDSteps != 0 || large.produceWork.MempoolByIDSteps != 0 {
		t.Errorf("ProduceBlockWithExam scanned mempool byID linearly: small=%d histLarge=%d large=%d (want 0)",
			small.produceWork.MempoolByIDSteps, histLarge.produceWork.MempoolByIDSteps, large.produceWork.MempoolByIDSteps)
	}
	if small.produceWork.MempoolAcctSteps != histLarge.produceWork.MempoolAcctSteps ||
		small.produceWork.MempoolAcctSteps != large.produceWork.MempoolAcctSteps {
		t.Errorf("ProduceBlockWithExam AccountNonceMap steps diverged across scales: small=%d histLarge=%d large=%d",
			small.produceWork.MempoolAcctSteps, histLarge.produceWork.MempoolAcctSteps, large.produceWork.MempoolAcctSteps)
	}
	if small.produceWork.TxIndexIterSteps != 0 || histLarge.produceWork.TxIndexIterSteps != 0 || large.produceWork.TxIndexIterSteps != 0 {
		t.Errorf("ProduceBlockWithExam scanned txIndex linearly: small=%d histLarge=%d large=%d (want 0)",
			small.produceWork.TxIndexIterSteps, histLarge.produceWork.TxIndexIterSteps, large.produceWork.TxIndexIterSteps)
	}
	if histProdTrieRatio > 1.5 {
		t.Errorf("ProduceBlockWithExam Trie32 node visits grew with history: %.2fx > 1.5 (small=%d, histLarge=%d)",
			histProdTrieRatio, small.produceWork.Trie32NodeVisits, histLarge.produceWork.Trie32NodeVisits)
	}
	if histProdAcctRatio > 1.5 {
		t.Errorf("ProduceBlockWithExam AccountTableSteps grew with history: %.2fx > 1.5 (small=%d, histLarge=%d)",
			histProdAcctRatio, small.produceWork.AccountTableSteps, histLarge.produceWork.AccountTableSteps)
	}
	// 2. publishCommittedSnapshotLocked + storeMempoolSnapshotLocked must perform
	//    EXACTLY 2 BlockLog reads per block (2 * pubRounds == 50 across 25 blocks:
	//    1 tip lookup + 1 incremental sync read, identical across all 3 scales),
	//    ZERO mempool/txIndex/account-table scans, and grow strictly
	//    logarithmically in Trie32 node visits.
	const wantPubBlockSteps uint64 = 50 // exact 2 BlockLog reads/block * 25 blocks
	if small.publishWork.BlockIterSteps != wantPubBlockSteps ||
		histLarge.publishWork.BlockIterSteps != wantPubBlockSteps ||
		large.publishWork.BlockIterSteps != wantPubBlockSteps ||
		small.publishWork.MempoolByIDSteps != 0 || histLarge.publishWork.MempoolByIDSteps != 0 || large.publishWork.MempoolByIDSteps != 0 ||
		small.publishWork.MempoolAcctSteps != 0 || histLarge.publishWork.MempoolAcctSteps != 0 || large.publishWork.MempoolAcctSteps != 0 ||
		small.publishWork.TxIndexIterSteps != 0 || histLarge.publishWork.TxIndexIterSteps != 0 || large.publishWork.TxIndexIterSteps != 0 ||
		small.publishWork.AccountTableSteps != 0 || histLarge.publishWork.AccountTableSteps != 0 || large.publishWork.AccountTableSteps != 0 {
		t.Errorf("publishCommittedSnapshotLocked violated exact O(1) work bounds (want BlockIterSteps==%d, all other scans==0): small=%+v histLarge=%+v large=%+v",
			wantPubBlockSteps, small.publishWork, histLarge.publishWork, large.publishWork)
	}
	if histPubTrieRatio > 1.5 {
		t.Errorf("publishCommittedSnapshotLocked Trie32 node visits grew with history: %.2fx > 1.5 (small=%d, histLarge=%d)",
			histPubTrieRatio, small.publishWork.Trie32NodeVisits, histLarge.publishWork.Trie32NodeVisits)
	}
	if pubTrieRatio > 2.0 {
		t.Errorf("publishCommittedSnapshotLocked Trie32 node visits 200k/2k = %.2fx > 2.0 (2k=%d, 200k=%d)",
			pubTrieRatio, small.publishWork.Trie32NodeVisits, large.publishWork.Trie32NodeVisits)
	}
	// 3. POST /api/tx/submit must perform ZERO block/mempool/txIndex/account-table scans and logarithmic Trie32 visits.
	if small.submitWork.BlockIterSteps != 0 || histLarge.submitWork.BlockIterSteps != 0 || large.submitWork.BlockIterSteps != 0 ||
		small.submitWork.MempoolByIDSteps != 0 || histLarge.submitWork.MempoolByIDSteps != 0 || large.submitWork.MempoolByIDSteps != 0 ||
		small.submitWork.MempoolAcctSteps != 0 || histLarge.submitWork.MempoolAcctSteps != 0 || large.submitWork.MempoolAcctSteps != 0 ||
		small.submitWork.TxIndexIterSteps != 0 || histLarge.submitWork.TxIndexIterSteps != 0 || large.submitWork.TxIndexIterSteps != 0 ||
		small.submitWork.AccountTableSteps != 0 || histLarge.submitWork.AccountTableSteps != 0 || large.submitWork.AccountTableSteps != 0 {
		t.Errorf("POST /api/tx/submit performed linear scan: small=%+v histLarge=%+v large=%+v",
			small.submitWork, histLarge.submitWork, large.submitWork)
	}
	if subTrieRatio > 2.0 {
		t.Errorf("POST /api/tx/submit Trie32 node visits 200k/2k = %.2fx > 2.0 (2k=%d, 200k=%d)",
			subTrieRatio, small.submitWork.Trie32NodeVisits, large.submitWork.Trie32NodeVisits)
	}

	if histProdAllocRatio > 1.5 {
		t.Errorf("per-block ProduceBlockWithExam alloc grew with historical tx count: %.2fx > 1.5 (small=%dB, histLarge=%dB)",
			histProdAllocRatio, small.produceAllocBytes, histLarge.produceAllocBytes)
	}
	if histPubAllocRatio > 1.5 {
		t.Errorf("per-block publishCommittedSnapshotLocked alloc grew with historical tx count: %.2fx > 1.5 (small=%dB, histLarge=%dB)",
			histPubAllocRatio, small.publishAllocBytes, histLarge.publishAllocBytes)
	}
	if pubAllocRatio > 1.5 {
		t.Errorf("per-block publishCommittedSnapshotLocked alloc ratio 200k/2k = %.2fx > 1.5 (2k=%dB, 200k=%dB)",
			pubAllocRatio, small.publishAllocBytes, large.publishAllocBytes)
	}
	if subAllocRatio > 1.5 {
		t.Errorf("POST /api/tx/submit alloc ratio 200k/2k = %.2fx > 1.5 (2k=%dB, 200k=%dB)",
			subAllocRatio, small.submitAllocBytes, large.submitAllocBytes)
	}

	// 4. Round-14/15 P0 #3/#4: Scale mempool occupancy (16 -> 128 -> 512) for
	//    BOTH all-pending (multi-pending inclusion, exact MempoolAcctSteps == 6*N)
	//    and 1-pending + (N-1)-queued (exact MempoolAcctSteps == 5*N + 1), with
	//    strictly ZERO byID/txIndex scans and exact 1 BlockIterStep.
	//    Catches n_prod_byid, n_pointscan, z_prod_poolscan, and z_prod_pertx_poolscan.
	runScaledProduce := func(mpScale, pendingCount int) (ledger.WorkCounters, int) {
		proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r15-mp-prop", []byte(fmt.Sprintf("%d-%d", mpScale, pendingCount))))
		if err != nil {
			t.Fatal(err)
		}
		bals := map[ncrypto.Address]uint64{proposer.Address: 1000 * protocol.NoetsPerNOE}
		senders := make([]*ncrypto.KeyPair, mpScale)
		for i := 0; i < mpScale; i++ {
			senders[i], err = ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r15-mp-s", []byte(fmt.Sprintf("%d-%d-%d", mpScale, pendingCount, i))))
			if err != nil {
				t.Fatal(err)
			}
			bals[senders[i].Address] = 100 * protocol.NoetsPerNOE
		}
		ch, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()), proposer, bals, miner.NewByteUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < mpScale; i++ {
			nonce := uint64(5)
			if i < pendingCount {
				nonce = 0
			}
			tx, err := ledger.NewTransferTx(senders[i], proposer.Address, 1000, DefaultBaseFee, nonce)
			if err != nil {
				t.Fatal(err)
			}
			if err := ch.SubmitTx(tx); err != nil {
				t.Fatalf("seed tx scale=%d pending=%d i=%d: %v", mpScale, pendingCount, i, err)
			}
		}
		wc0 := ledger.SnapshotWorkCounters()
		blk, err := ch.ProduceBlockWithExam(proposer, ch.Tip().Header.TimestampUnix+1, nil)
		wc := ledger.SnapshotWorkCounters().Delta(wc0)
		if err != nil || blk == nil || len(blk.Txs) != pendingCount {
			t.Fatalf("scaled-mempool produce scale=%d pending=%d failed: err=%v blk=%v gotTxs=%d", mpScale, pendingCount, err, blk, len(blk.Txs))
		}
		return wc, len(blk.Txs)
	}
	for _, mpScale := range []int{16, 128, 512} {
		wcAll, incAll := runScaledProduce(mpScale, mpScale)
		wcOne, incOne := runScaledProduce(mpScale, 1)
		wantAll := uint64(6 * mpScale)
		wantOne := uint64(5*mpScale + 1)
		t.Logf("  [scaled mempool=%3d] all-pending(inc=%d): blk=%d byID=%d acct=%d(want %d) txIdx=%d | 1-pending(inc=%d): blk=%d byID=%d acct=%d(want %d) txIdx=%d",
			mpScale, incAll, wcAll.BlockIterSteps, wcAll.MempoolByIDSteps, wcAll.MempoolAcctSteps, wantAll, wcAll.TxIndexIterSteps,
			incOne, wcOne.BlockIterSteps, wcOne.MempoolByIDSteps, wcOne.MempoolAcctSteps, wantOne, wcOne.TxIndexIterSteps)
		if wcAll.MempoolByIDSteps != 0 || wcAll.BlockIterSteps != 1 || wcAll.TxIndexIterSteps != 0 || wcAll.MempoolAcctSteps != wantAll {
			t.Errorf("scaled-mempool all-pending ProduceBlockWithExam (scale=%d) violated exact bounds: acct=%d (want %d) byID=%d (want 0) blk=%d (want 1) txIdx=%d (want 0)",
				mpScale, wcAll.MempoolAcctSteps, wantAll, wcAll.MempoolByIDSteps, wcAll.BlockIterSteps, wcAll.TxIndexIterSteps)
		}
		if wcOne.MempoolByIDSteps != 0 || wcOne.BlockIterSteps != 1 || wcOne.TxIndexIterSteps != 0 || wcOne.MempoolAcctSteps != wantOne {
			t.Errorf("scaled-mempool 1-pending ProduceBlockWithExam (scale=%d) violated exact bounds: acct=%d (want %d) byID=%d (want 0) blk=%d (want 1) txIdx=%d (want 0)",
				mpScale, wcOne.MempoolAcctSteps, wantOne, wcOne.MempoolByIDSteps, wcOne.BlockIterSteps, wcOne.TxIndexIterSteps)
		}
	}
}
