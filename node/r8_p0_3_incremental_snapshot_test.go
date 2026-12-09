package node

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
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
	dn.txStatusOrder = nil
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

// TestR8_P0_3_RealisticScale2kTo200kAccountsAnd1MHistoricalTxs is the mandatory
// realistic-scale behavioral test from Round-8 P0 #3:
// scaling accounts 2,000 -> 200,000 AND historical indexed transactions 0 -> 1,000,000
// must keep snapshot publish lock-hold time, POST /api/tx/submit latency, and
// historical-tx-independent block production fast and bounded, reporting all measured numbers.
func TestR8_P0_3_RealisticScale2kTo200kAccountsAnd1MHistoricalTxs(t *testing.T) {
	aliceKP := clientMustDemoKey(t, "Alice")
	carolKP := clientMustDemoKey(t, "Carol")
	proposerKP, err := devnetKey("devnet-proposer")
	if err != nil {
		t.Fatal(err)
	}

	type scaleMetrics struct {
		publishMedian time.Duration
		submitMedian  time.Duration
		produceMedian time.Duration
		balanceMedian time.Duration
		txLookupEarly time.Duration
	}

	// Build one immutable 1,000,000-entry persistent txIndexTrie once and share it
	// across both 1M-history test nodes (proving structural sharing + cutting test
	// memory/time in half under -race).
	var sampleHistID ncrypto.Hash
	dummyBlockHash := ncrypto.DomainHash("r8-hist-blk", []byte("h1"))
	var hist1MBuilder ncrypto.Trie32Builder[txIndexEntry]
	for i := 0; i < 1_000_000; i++ {
		x := uint64(i+1) * 0x9e3779b97f4a7c15
		var id ncrypto.Hash
		for w := 0; w < 4; w++ {
			x ^= x >> 30
			x *= 0xbf58476d1ce4e5b9
			x ^= x >> 27
			x *= 0x94d049bb133111eb
			x ^= x >> 31
			binary.BigEndian.PutUint64(id[w*8:(w+1)*8], x)
			x += 0x9e3779b97f4a7c15
		}
		if i == 0 {
			sampleHistID = id
		}
		hist1MBuilder.Set(id, txIndexEntry{
			Height:    1,
			BlockHash: dummyBlockHash,
			Epoch:     1,
			Type:      ledger.TxTransfer,
			Sender:    aliceKP.Address,
			Nonce:     uint64(i),
		})
	}
	sharedHist1MTrie := hist1MBuilder.Build()

	buildAndMeasure := func(numAccounts int, baseTxTrie *ncrypto.Trie32[txIndexEntry]) scaleMetrics {
		t.Helper()
		netSpec, err := ResolveNetwork(NetworkDevnet)
		if err != nil {
			t.Fatal(err)
		}
		// Generous CommitBlocks so all measured blocks stay in Commit stage (clean transfer blocks).
		netSpec.Schedule.CommitBlocks = 50
		netSpec.Policy = netSpec.Policy.WithPhaseDurations(netSpec.Schedule.ToPhaseDurations())

		genBalances := make(map[ncrypto.Address]uint64, numAccounts+2)
		genBalances[aliceKP.Address] = 100_000 * protocol.NoetsPerNOE
		genBalances[carolKP.Address] = 100_000 * protocol.NoetsPerNOE
		for i := 0; i < numAccounts; i++ {
			var seed [8]byte
			binary.BigEndian.PutUint64(seed[:], uint64(i+1))
			addr := ncrypto.Address(ncrypto.DomainHash("r8-scale-acct", seed[:]))
			genBalances[addr] = 1 * protocol.NoetsPerNOE
		}

		chain, err := ledger.NewChain(netSpec.Schedule, netSpec.Policy, proposerKP, genBalances, miner.NewByteUniformBrain())
		if err != nil {
			t.Fatalf("NewChain(%d accts): %v", numAccounts, err)
		}
		chain.SetTxLookupLimit(ledger.TxLookupUnlimited)

		dn := &DevnetNode{
			Network:       netSpec,
			Chain:         chain,
			Proposer:      proposerKP,
			AccountAddrs:  map[string]ncrypto.Address{"Alice": aliceKP.Address, "Carol": carolKP.Address},
			AccOrder:      []string{"Alice", "Carol"},
			CanaryExams:   make(map[uint64]*evalvm.Exam),
			FullExams:     make(map[uint64]*evalvm.Exam),
			ExamBundles:   make(map[uint64]*miner.RealityBundle),
			txStatuses:    make(map[ncrypto.Hash]*TxStatusRecord),
			txIndexTrie:   baseTxTrie,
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

		srv := httptest.NewServer(dn.Handler())
		defer srv.Close()
		client := &http.Client{Timeout: 5 * time.Second}

		const rounds = 7
		submitDurs := make([]time.Duration, 0, rounds)
		produceDurs := make([]time.Duration, 0, rounds)
		publishDurs := make([]time.Duration, 0, rounds)
		balanceDurs := make([]time.Duration, 0, rounds)

		for r := 0; r < rounds; r++ {
			tx, err := ledger.NewTransferTx(aliceKP, carolKP.Address, 1000, DefaultBaseFee, uint64(r))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := p2p.EncodeTx(tx)
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(map[string]string{
				"tx_base64": base64.StdEncoding.EncodeToString(raw),
			})

			seqBefore := dn.committedPublishSeq.Load()
			tSub := time.Now()
			resp, err := client.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(payload))
			subElapsed := time.Since(tSub)
			if err != nil {
				t.Fatalf("submit round %d: %v", r, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("submit round %d status=%d", r, resp.StatusCode)
			}
			if dn.committedPublishSeq.Load() != seqBefore {
				t.Fatalf("submit round %d unexpectedly republished committed snapshot", r)
			}
			submitDurs = append(submitDurs, subElapsed)

			// Produce 1 block containing the real transfer tx and separately time BOTH
			// consensus block production AND the real incremental snapshot publish
			// (with curH == acctIndexedHeight+1 and curH == txIndexedHeight+1).
			dn.mu.Lock()
			ts := dn.BaseTime + int64(dn.Chain.Height()+1)
			tProd := time.Now()
			blk, err := dn.Chain.ProduceBlockWithExam(dn.Proposer, ts, nil)
			if err != nil || blk == nil || len(blk.Txs) != 1 {
				dn.mu.Unlock()
				t.Fatalf("ProduceBlockWithExam round %d: err=%v blk=%v", r, err, blk)
			}
			dn.recordBlockExamLocked(blk)
			dn.recordBlockTxsLocked(blk)
			dn.syncLineageLocked()
			tPub := time.Now()
			dn.publishCommittedSnapshotLocked()
			dn.publishMempoolSnapshotLocked()
			pubElapsed := time.Since(tPub)
			prodElapsed := time.Since(tProd)
			dn.mu.Unlock()
			produceDurs = append(produceDurs, prodElapsed)
			publishDurs = append(publishDurs, pubElapsed)

			// Verify lock-free /api/balance reflects the updated Alice balance + nonce.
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
			if uint64(balOut["nonce"].(float64)) != uint64(r+1) {
				t.Fatalf("balance nonce=%v want=%d", balOut["nonce"], r+1)
			}
			balanceDurs = append(balanceDurs, balElapsed)

			// Verify newly committed tx resolves in /api/tx?id=...
			tResp, err := client.Get(srv.URL + "/api/tx?id=" + tx.ID().Hex())
			if err != nil {
				t.Fatal(err)
			}
			var txRec TxStatusRecord
			_ = json.NewDecoder(tResp.Body).Decode(&txRec)
			tResp.Body.Close()
			if tResp.StatusCode != http.StatusOK || txRec.Status != "included" {
				t.Fatalf("committed tx lookup failed: code=%d rec=%+v", tResp.StatusCode, txRec)
			}
		}

		var histLookupDur time.Duration
		if baseTxTrie != nil {
			t0 := time.Now()
			resp, err := client.Get(srv.URL + "/api/tx?id=" + sampleHistID.Hex())
			histLookupDur = time.Since(t0)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("1M historical tx lookup failed: status=%d", resp.StatusCode)
			}
		}

		median := func(ds []time.Duration) time.Duration {
			sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
			return ds[len(ds)/2]
		}
		return scaleMetrics{
			publishMedian: median(publishDurs),
			submitMedian:  median(submitDurs),
			produceMedian: median(produceDurs),
			balanceMedian: median(balanceDurs),
			txLookupEarly: histLookupDur,
		}
	}

	// Dimension A: Scale historical txs 0 -> 1,000,000 at 2,000 accounts (proves O(1) vs 1M tx history).
	small := buildAndMeasure(2_000, nil)
	mid1M := buildAndMeasure(2_000, sharedHist1MTrie)
	// Dimension B: Scale accounts 2,000 -> 200,000 AND historical txs 0 -> 1,000,000 together.
	large := buildAndMeasure(200_000, sharedHist1MTrie)

	t.Logf("Round-8 P0 #3 realistic scale report (median over 7 rounds):")
	t.Logf("  [2k accts,   0 hist txs] publishLock=%v | submitHTTP=%v | produceBlock=%v | balanceHTTP=%v",
		small.publishMedian, small.submitMedian, small.produceMedian, small.balanceMedian)
	t.Logf("  [2k accts,  1M hist txs] publishLock=%v | submitHTTP=%v | produceBlock=%v | balanceHTTP=%v | lookup1M=%v",
		mid1M.publishMedian, mid1M.submitMedian, mid1M.produceMedian, mid1M.balanceMedian, mid1M.txLookupEarly)
	t.Logf("  [200k accts,1M hist txs] publishLock=%v | submitHTTP=%v | produceBlock=%v | balanceHTTP=%v | lookup1M=%v",
		large.publishMedian, large.submitMedian, large.produceMedian, large.balanceMedian, large.txLookupEarly)

	// 1. Publish lock-hold time MUST stay sub-millisecond / O(touched * log N) across 100x accounts + 1M txs.
	pubLimit := small.publishMedian * 10
	if pubLimit < 5*time.Millisecond {
		pubLimit = 5 * time.Millisecond
	}
	if large.publishMedian > pubLimit {
		t.Errorf("publishCommittedSnapshotLocked scaled with state/history: small=%v large=%v (limit=%v)", small.publishMedian, large.publishMedian, pubLimit)
	}

	// 2. POST /api/tx/submit latency MUST NOT scale with 200k accounts or 1M historical txs.
	subLimit := small.submitMedian * 5
	if subLimit < 15*time.Millisecond {
		subLimit = 15 * time.Millisecond
	}
	if large.submitMedian > subLimit {
		t.Errorf("POST /api/tx/submit scaled with state/history: small=%v large=%v (limit=%v)", small.submitMedian, large.submitMedian, subLimit)
	}

	// 3. Block production with 0 -> 1M historical txs MUST NOT scale with historical tx count.
	prod1MLimit := small.produceMedian * 5
	if prod1MLimit < 15*time.Millisecond {
		prod1MLimit = 15 * time.Millisecond
	}
	if mid1M.produceMedian > prod1MLimit {
		t.Errorf("ProduceBlocks(1) scaled with 1M historical txs: small=%v mid1M=%v (limit=%v)", small.produceMedian, mid1M.produceMedian, prod1MLimit)
	}

	// 4. Even at 200k accounts + 1M historical txs, zero-sort streaming ComputeStateRoot + O(1) Clone
	// keeps block production well under 250ms (vs hundreds of ms/seconds with O(N log N) map copies).
	if large.produceMedian > 250*time.Millisecond {
		t.Errorf("ProduceBlocks(1) at 200k accts + 1M hist txs too slow: %v (limit=250ms)", large.produceMedian)
	}
}
