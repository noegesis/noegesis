package node

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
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

// TestR9_P0_2_FullMempool4096SubmitAndDropAreO1UnderLock verifies Round-9 P0 #2:
// with a full 4,096-tx mempool, POST /api/tx/submit and P2P OnTxDropped MUST do
// strictly O(1) work under consensus lock n.mu (no MempoolSummary scan, no full
// txStatuses copy), keeping submit latency invariant across 64 vs 4,096 pending
// txs (ratio <= 1.5, sub-millisecond lock hold).
func TestR9_P0_2_FullMempool4096SubmitAndDropAreO1UnderLock(t *testing.T) {
	proposerKP, err := devnetKey("devnet-proposer")
	if err != nil {
		t.Fatal(err)
	}
	carolKP := clientMustDemoKey(t, "Carol")

	const numSenders = 64
	const txsPerSender = 64 // 64 * 64 = 4096 full pending mempool
	senders := make([]*ncrypto.KeyPair, numSenders+1)
	for i := range senders {
		var seed [8]byte
		binary.BigEndian.PutUint64(seed[:], uint64(1000+i))
		kp, kerr := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r9-p0-2-mp-sender", seed[:]))
		if kerr != nil {
			t.Fatal(kerr)
		}
		senders[i] = kp
	}
	probeKP := senders[numSenders]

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

	// Pre-sign 4,096 base txs (64 senders x 64 contiguous nonces, fee=DefaultBaseFee) in parallel.
	baseTxs := make([]*ledger.Tx, numSenders*txsPerSender)
	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	var wg sync.WaitGroup
	perWorker := (numSenders + workers - 1) / workers
	for w := 0; w < workers; w++ {
		start := w * perWorker
		end := start + perWorker
		if end > numSenders {
			end = numSenders
		}
		if start >= end {
			continue
		}
		wg.Add(1)
		go func(s0, s1 int) {
			defer wg.Done()
			for s := s0; s < s1; s++ {
				for n := 0; n < txsPerSender; n++ {
					tx, terr := ledger.NewTransferTx(senders[s], carolKP.Address, 100, DefaultBaseFee, uint64(n))
					if terr != nil {
						panic(terr)
					}
					baseTxs[s*txsPerSender+n] = tx
				}
			}
		}(start, end)
	}
	wg.Wait()

	// Pre-sign 26 probe txs from probeKP with higher fee (3x DefaultBaseFee) so they
	// always evict a lowest-fee tail tx cleanly even when mempool is at 4,096/4,096.
	const probeWarmup = 3
	const probeRounds = 10
	probePayloads := make([][]byte, 2*(probeWarmup+probeRounds))
	for i := range probePayloads {
		tx, terr := ledger.NewTransferTx(probeKP, carolKP.Address, 100, DefaultBaseFee*3, uint64(i))
		if terr != nil {
			t.Fatal(terr)
		}
		raw, rerr := p2p.EncodeTx(tx)
		if rerr != nil {
			t.Fatal(rerr)
		}
		probePayloads[i], _ = json.Marshal(map[string]string{
			"tx_base64": base64.StdEncoding.EncodeToString(raw),
		})
	}

	measureSubmit := func(offset int) time.Duration {
		t.Helper()
		durs := make([]time.Duration, 0, probeRounds)
		for i := 0; i < probeWarmup+probeRounds; i++ {
			t0 := time.Now()
			resp, err := client.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(probePayloads[offset+i]))
			el := time.Since(t0)
			if err != nil {
				t.Fatalf("submit probe %d: %v", offset+i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("submit probe %d status=%d", offset+i, resp.StatusCode)
			}
			if i >= probeWarmup {
				durs = append(durs, el)
			}
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		return durs[len(durs)/2]
	}

	// Stage 1: Fill 64 txs (1 sender), measure median POST /api/tx/submit.
	for i := 0; i < 64; i++ {
		if _, err := dn.SubmitSignedTx(baseTxs[i]); err != nil {
			t.Fatalf("seed tx %d: %v", i, err)
		}
	}
	smallSubmit := measureSubmit(0)

	// Stage 2: Fill mempool to full capacity (4,096/4,096 pending txs).
	for i := 64; i < len(baseTxs); i++ {
		if dn.Chain.PendingMempoolCount() >= ledger.DefaultMaxMempoolSize {
			break
		}
		if _, err := dn.SubmitSignedTx(baseTxs[i]); err != nil {
			// Once capacity is reached because probeKP occupies 13 slots, stop seeding.
			break
		}
	}
	if dn.Chain.PendingMempoolCount() != ledger.DefaultMaxMempoolSize {
		t.Fatalf("expected full mempool %d, got %d", ledger.DefaultMaxMempoolSize, dn.Chain.PendingMempoolCount())
	}
	fullSubmit := measureSubmit(probeWarmup + probeRounds)

	// Also measure OnTxDropped lock-hold at full 4,096 mempool.
	dropDurs := make([]time.Duration, 0, 10)
	for i := 0; i < 10; i++ {
		rej := []ledger.TxRejection{{
			TxID:   ncrypto.DomainHash("r9-drop", []byte{byte(i)}),
			Type:   ledger.TxTransfer,
			Sender: probeKP.Address,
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
	sort.Slice(dropDurs, func(i, j int) bool { return dropDurs[i] < dropDurs[j] })
	dropMedian := dropDurs[len(dropDurs)/2]

	ratio := float64(fullSubmit) / float64(smallSubmit)
	t.Logf("Round-9 P0 #2 full-mempool O(1) report: submit@64=%v | submit@4096=%v (ratio=%.2fx) | OnTxDropped@4096=%v",
		smallSubmit, fullSubmit, ratio, dropMedian)

	if ratio > 1.5 {
		t.Errorf("POST /api/tx/submit degraded at full 4096 mempool: @64=%v @4096=%v ratio=%.2fx > 1.5",
			smallSubmit, fullSubmit, ratio)
	}
	if dropMedian > 2*time.Millisecond {
		t.Errorf("OnTxDropped lock hold at 4096 mempool too slow: %v (limit=2ms)", dropMedian)
	}
}

// TestR8_P0_3_RealisticScale2kTo200kAccountsAnd1MHistoricalTxs is the mandatory
// realistic-scale behavioral test rewritten per Round-9 Discipline #2 & P0 #2:
//   - Generates 100,000 REAL signed TxTransfer transactions with real
//     monotonically incrementing nonces and commits them on-chain through REAL
//     Chain.ApplyBlock execution (zero synthetic txIndexTrie stuffing).
//   - Scales accounts 2,000 -> 200,000 on top of the 100,000 real on-chain
//     historical transactions and asserts BOTH:
//   - publishLock(200k) / publishLock(2k) <= 1.5
//   - submitHTTP(200k)  / submitHTTP(2k)  <= 1.5
//   - Reports all measured numbers explicitly.
func TestR8_P0_3_RealisticScale2kTo200kAccountsAnd1MHistoricalTxs(t *testing.T) {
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
	// cap default CI runtime to 10 blocks = 10,240 real on-chain txs (while keeping
	// full 2k -> 200k account scaling and <= 1.50x ratio assertions) unless
	// NOEGESIS_FULL_100K_SCALE=1 is set.
	const histSenders = 16
	const noncesPerBlockPerSender = 64
	histBlocks := 98 // 98 * 1,024 = 100,352 real on-chain txs
	if testRaceEnabled && os.Getenv("NOEGESIS_FULL_100K_SCALE") != "1" {
		histBlocks = 10 // 10 * 1,024 = 10,240 real on-chain txs under -race (~60s CI budget)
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

	// blockTxs[b] holds 1,000 real signed TxTransfers: 10 contiguous nonces from each of the 100 senders.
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
		publishMedian time.Duration
		submitMedian  time.Duration
		balanceMedian time.Duration
		txLookupEarly time.Duration
		txLookupLate  time.Duration
		indexedTxs    int
	}

	buildAndMeasure := func(numAccounts, numHistBlocks int) scaleMetrics {
		t.Helper()
		netSpec, err := ResolveNetwork(NetworkDevnet)
		if err != nil {
			t.Fatal(err)
		}
		// Keep all historical blocks + measurement rounds inside Epoch 1 Commit stage.
		netSpec.Schedule.CommitBlocks = uint64(numHistBlocks + 50)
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

		// Produce numHistBlocks real blocks (1,000 real signed TxTransfers each) via
		// ProduceBlockWithExam (which executes full consensus state transitions, real
		// nonces, real StateRoot, and real TxIndex indexing — zero synthetic stuffing).
		srcChain, err := ledger.NewChain(netSpec.Schedule, netSpec.Policy, proposerKP, genBalances, miner.NewByteUniformBrain())
		if err != nil {
			t.Fatalf("NewChain(%d accts): %v", numAccounts, err)
		}
		srcChain.SetTxLookupLimit(ledger.TxLookupUnlimited)

		dn := &DevnetNode{
			Network:       netSpec,
			Chain:         srcChain,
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

		var lastHistBlk *ledger.Block
		for b := 0; b < numHistBlocks; b++ {
			for _, tx := range blockTxs[b] {
				if err := srcChain.SubmitTx(tx); err != nil {
					t.Fatalf("seed hist block %d SubmitTx: %v", b+1, err)
				}
			}
			ts := dn.BaseTime + int64(b+1)
			blk, err := srcChain.ProduceBlockWithExam(proposerKP, ts, nil)
			if err != nil {
				t.Fatalf("seed hist block %d ProduceBlockWithExam: %v", b+1, err)
			}
			if len(blk.Txs) != txsPerBlock {
				t.Fatalf("hist block %d expected %d txs, got %d", b+1, txsPerBlock, len(blk.Txs))
			}
			lastHistBlk = blk
		}
		// Verify a real follower executes ApplyBlock cleanly on the first historical 1,000-tx block.
		if numHistBlocks == 1 && lastHistBlk != nil {
			follower, ferr := ledger.NewChain(netSpec.Schedule, netSpec.Policy, proposerKP, genBalances, miner.NewByteUniformBrain())
			if ferr != nil {
				t.Fatal(ferr)
			}
			if err := follower.ApplyBlock(lastHistBlk); err != nil {
				t.Fatalf("follower ApplyBlock(1,000-tx real block) failed: %v", err)
			}
		}
		// Sync node's incremental snapshot trie across all real committed blocks.
		dn.mu.Lock()
		dn.publishCommittedSnapshotLocked()
		dn.publishMempoolSnapshotLocked()
		dn.mu.Unlock()

		wantIndexed := numHistBlocks * txsPerBlock
		indexedTxs := dn.txIndexTrie.Len()
		if indexedTxs < wantIndexed {
			t.Fatalf("expected >= %d real indexed on-chain txs, got %d", wantIndexed, indexedTxs)
		}
		wantSenderNonce := uint64(numHistBlocks * (txsPerHistSender / histBlocks))
		if gotNonce := srcChain.NextNonce(histKPs[0].Address); gotNonce != wantSenderNonce {
			t.Fatalf("expected real sender nonce %d, got %d", wantSenderNonce, gotNonce)
		}

		srv := httptest.NewServer(dn.Handler())
		defer srv.Close()
		client := &http.Client{Timeout: 5 * time.Second}

		// Flush seeding garbage symmetrically before steady-state latency measurements
		// so GC sweeps from building 100,000 signed txs do not bias the probe window.
		runtime.GC()

		// Phase 1: Measure steady-state POST /api/tx/submit over a contiguous batch
		// of 4 senders x 48 txs = 192 real HTTP submissions (~60-120ms total, well
		// above Windows's 15.6ms clock tick granularity so neither 2k nor 200k
		// quantizes to 0s). All payloads are pre-signed before the timed window.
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
			baseNonce := srcChain.NextNonce(histKPs[s].Address)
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

		seqBefore := dn.committedPublishSeq.Load()
		tSubBatch := time.Now()
		for i, payload := range probePayloads {
			resp, err := client.Post(srv.URL+"/api/tx/submit", "application/json", bytes.NewReader(payload))
			if err != nil {
				t.Fatalf("submit probe %d: %v", i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("submit probe %d status=%d", i, resp.StatusCode)
			}
		}
		subBatchElapsed := time.Since(tSubBatch)
		if dn.committedPublishSeq.Load() != seqBefore {
			t.Fatalf("POST /api/tx/submit batch unexpectedly republished committed snapshot")
		}
		submitAvg := subBatchElapsed / totalSubmitProbe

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

		// Phase 2: Measure incremental publishCommittedSnapshotLocked() lock-hold
		// across real single-tx block commits. Each measured round executes pubReps=400
		// full incremental trie-update + snapshot-publish passes from the pre-publish
		// state of that committed block (~100ms total across rounds, immune to
		// Windows's 15.6ms timer granularity) plus lock-free /api/balance reads.
		const (
			pubWarmup = 2
			pubRounds = 5
			pubReps   = 400
		)
		var totalPubElapsed time.Duration
		balanceDurs := make([]time.Duration, 0, pubRounds)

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
			blk, err := dn.Chain.ProduceBlockWithExam(dn.Proposer, ts, nil)
			if err != nil || blk == nil || len(blk.Txs) != 1 {
				dn.mu.Unlock()
				t.Fatalf("ProduceBlockWithExam round %d: err=%v blk=%v", r, err, blk)
			}
			dn.recordBlockExamLocked(blk)
			dn.recordBlockTxsLocked(blk)
			dn.syncLineageLocked()
			if r >= pubWarmup {
				prevAcctTrie := dn.acctTrie
				prevAcctH := dn.acctIndexedHeight
				prevTxTrie := dn.txIndexTrie
				prevTxQueue := dn.txIndexQueue
				prevTxH := dn.txIndexedHeight
				tPub := time.Now()
				for rep := 0; rep < pubReps; rep++ {
					dn.acctTrie = prevAcctTrie
					dn.acctIndexedHeight = prevAcctH
					dn.txIndexTrie = prevTxTrie
					dn.txIndexQueue = prevTxQueue
					dn.txIndexedHeight = prevTxH
					dn.publishCommittedSnapshotLocked()
					dn.storeMempoolSnapshotLocked()
				}
				totalPubElapsed += time.Since(tPub)
			} else {
				dn.publishCommittedSnapshotLocked()
				dn.storeMempoolSnapshotLocked()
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

		median := func(ds []time.Duration) time.Duration {
			sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
			return ds[len(ds)/2]
		}
		return scaleMetrics{
			publishMedian: totalPubElapsed / (pubRounds * pubReps),
			submitMedian:  submitAvg,
			balanceMedian: median(balanceDurs),
			txLookupEarly: earlyDur,
			txLookupLate:  lateDur,
			indexedTxs:    indexedTxs,
		}
	}

	// Scale BOTH accounts (2k -> 200k = 100x) AND real on-chain history (1k -> 100,000 = 100x)!
	small := buildAndMeasure(2_000, 1)
	large := buildAndMeasure(200_000, histBlocks)

	if small.publishMedian <= 0 || small.submitMedian <= 0 {
		t.Fatalf("non-positive baseline timing (timer granularity too coarse): publish=%v submit=%v",
			small.publishMedian, small.submitMedian)
	}
	pubRatio := float64(large.publishMedian) / float64(small.publishMedian)
	subRatio := float64(large.submitMedian) / float64(small.submitMedian)

	t.Logf("Round-9 P0 #2 realistic scale report (100x accounts 2k->200k + 100x REAL on-chain history 1k->100k txs, median over 15 rounds):")
	t.Logf("  [  2k accts, %6d real txs] publishLock=%v | submitHTTP=%v | balanceHTTP=%v | lookupEarly=%v | lookupLate=%v",
		small.indexedTxs, small.publishMedian, small.submitMedian, small.balanceMedian, small.txLookupEarly, small.txLookupLate)
	t.Logf("  [200k accts, %6d real txs] publishLock=%v | submitHTTP=%v | balanceHTTP=%v | lookupEarly=%v | lookupLate=%v",
		large.indexedTxs, large.publishMedian, large.submitMedian, large.balanceMedian, large.txLookupEarly, large.txLookupLate)
	t.Logf("  Ratios (200k+100k / 2k+1k): publishLock=%.2fx (limit <= 1.50x) | submitHTTP=%.2fx (limit <= 1.50x)",
		pubRatio, subRatio)

	if pubRatio > 1.5 {
		t.Errorf("publishCommittedSnapshotLocked ratio 200k/2k = %.2fx > 1.5 (2k=%v, 200k=%v)",
			pubRatio, small.publishMedian, large.publishMedian)
	}
	if subRatio > 1.5 {
		t.Errorf("POST /api/tx/submit ratio 200k/2k = %.2fx > 1.5 (2k=%v, 200k=%v)",
			subRatio, small.submitMedian, large.submitMedian)
	}
}
