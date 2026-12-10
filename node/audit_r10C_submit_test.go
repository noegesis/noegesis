package node

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func auditR10CKeys(t *testing.T, tag string, n int) []*ncrypto.KeyPair {
	t.Helper()
	out := make([]*ncrypto.KeyPair, n)
	var wg sync.WaitGroup
	w := runtime.NumCPU()
	for k := 0; k < w; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			for i := k; i < n; i += w {
				var seed [8]byte
				binary.BigEndian.PutUint64(seed[:], uint64(i))
				kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash(tag, seed[:]))
				if err != nil {
					panic(err)
				}
				out[i] = kp
			}
		}(k)
	}
	wg.Wait()
	return out
}

func auditR10CSign(t *testing.T, kps []*ncrypto.KeyPair, to ncrypto.Address, fee uint64, nonceOf func(i int) uint64) []*ledger.Tx {
	t.Helper()
	out := make([]*ledger.Tx, len(kps))
	var wg sync.WaitGroup
	w := runtime.NumCPU()
	for k := 0; k < w; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			for i := k; i < len(kps); i += w {
				tx, err := ledger.NewTransferTx(kps[i], to, 100, fee, nonceOf(i))
				if err != nil {
					panic(err)
				}
				out[i] = tx
			}
		}(k)
	}
	wg.Wait()
	return out
}

func auditR10CNode(t *testing.T, funded []*ncrypto.KeyPair, carol ncrypto.Address) *DevnetNode {
	t.Helper()
	proposerKP, err := devnetKey("devnet-proposer")
	if err != nil {
		t.Fatal(err)
	}
	netSpec, err := ResolveNetwork(NetworkDevnet)
	if err != nil {
		t.Fatal(err)
	}
	netSpec.Schedule.CommitBlocks = 50
	netSpec.Policy = netSpec.Policy.WithPhaseDurations(netSpec.Schedule.ToPhaseDurations())
	gen := map[ncrypto.Address]uint64{carol: 100 * protocol.NoetsPerNOE}
	for _, kp := range funded {
		gen[kp.Address] = 1000 * protocol.NoetsPerNOE
	}
	chain, err := ledger.NewChain(netSpec.Schedule, netSpec.Policy, proposerKP, gen, miner.NewByteUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	dn := &DevnetNode{
		Network:       netSpec,
		Chain:         chain,
		Proposer:      proposerKP,
		AccountAddrs:  map[string]ncrypto.Address{"Carol": carol},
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
	return dn
}

// Attacker-style: pending pool full of P DISTINCT senders (1 tx each). Every
// higher-fee probe from a fresh sender forces an eviction victim search.
// Per Round-11 Discipline #2: gates strictly on deterministic counters
// (EvictionTouched, VerifySigCalls, runtime TotalAlloc bytes per op) and logs
// batched wall-clock ratios (with <= 0 => Fatal guard against coarse-clock NaN).
func TestAuditR10CDistinctSenderEvictionLockHold(t *testing.T) {
	carol := clientMustDemoKey(t, "Carol").Address
	const probes = 41
	type res struct {
		wallPerOp    time.Duration
		allocPerOp   uint64
		touchedPerOp uint64
	}
	measure := func(P int) res {
		fill := auditR10CKeys(t, fmt.Sprintf("r10c-fill-%d", P), P)
		probeKPs := auditR10CKeys(t, fmt.Sprintf("r10c-probe-%d", P), probes)
		dn := auditR10CNode(t, append(append([]*ncrypto.KeyPair{}, fill...), probeKPs...), carol)
		dn.Chain.MaxMempoolSize = P
		fillTxs := auditR10CSign(t, fill, carol, DefaultBaseFee, func(int) uint64 { return 0 })
		probeTxs := auditR10CSign(t, probeKPs, carol, DefaultBaseFee*3, func(int) uint64 { return 0 })
		for i, tx := range fillTxs {
			if _, err := dn.SubmitSignedTx(tx); err != nil {
				t.Fatalf("fill %d: %v", i, err)
			}
		}
		if dn.Chain.PendingMempoolCount() != P {
			t.Fatalf("pool not full: %d", dn.Chain.PendingMempoolCount())
		}
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		var totalTouched uint64
		tBatch := time.Now()
		for i, tx := range probeTxs {
			if _, err := dn.SubmitSignedTx(tx); err != nil {
				t.Fatalf("probe %d: %v", i, err)
			}
			st := dn.Chain.LastSubmitTxStats()
			if st.VerifySigCalls != 1 {
				t.Fatalf("probe %d VerifySigCalls=%d want 1", i, st.VerifySigCalls)
			}
			totalTouched += st.EvictionTouched
		}
		elapsed := time.Since(tBatch)
		runtime.ReadMemStats(&m1)
		if elapsed <= 0 {
			t.Fatalf("non-positive batched wall-clock timing at P=%d: %v", P, elapsed)
		}
		allocBytes := uint64(0)
		if m1.TotalAlloc > m0.TotalAlloc {
			allocBytes = m1.TotalAlloc - m0.TotalAlloc
		}
		return res{
			wallPerOp:    elapsed / probes,
			allocPerOp:   allocBytes / probes,
			touchedPerOp: totalTouched / probes,
		}
	}
	small := measure(64)
	large := measure(4096)
	if small.allocPerOp == 0 || small.touchedPerOp == 0 {
		t.Fatalf("degenerate deterministic baseline counters: alloc=%d touched=%d", small.allocPerOp, small.touchedPerOp)
	}
	allocRatio := float64(large.allocPerOp) / float64(small.allocPerOp)
	touchedRatio := float64(large.touchedPerOp) / float64(small.touchedPerOp)
	wallRatio := float64(large.wallPerOp) / float64(small.wallPerOp)
	t.Logf("AUDIT-R10C distinct-sender eviction: P=64 (alloc=%dB touched=%d wall=%v) | P=4096 (alloc=%dB touched=%d wall=%v) | allocRatio=%.2fx touchedRatio=%.2fx wallRatio=%.2fx (log-only)",
		small.allocPerOp, small.touchedPerOp, small.wallPerOp,
		large.allocPerOp, large.touchedPerOp, large.wallPerOp,
		allocRatio, touchedRatio, wallRatio)
	if allocRatio > 1.5 {
		t.Errorf("submit alloc bytes grew past 1.5x (P=64->4096): ratio %.2fx (%dB vs %dB)", allocRatio, large.allocPerOp, small.allocPerOp)
	}
	// log2(4096)/log2(64) = 12/6 = 2.0x; linear scan would be 64x.
	if touchedRatio > 2.5 {
		t.Errorf("pending eviction heap work not O(log N) (P=64->4096): touched ratio %.2fx (%d vs %d)", touchedRatio, large.touchedPerOp, small.touchedPerOp)
	}
}

// Queued-pool attacker: queued pool full (Q entries, 16 per sender, nonce gap),
// a higher-fee queued probe forces findLowestFeePerByteQueued.
// Per Round-11 Discipline #2: gates strictly on deterministic work/alloc ratios
// and logs batched wall-clock ratios (with <= 0 => Fatal guard).
func TestAuditR10CQueuedEvictionLockHold(t *testing.T) {
	carol := clientMustDemoKey(t, "Carol").Address
	const probes = 15
	type res struct {
		wallPerOp    time.Duration
		allocPerOp   uint64
		touchedPerOp uint64
	}
	measure := func(senders int) res {
		fill := auditR10CKeys(t, fmt.Sprintf("r10c-qfill-%d", senders), senders)
		probeKPs := auditR10CKeys(t, fmt.Sprintf("r10c-qprobe-%d", senders), probes)
		dn := auditR10CNode(t, append(append([]*ncrypto.KeyPair{}, fill...), probeKPs...), carol)
		dn.Chain.MaxQueuedMempoolSize = senders * 16
		for k := 0; k < 16; k++ {
			txs := auditR10CSign(t, fill, carol, DefaultBaseFee, func(int) uint64 { return uint64(2 + k) })
			for i, tx := range txs {
				if _, err := dn.SubmitSignedTx(tx); err != nil {
					t.Fatalf("qfill %d/%d: %v", k, i, err)
				}
			}
		}
		probeTxs := auditR10CSign(t, probeKPs, carol, DefaultBaseFee*3, func(int) uint64 { return 2 })
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		var totalTouched uint64
		tBatch := time.Now()
		for i, tx := range probeTxs {
			if _, err := dn.SubmitSignedTx(tx); err != nil {
				t.Fatalf("qprobe %d: %v", i, err)
			}
			st := dn.Chain.LastSubmitTxStats()
			if st.VerifySigCalls != 1 {
				t.Fatalf("qprobe %d VerifySigCalls=%d want 1", i, st.VerifySigCalls)
			}
			totalTouched += st.EvictionTouched
		}
		elapsed := time.Since(tBatch)
		runtime.ReadMemStats(&m1)
		if elapsed <= 0 {
			t.Fatalf("non-positive batched wall-clock timing at Q=%d: %v", senders*16, elapsed)
		}
		allocBytes := uint64(0)
		if m1.TotalAlloc > m0.TotalAlloc {
			allocBytes = m1.TotalAlloc - m0.TotalAlloc
		}
		return res{
			wallPerOp:    elapsed / probes,
			allocPerOp:   allocBytes / probes,
			touchedPerOp: totalTouched / probes,
		}
	}
	small := measure(1)
	large := measure(64)
	if small.allocPerOp == 0 || small.touchedPerOp == 0 {
		t.Fatalf("degenerate deterministic baseline counters: alloc=%d touched=%d", small.allocPerOp, small.touchedPerOp)
	}
	allocRatio := float64(large.allocPerOp) / float64(small.allocPerOp)
	touchedRatio := float64(large.touchedPerOp) / float64(small.touchedPerOp)
	wallRatio := float64(large.wallPerOp) / float64(small.wallPerOp)
	t.Logf("AUDIT-R10C queued eviction: Q=16 (alloc=%dB touched=%d wall=%v) | Q=1024 (alloc=%dB touched=%d wall=%v) | allocRatio=%.2fx touchedRatio=%.2fx wallRatio=%.2fx (log-only)",
		small.allocPerOp, small.touchedPerOp, small.wallPerOp,
		large.allocPerOp, large.touchedPerOp, large.wallPerOp,
		allocRatio, touchedRatio, wallRatio)
	if allocRatio > 1.5 {
		t.Errorf("queued submit alloc bytes grew past 1.5x (Q=16->1024): ratio %.2fx (%dB vs %dB)", allocRatio, large.allocPerOp, small.allocPerOp)
	}
	// log2(1024)/log2(16) = 10/4 = 2.5x; linear scan would be 64x.
	if touchedRatio > 3.0 {
		t.Errorf("queued eviction heap work not O(log N) (Q=16->1024): touched ratio %.2fx (%d vs %d)", touchedRatio, large.touchedPerOp, small.touchedPerOp)
	}
}

func auditR10CGetTx(t *testing.T, url string, id ncrypto.Hash) (int, TxStatusRecord) {
	resp, err := http.Get(url + "/api/tx?id=" + id.Hex())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rec TxStatusRecord
	_ = json.NewDecoder(resp.Body).Decode(&rec)
	return resp.StatusCode, rec
}

// P2P gossip path (p2p/peer.go:2173-2176) calls Chain.SubmitTx under chainMu (== n.mu)
// and notifies the node ONLY on failure. With the incremental mempoolSnapshot the node
// never learns of gossip-admitted txs nor of the victims they evict.
func TestAuditR10CGossipAdmissionDriftsMempoolSnapshot(t *testing.T) {
	carol := clientMustDemoKey(t, "Carol").Address
	kps := auditR10CKeys(t, "r10c-gossip", 8)
	dn := auditR10CNode(t, kps, carol)
	dn.Chain.MaxMempoolSize = 4
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	low := auditR10CSign(t, kps[:4], carol, DefaultBaseFee, func(int) uint64 { return 0 })
	for _, tx := range low {
		if _, err := dn.SubmitSignedTx(tx); err != nil {
			t.Fatal(err)
		}
	}
	hi := auditR10CSign(t, kps[4:6], carol, DefaultBaseFee*3, func(int) uint64 { return 0 })
	// gossip admission, exactly as p2p/peer.go does it
	dn.mu.Lock()
	if err := dn.Chain.SubmitTx(hi[0]); err != nil {
		dn.mu.Unlock()
		t.Fatal(err)
	}
	dn.mu.Unlock()
	// a later HTTP submit publishes the mempool snapshot
	if _, err := dn.SubmitSignedTx(hi[1]); err != nil {
		t.Fatal(err)
	}
	inPool := map[ncrypto.Hash]bool{}
	for _, s := range dn.Chain.MempoolSummary() {
		inPool[s.ID] = true
	}
	ms := dn.memSnap.Load()
	t.Logf("chain mempool=%d snapshot PendingByID=%d MempoolCount=%d", dn.Chain.MempoolCount(), ms.PendingByID.Len(), ms.MempoolCount)
	var problems []string
	if code, rec := auditR10CGetTx(t, srv.URL, hi[0].ID()); code != http.StatusOK || rec.Status != "pending" {
		problems = append(problems, fmt.Sprintf("gossip-admitted tx in pool but /api/tx -> %d %q", code, rec.Status))
	}
	for _, tx := range low {
		if !inPool[tx.ID()] {
			if code, rec := auditR10CGetTx(t, srv.URL, tx.ID()); code == http.StatusOK && rec.Status == "pending" {
				problems = append(problems, fmt.Sprintf("evicted tx %s still reported pending", tx.ID().Short()))
			}
		}
	}
	if ms.PendingByID.Len() != dn.Chain.MempoolCount() {
		problems = append(problems, fmt.Sprintf("PendingByID=%d != chain mempool=%d", ms.PendingByID.Len(), dn.Chain.MempoolCount()))
	}
	// After a block commit the stale evicted entry must be gone.
	if _, err := dn.ProduceBlocks(1); err != nil {
		t.Fatal(err)
	}
	ms = dn.memSnap.Load()
	if ms.PendingByID.Len() != dn.Chain.MempoolCount() {
		problems = append(problems, fmt.Sprintf("after block: PendingByID=%d != chain mempool=%d (permanent leak)", ms.PendingByID.Len(), dn.Chain.MempoolCount()))
	}
	for _, p := range problems {
		t.Error(p)
	}
}
