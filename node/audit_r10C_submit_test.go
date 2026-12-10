package node

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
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
// Measures SubmitSignedTx wall time (== n.mu hold + pre-lock ID) at P=64 vs P=4096.
func TestAuditR10CDistinctSenderEvictionLockHold(t *testing.T) {
	carol := clientMustDemoKey(t, "Carol").Address
	const probes = 41
	measure := func(P int) time.Duration {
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
		durs := make([]time.Duration, 0, probes)
		for i, tx := range probeTxs {
			t0 := time.Now()
			if _, err := dn.SubmitSignedTx(tx); err != nil {
				t.Fatalf("probe %d: %v", i, err)
			}
			durs = append(durs, time.Since(t0))
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		return durs[len(durs)/2]
	}
	small := measure(64)
	large := measure(4096)
	t.Logf("AUDIT-R10C distinct-sender eviction: submit@64=%v submit@4096=%v ratio=%.2fx", small, large, float64(large)/float64(small))
	if float64(large)/float64(small) > 1.5 {
		t.Errorf("submit under n.mu is not O(1) with distinct senders: ratio %.2fx", float64(large)/float64(small))
	}
}

// Queued-pool attacker: queued pool full (Q entries, 16 per sender, nonce gap),
// a higher-fee queued probe forces findLowestFeePerByteQueued (sorts every sender's queue).
func TestAuditR10CQueuedEvictionLockHold(t *testing.T) {
	carol := clientMustDemoKey(t, "Carol").Address
	const probes = 15
	measure := func(senders int) time.Duration {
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
		durs := make([]time.Duration, 0, probes)
		for i, tx := range probeTxs {
			t0 := time.Now()
			if _, err := dn.SubmitSignedTx(tx); err != nil {
				t.Fatalf("qprobe %d: %v", i, err)
			}
			durs = append(durs, time.Since(t0))
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		return durs[len(durs)/2]
	}
	small := measure(1)
	large := measure(64)
	t.Logf("AUDIT-R10C queued eviction: submit@Q=16=%v submit@Q=1024=%v ratio=%.2fx", small, large, float64(large)/float64(small))
	if float64(large)/float64(small) > 1.5 {
		t.Errorf("queued submit under n.mu is not O(1): ratio %.2fx", float64(large)/float64(small))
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
