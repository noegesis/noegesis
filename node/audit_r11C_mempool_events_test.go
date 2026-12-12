package node

import (
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// auditR11CNodePair builds a producer node A and a follower node B with identical genesis.
func auditR11CNodePair(t *testing.T, kps []*ncrypto.KeyPair, carol ncrypto.Address) (*DevnetNode, *DevnetNode) {
	a := auditR10CNode(t, kps, carol)
	b := auditR10CNode(t, kps, carol)
	if a.Chain.Tip().Hash() != b.Chain.Tip().Hash() {
		t.Fatalf("genesis mismatch")
	}
	return a, b
}

// gossip admission exactly as p2p/peer.go:2174-2211 + node.go OnTxDropped/OnMempoolChanged wiring.
func auditR11CGossip(dn *DevnetNode, tx *ledger.Tx) error {
	dn.mu.Lock()
	err := dn.Chain.SubmitTx(tx)
	curH := dn.Chain.Height()
	curEp := dn.Chain.ActiveEpochNumber()
	dn.mu.Unlock()
	if err != nil {
		dn.mu.Lock()
		dn.recordDroppedTxsLocked("BFT/P2P", []ledger.TxRejection{{TxID: tx.ID(), Type: tx.Type, Sender: tx.Sender, Nonce: tx.Nonce, Height: curH + 1, Epoch: curEp, Reason: err.Error()}})
		dn.storeMempoolSnapshotLocked()
		dn.mu.Unlock()
		return err
	}
	dn.mu.Lock()
	dn.storeMempoolSnapshotLocked()
	dn.mu.Unlock()
	return nil
}

// follower apply exactly as p2p readLoop ApplyBlock + node.go OnBlockApplied wiring.
func auditR11CFollowerApply(dn *DevnetNode, blk *ledger.Block) error {
	dn.mu.Lock()
	err := dn.Chain.ApplyBlock(blk)
	dn.mu.Unlock()
	if err != nil {
		return err
	}
	dn.mu.Lock()
	defer dn.mu.Unlock()
	dn.recordBlockExamLocked(blk)
	dn.recordBlockTxsLocked(blk)
	dn.syncLineageLocked()
	dn.publishCommittedSnapshotLocked()
	dn.storeMempoolSnapshotLocked()
	return nil
}

type auditR11CCheck struct {
	promotedEvicted int // in-pool tx whose TxStatuses record says "evicted"
}

func auditR11CAssert(t *testing.T, tag string, step int, dn *DevnetNode, seen map[ncrypto.Hash]bool, inc map[ncrypto.Hash]bool, c *auditR11CCheck) {
	t.Helper()
	dn.mu.Lock()
	sum := dn.Chain.MempoolSummary()
	chainCount := dn.Chain.MempoolCount()
	dn.mu.Unlock()
	ms := dn.memSnap.Load()
	inPool := map[ncrypto.Hash]bool{}
	perSender := map[ncrypto.Address]uint64{}
	for _, s := range sum {
		inPool[s.ID] = true
		perSender[s.Sender]++
	}
	if ms.MempoolCount != chainCount || ms.PendingByID.Len() != len(sum) {
		t.Fatalf("[%s step %d] count drift: snap.MempoolCount=%d PendingByID=%d chain=%d", tag, step, ms.MempoolCount, ms.PendingByID.Len(), chainCount)
	}
	for id := range inPool {
		e, ok := ms.PendingByID.Get(id)
		if !ok || e == nil || e.Rec.Status != "pending" {
			t.Fatalf("[%s step %d] chain-pool tx %s missing/non-pending in snapshot", tag, step, ncrypto.Hash(id).Short())
		}
		if r, ok := ms.TxStatuses.Get(id); ok && r != nil && r.Status == "evicted" {
			c.promotedEvicted++
		}
	}
	ms.PendingByID.ForEachSorted(func(k [32]byte, _ *memPendingEntry) bool {
		if !inPool[ncrypto.Hash(k)] {
			t.Fatalf("[%s step %d] snapshot has phantom pending %s", tag, step, ncrypto.Hash(k).Short())
		}
		return true
	})
	nSenders := 0
	ms.PendingCountBySender.ForEachSorted(func(k [32]byte, v uint64) bool {
		nSenders++
		if perSender[ncrypto.Address(k)] != v {
			t.Fatalf("[%s step %d] sender count drift %x: snap=%d chain=%d", tag, step, k[:4], v, perSender[ncrypto.Address(k)])
		}
		return true
	})
	if nSenders != len(perSender) {
		t.Fatalf("[%s step %d] sender set drift snap=%d chain=%d", tag, step, nSenders, len(perSender))
	}
	// every seen tx: not in pool => must not be reported pending; included => included
	for id := range seen {
		var st string
		if e, ok := ms.PendingByID.Get(id); ok && e != nil {
			st = e.Rec.Status
		} else if r, ok := ms.TxStatuses.Get(id); ok && r != nil {
			st = r.Status
		}
		if !inPool[id] && st == "pending" {
			t.Fatalf("[%s step %d] tx %s not in chain pool but reported pending", tag, step, id.Short())
		}
		if inc[id] && st != "" && st != "included" {
			t.Fatalf("[%s step %d] included tx %s reported %q", tag, step, id.Short(), st)
		}
	}
}

func TestAuditR11CRandomizedMempoolEventStream(t *testing.T) {
	seed := int64(20261210)
	if s := os.Getenv("AUDIT_SEED"); s != "" {
		seed, _ = strconv.ParseInt(s, 10, 64)
	}
	steps := 2500
	if s := os.Getenv("AUDIT_STEPS"); s != "" {
		steps, _ = strconv.Atoi(s)
	}
	rng := rand.New(rand.NewSource(seed))
	carol := clientMustDemoKey(t, "Carol").Address
	kps := auditR10CKeys(t, fmt.Sprintf("r11c-rand-%d", seed), 14)
	A, B := auditR11CNodePair(t, kps, carol)
	for _, dn := range []*DevnetNode{A, B} {
		dn.Chain.MaxMempoolSize = 6
		dn.Chain.MaxQueuedMempoolSize = 5
	}
	fees := []uint64{DefaultBaseFee, DefaultBaseFee * 2, DefaultBaseFee * 3, DefaultBaseFee * 5, DefaultBaseFee * 9}
	seen := map[ncrypto.Hash]bool{}
	incA := map[ncrypto.Hash]bool{}
	incB := map[ncrypto.Hash]bool{}
	ops := map[string]int{}
	errs := map[string]int{}
	chkA, chkB := &auditR11CCheck{}, &auditR11CCheck{}
	followerLag := []*ledger.Block{}
	for step := 0; step < steps; step++ {
		r := rng.Intn(100)
		target := A
		if rng.Intn(2) == 0 {
			target = B
		}
		switch {
		case r < 80:
			kp := kps[rng.Intn(len(kps))]
			target.mu.Lock()
			next := target.Chain.NextNonce(kp.Address)
			target.mu.Unlock()
			nonce := next + uint64(rng.Intn(4))
			fee := fees[rng.Intn(len(fees))] + uint64(rng.Intn(1000))
			tx, err := ledger.NewTransferTx(kp, carol, 100, fee, nonce)
			if err != nil {
				t.Fatal(err)
			}
			seen[tx.ID()] = true
			if r < 40 {
				ops["http"]++
				if _, err := target.SubmitSignedTx(tx); err != nil {
					errs["http"]++
				}
			} else {
				ops["gossip"]++
				if err := auditR11CGossip(target, tx); err != nil {
					errs["gossip"]++
				}
			}
		case r < 92:
			ops["produce"]++
			blks, err := A.ProduceBlocks(1)
			if err != nil {
				t.Fatalf("step %d produce: %v", step, err)
			}
			for _, b := range blks {
				for _, tx := range b.Txs {
					incA[tx.ID()] = true
				}
			}
			followerLag = append(followerLag, blks...)
		default:
			// follower catches up (lag up to a few blocks so B mempool goes stale first)
			for _, b := range followerLag {
				ops["follower-apply"]++
				if err := auditR11CFollowerApply(B, b); err != nil {
					t.Fatalf("step %d follower apply h=%d: %v", step, b.Header.Height, err)
				}
				for _, tx := range b.Txs {
					incB[tx.ID()] = true
				}
			}
			followerLag = followerLag[:0]
		}
		auditR11CAssert(t, "A", step, A, seen, incA, chkA)
		auditR11CAssert(t, "B", step, B, seen, incB, chkB)
	}
	keys := make([]string, 0, len(ops))
	for k := range ops {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("op %-15s n=%d rejected=%d", k, ops[k], errs[k])
	}
	t.Logf("seed=%d steps=%d seen=%d includedA=%d includedB=%d heightA=%d heightB=%d; in-pool txs whose TxStatuses says 'evicted' (sum over steps): A=%d B=%d",
		seed, steps, len(seen), len(incA), len(incB), A.Chain.Height(), B.Chain.Height(), chkA.promotedEvicted, chkB.promotedEvicted)
	if chkA.promotedEvicted != 0 || chkB.promotedEvicted != 0 {
		t.Errorf("live in-pool txs mislabeled 'evicted' in TxStatuses: A=%d B=%d", chkA.promotedEvicted, chkB.promotedEvicted)
	}
}

// Queue promotion is removeQueued+addPending => Removed+Added events; drain marks the
// still-live tx "evicted" in TxStatuses/RecentTxStatuses.
func TestAuditR11CPromotionMislabelsLiveTxEvicted(t *testing.T) {
	carol := clientMustDemoKey(t, "Carol").Address
	kps := auditR10CKeys(t, "r11c-promo", 1)
	dn := auditR10CNode(t, kps, carol)
	gap, err := ledger.NewTransferTx(kps[0], carol, 100, DefaultBaseFee, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dn.SubmitSignedTx(gap); err != nil { // queued (nonce gap)
		t.Fatal(err)
	}
	fill, _ := ledger.NewTransferTx(kps[0], carol, 100, DefaultBaseFee, 0)
	if _, err := dn.SubmitSignedTx(fill); err != nil { // closes gap => promote nonce 1
		t.Fatal(err)
	}
	ms := dn.memSnap.Load()
	e, inPool := ms.PendingByID.Get(gap.ID())
	rec, _ := ms.TxStatuses.Get(gap.ID())
	var recent []string
	for _, r := range ms.RecentTxStatuses {
		if r.TxID == gap.ID().Hex() {
			recent = append(recent, r.Status)
		}
	}
	t.Logf("promoted tx: inPool=%v pendingRec=%v TxStatuses=%+v recent=%v chainCount=%d", inPool, e != nil, rec, recent, dn.Chain.MempoolCount())
	if inPool && rec != nil && rec.Status == "evicted" {
		t.Errorf("live promoted tx recorded as %q (%s) in TxStatuses; recent list shows %v", rec.Status, rec.Reason, recent)
	}
}
