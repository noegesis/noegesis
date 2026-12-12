package node

import (
	"testing"

	"github.com/noegesis/noegesis/ledger"
)

// Round-12 audit C: a tx that was genuinely evicted (capacity) and later
// re-admitted via gossip is live in the pool, but TxStatuses / RecentTxStatuses
// keep saying "evicted" (MempoolEventAdded never refreshes a stale record).
// Found by TestAuditR11CRandomizedMempoolEventStream with AUDIT_SEED=9 (B=197).
func TestAuditR12CReadmittedTxStillLabeledEvicted(t *testing.T) {
	carol := clientMustDemoKey(t, "Carol").Address
	kps := auditR10CKeys(t, "r12c-readmit", 2)
	dn := auditR10CNode(t, kps, carol)
	dn.Chain.MaxMempoolSize = 1
	low, err := ledger.NewTransferTx(kps[0], carol, 100, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dn.SubmitSignedTx(low); err != nil {
		t.Fatal(err)
	}
	high, _ := ledger.NewTransferTx(kps[1], carol, 100, DefaultBaseFee*9, 0)
	if _, err := dn.SubmitSignedTx(high); err != nil { // capacity-evicts low
		t.Fatal(err)
	}
	if rec, _ := dn.memSnap.Load().TxStatuses.Get(low.ID()); rec == nil || rec.Status != "evicted" {
		t.Fatalf("setup: low not evicted: %+v", rec)
	}
	if _, err := dn.ProduceBlocks(1); err != nil { // includes high, pool empties
		t.Fatal(err)
	}
	if err := auditR11CGossip(dn, low); err != nil { // re-admitted via gossip
		t.Fatalf("re-admit: %v", err)
	}
	ms := dn.memSnap.Load()
	_, inPool := ms.PendingByID.Get(low.ID())
	rec, _ := ms.TxStatuses.Get(low.ID())
	var recent []string
	for _, r := range ms.RecentTxStatuses {
		if r.TxID == low.ID().Hex() {
			recent = append(recent, r.Status)
		}
	}
	t.Logf("re-admitted tx: inPool=%v TxStatuses=%+v recent=%v", inPool, rec, recent)
	if !inPool {
		t.Fatalf("setup: low not back in pool")
	}
	if rec != nil && rec.Status == "evicted" {
		t.Errorf("live re-admitted tx still recorded %q (%s) in TxStatuses; recent=%v", rec.Status, rec.Reason, recent)
	}
}
