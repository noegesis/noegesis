package node

import (
	"testing"

	"github.com/noegesis/noegesis/ledger"
)

// Round-13 audit C: N1 fix makes every MempoolEventAdded call
// recordTxStatusLocked (even when the existing record is already "pending"),
// so a single HTTP/RPC submit now pushes the same "pending" row twice into the
// RecentTxStatuses ring (once in SubmitSignedTx, once in the event drain).
func TestAuditR13CSingleSubmitRecentRingEntries(t *testing.T) {
	carol := clientMustDemoKey(t, "Carol").Address
	kps := auditR10CKeys(t, "r13c-recentdup", 1)
	dn := auditR10CNode(t, kps, carol)
	tx, err := ledger.NewTransferTx(kps[0], carol, 100, DefaultBaseFee, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dn.SubmitSignedTx(tx); err != nil {
		t.Fatal(err)
	}
	ms := dn.memSnap.Load()
	var recent []string
	for _, r := range ms.RecentTxStatuses {
		if r.TxID == tx.ID().Hex() {
			recent = append(recent, r.Status)
		}
	}
	t.Logf("recent entries for one submitted tx: %v", recent)
	if len(recent) != 1 {
		t.Errorf("one submit produced %d RecentTxStatuses rows for the same tx: %v (want 1)", len(recent), recent)
	}
}
