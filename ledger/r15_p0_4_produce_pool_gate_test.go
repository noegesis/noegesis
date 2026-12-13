package ledger

import (
	"fmt"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

// TestR15_P0_4_ProduceBlockExactMempoolAcctSteps enforces exact deterministic
// MempoolAcctSteps / MempoolByIDSteps bounds during ProduceBlock across scaled
// mempool sizes (16 / 128 / 512) for BOTH all-pending (multi-pending inclusion,
// exact 6*N) and 1-pending + (N-1)-queued (exact 5*N + 1) workloads.
// Any accidental extra full-pool scan (z_prod_poolscan) or per-included-tx
// pool scan (z_prod_pertx_poolscan) immediately turns this gate RED.
func TestR15_P0_4_ProduceBlockExactMempoolAcctSteps(t *testing.T) {
	run := func(n, pendingN int) (WorkCounters, int, time.Duration) {
		proposer, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r15c-prop", []byte(fmt.Sprintf("%d-%d", n, pendingN))))
		if err != nil {
			t.Fatal(err)
		}
		bals := map[ncrypto.Address]uint64{proposer.Address: 1000 * protocol.NoetsPerNOE}
		senders := make([]*ncrypto.KeyPair, n)
		for i := 0; i < n; i++ {
			senders[i], err = ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r15c-sender", []byte(fmt.Sprintf("%d-%d-%d", n, pendingN, i))))
			if err != nil {
				t.Fatal(err)
			}
			bals[senders[i].Address] = 100 * protocol.NoetsPerNOE
		}
		sched := DefaultTestnetSchedule()
		policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
		c, err := NewChain(sched, policy, proposer, bals, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		for i, k := range senders {
			nonce := uint64(5)
			if i < pendingN {
				nonce = 0
			}
			tx, err := NewTransferTx(k, proposer.Address, 1000, DefaultMinMempoolFeeNoets*100, nonce)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.SubmitTx(tx); err != nil {
				t.Fatalf("submit n=%d pendingN=%d i=%d: %v", n, pendingN, i, err)
			}
		}
		follower := c.CloneForProposal()
		w0 := SnapshotWorkCounters()
		t0 := time.Now()
		blk, err := c.ProduceBlock(proposer, c.Tip().Header.TimestampUnix+1)
		el := time.Since(t0)
		if err != nil {
			t.Fatalf("ProduceBlock n=%d pendingN=%d: %v", n, pendingN, err)
		}
		d := SnapshotWorkCounters().Delta(w0)
		before := SnapshotWorkCounters()
		if err := follower.ApplyBlock(blk); err != nil {
			t.Fatal(err)
		}
		apply := SnapshotWorkCounters().Delta(before)
		// The follower clones and prunes the pool without selecting transactions.
		// A nonce gap keeps every queued entry in the final account pass.
		wantApply := uint64(4*n + (n - pendingN))
		if apply.MempoolAcctSteps != wantApply || apply.MempoolByIDSteps != 0 || apply.BlockIterSteps != 1 {
			t.Errorf("ApplyBlock n=%d pending=%d acct=%d (want %d) byID=%d (want 0) block=%d (want 1)", n, pendingN, apply.MempoolAcctSteps, wantApply, apply.MempoolByIDSteps, apply.BlockIterSteps)
		}
		return d, len(blk.Txs), el
	}

	for _, n := range []int{16, 128, 512} {
		allW, incAll, elAll := run(n, n)
		oneW, incOne, elOne := run(n, 1)
		wantAll := uint64(6 * n)
		wantOne := uint64(5*n + 1)
		t.Logf("pool=%d all-pending(inc=%d): acct=%d(want %d) byID=%d blk=%d %v | 1-pending(inc=%d): acct=%d(want %d) byID=%d blk=%d %v",
			n, incAll, allW.MempoolAcctSteps, wantAll, allW.MempoolByIDSteps, allW.BlockIterSteps, elAll.Round(time.Microsecond),
			incOne, oneW.MempoolAcctSteps, wantOne, oneW.MempoolByIDSteps, oneW.BlockIterSteps, elOne.Round(time.Microsecond))
		if incAll != n || incOne != 1 {
			t.Fatalf("pool=%d unexpected included counts: all=%d (want %d), one=%d (want 1)", n, incAll, n, incOne)
		}
		if allW.MempoolAcctSteps != wantAll || allW.MempoolByIDSteps != 0 || allW.BlockIterSteps != 1 {
			t.Errorf("pool=%d all-pending violated exact bounds: acct=%d(want %d) byID=%d(want 0) blk=%d(want 1)",
				n, allW.MempoolAcctSteps, wantAll, allW.MempoolByIDSteps, allW.BlockIterSteps)
		}
		if oneW.MempoolAcctSteps != wantOne || oneW.MempoolByIDSteps != 0 || oneW.BlockIterSteps != 1 {
			t.Errorf("pool=%d 1-pending violated exact bounds: acct=%d(want %d) byID=%d(want 0) blk=%d(want 1)",
				n, oneW.MempoolAcctSteps, wantOne, oneW.MempoolByIDSteps, oneW.BlockIterSteps)
		}
	}
}
