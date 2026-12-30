package ledger

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

// A wrong-tier transaction can have valid outer and inner signatures. It
// must not consume nonce zero and strand the miner's only free submission.
func TestMempoolV11WrongTierCannotReserveNonce(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 2)
	sender := keys[1]
	bond, committee := v11SWNewChain(t, keys[:1], []uint64{200 * protocol.NoetsPerNOE}, 10, 5000)
	brain := testfixtures.NewGenesisUniformBrain()
	epoch, err := protocol.NewEpochEngineV11(1, bond.Policy, bond.Ledger, brain)
	if err != nil {
		t.Fatal(err)
	}
	pool := NewMempoolV11(&ExecutionStateV11{State: StateRootInputV11{Bonding: bond, Committee: committee}, Epoch: epoch})
	wrong := evalvm.TierDesktop().TierID
	makeCommit := func(tier uint32, free bool) *Tx {
		t.Helper()
		var stake uint64
		if !free {
			stake = bond.Policy.MinBondNoets
		}
		hash := ncrypto.Hash{1}
		sc, err := ncrypto.SignCommitment(sender, tier, 1, stake, hash)
		if err != nil {
			t.Fatal(err)
		}
		var tx *Tx
		if free {
			ticket := protocol.MineGenesisTicket(sender.Address, 1, tier, hash, bond.Policy.BootstrapDifficultyBits)
			tx, err = NewBootstrapCommitTx(sender, sc, &ticket, 0, 0)
		} else {
			tx, err = NewCommitTx(sender, sc, 1000, 0)
		}
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	rev, err := protocol.SignRevealV11(sender, wrong, 1, brain, [ncrypto.NonceSize]byte{1}, 1, 1, ncrypto.Hash{2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := NewRevealTx(sender, rev, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := NewChallengeTx(sender, 1, wrong, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range []*Tx{makeCommit(wrong, true), makeCommit(wrong, false), reveal, challenge} {
		t.Run(tx.Type.String(), func(t *testing.T) {
			prepared, err := PrepareMempoolTxV11(tx)
			if err != nil {
				t.Fatal(err)
			}
			if _, added, err := pool.SubmitPrepared(prepared); added || !errors.Is(err, protocol.ErrTierMismatch) {
				t.Fatalf("wrong tier: added=%t err=%v", added, err)
			}
			if pool.PendingNonce(sender.Address) != 0 || len(pool.PendingForRelay(1)) != 0 {
				t.Fatal("reserved or relayed a wrong-tier witness")
			}
		})
	}
	if _, added, err := pool.Submit(makeCommit(evalvm.TierEdge().TierID, true)); err != nil || !added || pool.PendingNonce(sender.Address) != 1 {
		t.Fatalf("valid zero-balance Edge commitment: added=%t err=%v", added, err)
	}
}
