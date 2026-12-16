package node

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// TestV11_05_HistoricalCommitteeValidationMatchesAfterBlocksLogRestart verifies
// SPEC-003 §3.6 / Wire v11 plan item 05 requirement (e): after a dynamic-BFT
// committee rotation across >= EpochDuration blocks persisted to blocks.log,
// restarting a fresh DevnetNode that replays blocks.log produces identical
// ValidateEvidenceV11 outcomes for departed validators, late joiners, the
// oldest valid height in window, and expired heights.
func TestV11_05_HistoricalCommitteeValidationMatchesAfterBlocksLogRestart(t *testing.T) {
	kps, committee := makeCommitteeKeysAndEntries(t, "v11-ev-replay", 3)
	vDepSeed := ncrypto.DomainHash("noegesis/test/v11-ev-replay", []byte("departing"))
	vDeparting, err := ncrypto.KeyPairFromSeed(vDepSeed)
	if err != nil {
		t.Fatal(err)
	}
	vLateSeed := ncrypto.DomainHash("noegesis/test/v11-ev-replay", []byte("late-joiner"))
	vLateJoiner, err := ncrypto.KeyPairFromSeed(vLateSeed)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	// Fund vDeparting and vLateJoiner from Alice (devnet genesis account) so they can stake/unstake 100 NOE.
	aliceKP, err := DevnetDemoKeyPair("Alice")
	if err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Network:          NetworkDevnet,
		DataDir:          dir,
		GenesisCommittee: committee,
		DynamicStakedBFT: true,
	}
	n1, err := NewDevnetNodeWithConfig(cfg)
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig(initial): %v", err)
	}

	keyMap := map[ncrypto.Address]*ncrypto.KeyPair{
		kps[0].Address:      kps[0],
		kps[1].Address:      kps[1],
		kps[2].Address:      kps[2],
		vDeparting.Address:  vDeparting,
		vLateJoiner.Address: vLateJoiner,
	}

	produceAndPersist := func(n *DevnetNode, ts int64) *ledger.Block {
		t.Helper()
		nextH := n.Chain.Height() + 1
		vs := n.Chain.Validators()
		prop, err := vs.ProposerForRound(nextH, 0, n.Chain.TipHash())
		if err != nil {
			t.Fatalf("ProposerForRound(%d): %v", nextH, err)
		}
		propKP := keyMap[prop.Address]
		signers := make([]*ncrypto.KeyPair, 0, len(vs.Validators))
		for _, v := range vs.Validators {
			if kp, ok := keyMap[v.Address]; ok {
				signers = append(signers, kp)
			}
		}
		blk, err := n.Chain.ProduceBFTBlock(propKP, signers, ts)
		if err != nil {
			t.Fatalf("ProduceBFTBlock(%d): %v", nextH, err)
		}
		if err := n.Disk.AppendBlock(blk); err != nil {
			t.Fatalf("AppendBlock(%d): %v", nextH, err)
		}
		return blk
	}

	ts := n1.Chain.Tip().Header.TimestampUnix
	// Height 1: fund vDeparting (200 NOE) and vLateJoiner (200 NOE).
	fundDep, err := ledger.NewTransferTx(aliceKP, vDeparting.Address, 200*protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := n1.Chain.SubmitTx(fundDep); err != nil {
		t.Fatalf("SubmitTx(fundDep): %v", err)
	}
	fundLate, err := ledger.NewTransferTx(aliceKP, vLateJoiner.Address, 200*protocol.NoetsPerNOE, 1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := n1.Chain.SubmitTx(fundLate); err != nil {
		t.Fatalf("SubmitTx(fundLate): %v", err)
	}
	ts += 10
	produceAndPersist(n1, ts) // height 1

	// Height 2: vDeparting stakes 100 NOE (enters committee at height 4 via H+2).
	depStakeTx, err := ledger.NewValidatorStakeTx(vDeparting, 100*protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := n1.Chain.SubmitTx(depStakeTx); err != nil {
		t.Fatalf("SubmitTx(depStake): %v", err)
	}
	ts += 10
	produceAndPersist(n1, ts) // height 2

	ts += 10
	produceAndPersist(n1, ts) // height 3

	// Height 4: vDeparting is now active in V_4 and unstakes 100 NOE (leaves at height 6 via H+2).
	if !n1.Chain.Validators().HasValidator(vDeparting.Address) {
		t.Fatalf("expected vDeparting active in V_4")
	}
	unstakeTx, err := ledger.NewValidatorUnstakeTx(vDeparting, 100*protocol.NoetsPerNOE, 1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := n1.Chain.SubmitTx(unstakeTx); err != nil {
		t.Fatalf("SubmitTx(unstake): %v", err)
	}
	ts += 10
	produceAndPersist(n1, ts) // height 4

	// Height 5: vDeparting is still active in V_5; vLateJoiner stakes 100 NOE (enters at height 7 via H+2).
	stakeTx, err := ledger.NewValidatorStakeTx(vLateJoiner, 100*protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := n1.Chain.SubmitTx(stakeTx); err != nil {
		t.Fatalf("SubmitTx(stake): %v", err)
	}
	ts += 10
	produceAndPersist(n1, ts) // height 5

	epDur := n1.Chain.Schedule().EpochDuration() // 10
	for n1.Chain.Height() < epDur+3 {
		ts += 10
		produceAndPersist(n1, ts)
	}
	// Now tip == 13, nextH == 14, oldest unexpired height == 5 (where vDeparting
	// was active and vLateJoiner had not yet joined; height 7+ has vLateJoiner).
	gen := n1.Chain.GenesisHash()
	oldestH := (n1.Chain.Height() + 1) - (epDur - 1) // 5
	expiredH := (n1.Chain.Height() + 1) - epDur      // 4

	signEv := func(kp *ncrypto.KeyPair, h uint64, tag string) *ledger.EquivocationEvidence {
		t.Helper()
		bhA := ncrypto.DomainHash("v11-replay-A", []byte(tag))
		bhB := ncrypto.DomainHash("v11-replay-B", []byte(tag))
		va, err := ledger.SignBFTVote(kp, gen, h, 1, ledger.VoteTypeCommit, bhA)
		if err != nil {
			t.Fatal(err)
		}
		vb, err := ledger.SignBFTVote(kp, gen, h, 1, ledger.VoteTypeCommit, bhB)
		if err != nil {
			t.Fatal(err)
		}
		return &ledger.EquivocationEvidence{
			GenesisHash:    gen,
			Height:         h,
			Round:          1,
			RoundB:         1,
			VoteType:       ledger.VoteTypeCommit,
			BlockHashA:     bhA,
			BlockHashB:     bhB,
			OffenderPubKey: kp.PublicKeyBytes(),
			VoteA:          va,
			VoteB:          vb,
		}
	}

	evDepartingOldest := signEv(vDeparting, oldestH, "dep-oldest")
	evLatePreJoin := signEv(vLateJoiner, oldestH, "late-prejoin")
	evLatePostJoin := signEv(vLateJoiner, 7, "late-postjoin")
	evDepartingExpired := signEv(vDeparting, expiredH, "dep-expired")

	checkAll := func(label string, ch *ledger.Chain) {
		t.Helper()
		if ch.Validators().HasValidator(vDeparting.Address) {
			t.Fatalf("%s: expected vDeparting absent from current committee", label)
		}
		if !ch.Validators().HasValidator(vLateJoiner.Address) {
			t.Fatalf("%s: expected vLateJoiner present in current committee", label)
		}
		if err := ch.ValidateEvidenceV11(evDepartingOldest, ledger.EvidenceValidatePool, 0); err != nil {
			t.Fatalf("%s: departed validator at oldest valid height %d failed: %v", label, oldestH, err)
		}
		if err := ch.ValidateEvidenceV11(evLatePreJoin, ledger.EvidenceValidatePool, 0); !errors.Is(err, ledger.ErrUnknownValidator) {
			t.Fatalf("%s: late joiner at pre-join height %d: got %v, want ErrUnknownValidator", label, oldestH, err)
		}
		if err := ch.ValidateEvidenceV11(evLatePostJoin, ledger.EvidenceValidatePool, 0); err != nil {
			t.Fatalf("%s: late joiner at post-join height 4 failed: %v", label, err)
		}
		if err := ch.ValidateEvidenceV11(evDepartingExpired, ledger.EvidenceValidatePool, 0); !errors.Is(err, ledger.ErrStaleEvidence) {
			t.Fatalf("%s: expired height %d: got %v, want ErrStaleEvidence", label, expiredH, err)
		}
	}

	checkAll("before-restart", n1.Chain)
	tipBefore := n1.Chain.TipHash()
	heightBefore := n1.Chain.Height()
	if err := n1.Close(); err != nil {
		t.Fatalf("n1.Close: %v", err)
	}

	// Restart a fresh node from the persisted blocks.log and verify identical
	// historical committee evidence validation results.
	n2, err := NewDevnetNodeWithConfig(cfg)
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig(restart): %v", err)
	}
	defer n2.Close()

	if n2.Chain.Height() != heightBefore || n2.Chain.TipHash() != tipBefore {
		t.Fatalf("replayed chain mismatch: height=%d/%d tip=%s/%s", n2.Chain.Height(), heightBefore, n2.Chain.TipHash().Short(), tipBefore.Short())
	}
	checkAll("after-blocks-log-restart", n2.Chain)
}
