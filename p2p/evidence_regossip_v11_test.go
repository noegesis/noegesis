package p2p

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func v11RegossipKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("noegesis/v11-05b-p2p-regossip/" + label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

func v11RegossipProduceBlock(t *testing.T, ch *ledger.Chain, keyMap map[ncrypto.Address]*ncrypto.KeyPair, ts int64) *ledger.Block {
	t.Helper()
	vs := ch.Validators()
	prop, err := vs.ProposerForRound(ch.Height()+1, 0, ch.TipHash())
	if err != nil {
		t.Fatalf("ProposerForRound: %v", err)
	}
	proposerKP := keyMap[prop.Address]
	blk, err := ch.BuildCandidateBlockForRound(proposerKP, 0, ts)
	if err != nil {
		t.Fatalf("BuildCandidateBlockForRound: %v", err)
	}
	bh := blk.Hash()
	gen := ch.GenesisHash()
	var votes []ledger.CommitVote
	for _, v := range vs.Validators {
		kp := keyMap[v.Address]
		vote, err := ledger.SignBFTVote(kp, gen, blk.Header.Height, 0, ledger.VoteTypeCommit, bh)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, vote)
	}
	blk.QC = &ledger.QuorumCertificate{
		Height:    blk.Header.Height,
		Round:     0,
		BlockHash: bh,
		Votes:     votes,
	}
	if err := ch.ApplyBlock(blk); err != nil {
		t.Fatalf("ApplyBlock h=%d: %v", blk.Header.Height, err)
	}
	return blk
}

func v11RegossipMakeEvidence(t *testing.T, gen ncrypto.Hash, kp *ncrypto.KeyPair, height uint64, tag string) *ledger.EquivocationEvidence {
	t.Helper()
	hashA := sha256.Sum256([]byte(fmt.Sprintf("regossipA:%s:%d:%s", kp.Address.Short(), height, tag)))
	hashB := sha256.Sum256([]byte(fmt.Sprintf("regossipB:%s:%d:%s", kp.Address.Short(), height, tag)))
	voteA, err := ledger.SignBFTVote(kp, gen, height, 0, ledger.VoteTypeCommit, hashA)
	if err != nil {
		t.Fatal(err)
	}
	voteB, err := ledger.SignBFTVote(kp, gen, height, 0, ledger.VoteTypeCommit, hashB)
	if err != nil {
		t.Fatal(err)
	}
	return &ledger.EquivocationEvidence{
		GenesisHash:    gen,
		Height:         height,
		Round:          0,
		RoundB:         0,
		VoteType:       ledger.VoteTypeCommit,
		BlockHashA:     hashA,
		BlockHashB:     hashB,
		OffenderPubKey: kp.PublicKeyBytes(),
		VoteA:          voteA,
		VoteB:          voteB,
	}
}

func waitForConditionV11(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

// TestV11_05b_PeriodicRegossipAndCloseGuard covers requirement (g):
//   - broadcasts all pending pool entries at heights k * 10 (k >= 1), and none
//     at height 0 or non-multiples;
//   - late-joining peer receives re-gossiped MsgEvidence at the next k * 10 height;
//   - stops re-gossiping after evidence is included/pruned or expired;
//   - after SignalClose() (while peers remain connected) and after Close(),
//     send count is strictly 0 and zero MsgEvidence frames are sent.
func TestV11_05b_PeriodicRegossipAndCloseGuard(t *testing.T) {
	kps := []*ncrypto.KeyPair{
		v11RegossipKey(t, "v0"),
		v11RegossipKey(t, "v1"),
		v11RegossipKey(t, "v2"),
		v11RegossipKey(t, "v3"),
	}
	// Use a 40-block epoch so evidence stays unexpired across heights 10, 20, 30.
	sched := ledger.EpochSchedule{
		CommitBlocks:      10,
		FutureDelayBlocks: 10,
		RevealBlocks:      10,
		ChallengeBlocks:   10,
	}
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for _, kp := range kps {
		alloc[kp.Address] = 500 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	bootVS, err := ledger.NewValidatorSet([]ledger.Validator{
		{Address: kps[0].Address, PubKey: kps[0].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}

	makeChain := func() *ledger.Chain {
		ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], alloc, testfixtures.NewBigramBrain(), bootVS)
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.EnableDynamicStakedBFT(); err != nil {
			t.Fatal(err)
		}
		return ch
	}

	chSender := makeChain()
	chRecv1 := makeChain()
	chRecvLate := makeChain()

	// Build 10 blocks with dynamic stakes in block 1 (active from height 3).
	for _, kp := range kps {
		tx, err := ledger.NewValidatorStakeTx(kp, 100*protocol.NoetsPerNOE, 1_000, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := chSender.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
	}
	ts := chSender.Tip().Header.TimestampUnix
	var blocks []*ledger.Block
	for i := 0; i < 10; i++ {
		ts += 10
		blk := v11RegossipProduceBlock(t, chSender, keyMap, ts)
		blocks = append(blocks, blk)
	}
	for _, blk := range blocks {
		if err := chRecv1.ApplyBlock(blk); err != nil {
			t.Fatal(err)
		}
		if err := chRecvLate.ApplyBlock(blk); err != nil {
			t.Fatal(err)
		}
	}

	gen := chSender.GenesisHash()
	pool := ledger.NewEvidencePoolV11()
	ev1 := v11RegossipMakeEvidence(t, gen, kps[1], 5, "ev1")
	ev2 := v11RegossipMakeEvidence(t, gen, kps[2], 6, "ev2")
	if admitted, err := pool.Submit(chSender, ev1, ledger.EvidenceSourceLocal); err != nil || !admitted {
		t.Fatalf("submit ev1: admitted=%v err=%v", admitted, err)
	}
	if admitted, err := pool.Submit(chSender, ev2, ledger.EvidenceSourceRemote); err != nil || !admitted {
		t.Fatalf("submit ev2: admitted=%v err=%v", admitted, err)
	}

	// 1. Pure selector cadence check: 0 and non-multiples return nil; k*10 returns all 2 entries.
	if got := SelectEvidenceForRegossipV11(0, pool); len(got) != 0 {
		t.Fatalf("height 0 must not trigger regossip, got %d", len(got))
	}
	for h := uint64(1); h <= 29; h++ {
		got := SelectEvidenceForRegossipV11(h, pool)
		if h%EvidenceRegossipIntervalBlocks == 0 {
			if len(got) != 2 {
				t.Fatalf("height %d: expected 2 regossip entries, got %d", h, len(got))
			}
		} else if len(got) != 0 {
			t.Fatalf("height %d: expected 0 regossip entries, got %d", h, len(got))
		}
	}

	// 2. Live TCP P2P test: sender -> recv1 connected before height 10.
	sender := NewPeerNode("regossip-sender", chSender)
	recv1 := NewPeerNode("regossip-recv1", chRecv1)
	recvLate := NewPeerNode("regossip-late", chRecvLate)
	t.Cleanup(func() {
		_ = sender.Close()
		_ = recv1.Close()
		_ = recvLate.Close()
	})
	for _, n := range []*PeerNode{sender, recv1, recvLate} {
		n.DisableAutoTimers = true
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	if err := sender.Connect(recv1.Addr()); err != nil {
		t.Fatal(err)
	}
	waitForConditionV11(t, 5*time.Second, "sender<->recv1 handshake", func() bool {
		return sender.PeerCount() == 1 && recv1.PeerCount() == 1
	})

	// Non-multiple heights 1..9 do not send anything.
	for h := uint64(1); h <= 9; h++ {
		if sent := sender.RegossipEvidenceAtHeightV11(h, pool); sent != 0 {
			t.Fatalf("height %d: expected 0 sent, got %d", h, sent)
		}
	}
	if recv1.Chain.EvidencePoolCount() != 0 {
		t.Fatalf("recv1 received unexpected evidence before height 10")
	}

	// Height 10 (k=1): broadcasts both entries over MsgEvidence; recv1 receives both.
	if sent := sender.RegossipEvidenceAtHeightV11(10, pool); sent != 2 {
		t.Fatalf("height 10: expected 2 broadcasts, got %d", sent)
	}
	waitForConditionV11(t, 5*time.Second, "recv1 receives 2 regossiped evidences at h=10", func() bool {
		recv1.chainMu.RLock()
		n := recv1.Chain.EvidencePoolCount()
		recv1.chainMu.RUnlock()
		return n == 2
	})

	// Connect late-joining peer after height 10; heights 11..19 send nothing, height 20 delivers both.
	if err := sender.Connect(recvLate.Addr()); err != nil {
		t.Fatal(err)
	}
	waitForConditionV11(t, 5*time.Second, "sender<->recvLate handshake", func() bool {
		return sender.PeerCount() == 2 && recvLate.PeerCount() == 1
	})
	for h := uint64(11); h <= 19; h++ {
		if sent := sender.RegossipEvidenceAtHeightV11(h, pool); sent != 0 {
			t.Fatalf("height %d: expected 0 sent, got %d", h, sent)
		}
	}
	if sent := sender.RegossipEvidenceAtHeightV11(20, pool); sent != 2 {
		t.Fatalf("height 20: expected 2 broadcasts, got %d", sent)
	}
	waitForConditionV11(t, 5*time.Second, "recvLate receives 2 regossiped evidences at h=20", func() bool {
		recvLate.chainMu.RLock()
		n := recvLate.Chain.EvidencePoolCount()
		recvLate.chainMu.RUnlock()
		return n == 2
	})

	// 3. Stop broadcasting once included (executed) or expired.
	// Execute ev1 (kps[1]) in block 11, then prune -> only ev2 remains at height 30.
	sender.chainMu.Lock()
	if err := chSender.SubmitEvidence(ev1); err != nil {
		sender.chainMu.Unlock()
		t.Fatal(err)
	}
	ts += 10
	v11RegossipProduceBlock(t, chSender, keyMap, ts) // height 11 executes kps[1]
	repExec := pool.PruneAfterBlock(chSender)
	sender.chainMu.Unlock()
	if repExec.RemovedExecuted != 1 || pool.Len() != 1 {
		t.Fatalf("expected ev1 pruned after execution: rep=%+v len=%d", repExec, pool.Len())
	}
	if got := SelectEvidenceForRegossipV11(30, pool); len(got) != 1 || got[0].VoteA.ValidatorAddr != kps[2].Address {
		t.Fatalf("after inclusion of kps[1], height 30 must select only kps[2], got %d", len(got))
	}

	// Advance chain until ev2 (height 6) expires (EpochDuration=40 -> tip=45, nextH=46, age=40).
	sender.chainMu.Lock()
	for chSender.Height() < 45 {
		ts += 10
		v11RegossipProduceBlock(t, chSender, keyMap, ts)
	}
	repExp := pool.PruneAfterBlock(chSender)
	sender.chainMu.Unlock()
	if repExp.RemovedExpired != 1 || pool.Len() != 0 {
		t.Fatalf("expected ev2 pruned after expiry: rep=%+v len=%d", repExp, pool.Len())
	}
	if sent := sender.RegossipEvidenceAtHeightV11(50, pool); sent != 0 {
		t.Fatalf("after all evidence expired, expected 0 broadcasts at height 50, got %d", sent)
	}

	// 4. Close guard (#119 shutdown sequence):
	// Re-add a fresh valid evidence (height 45) to pool so there IS pending evidence to send.
	evFresh := v11RegossipMakeEvidence(t, gen, kps[3], 45, "evFresh")
	sender.chainMu.Lock()
	if admitted, err := pool.Submit(chSender, evFresh, ledger.EvidenceSourceLocal); err != nil || !admitted {
		sender.chainMu.Unlock()
		t.Fatalf("submit evFresh: admitted=%v err=%v", admitted, err)
	}
	sender.chainMu.Unlock()

	// Step A: SignalClose() while TCP peers are still open -> MUST send 0.
	recv1Before := recv1.Chain.EvidencePoolCount()
	sender.SignalClose()
	if sent := sender.RegossipEvidenceAtHeightV11(50, pool); sent != 0 {
		t.Fatalf("after SignalClose(), RegossipEvidenceAtHeightV11 sent %d broadcasts, want 0", sent)
	}
	if recv1.Chain.EvidencePoolCount() != recv1Before {
		t.Fatalf("recv1 received evidence after sender.SignalClose()")
	}

	// Step B: Full Close() -> MUST send 0.
	if err := sender.Close(); err != nil {
		t.Fatalf("sender.Close: %v", err)
	}
	if sent := sender.RegossipEvidenceAtHeightV11(60, pool); sent != 0 {
		t.Fatalf("after Close(), RegossipEvidenceAtHeightV11 sent %d broadcasts, want 0", sent)
	}
}
