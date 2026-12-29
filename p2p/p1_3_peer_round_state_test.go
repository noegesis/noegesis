package p2p

import (
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

func buildSignedBlockForHeight1(t *testing.T, c *a5Cluster, ts int64) *ledger.Block {
	t.Helper()
	vs := c.nodes[0].Chain.Validators()
	tipHash := c.nodes[0].Chain.TipHash()
	propAddr := mustProposerForRound(t, vs, 1, 0, tipHash).Address
	var propKP *ncrypto.KeyPair
	for _, kp := range c.kps {
		if kp.Address == propAddr {
			propKP = kp
			break
		}
	}
	if propKP == nil {
		t.Fatalf("failed to find proposer key for height 1")
	}
	blk, _, err := c.nodes[0].Chain.BuildCandidateBlockForRoundWithExamReport(propKP, 0, ts, nil)
	if err != nil {
		t.Fatalf("BuildCandidateBlockForRoundWithExamReport(h=1): %v", err)
	}
	genHash := c.nodes[0].Chain.GenesisHash()
	blkHash := blk.Hash()
	var votes []ledger.CommitVote
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignPrecommit(c.kps[i], genHash, 1, 0, blkHash)
		if err != nil {
			t.Fatalf("SignPrecommit(%d): %v", i, err)
		}
		votes = append(votes, cv)
	}
	blk.QC = &ledger.QuorumCertificate{
		Height:    1,
		Round:     0,
		BlockHash: blkHash,
		Votes:     votes,
	}
	return blk
}

// TestP1_3_LaggingPeerCatchesUpAndReceivesMissedVotes verifies the Round-7
// Architect P1 #3 mandatory scenario (CometBFT PeerRoundState vote gossip):
//  1. Peers advertise their current (Height, Round, Step) via MsgNewRoundStep.
//  2. Votes are filtered by peer height BEFORE sending and marked sent ONLY when
//     the target peer is actually at that height (never marked sent for a lagging peer).
//  3. When a peer lagging by 1 height catches up to height 2 and broadcasts
//     MsgNewRoundStep{Height: 2}, it receives the previously missed height-2 vote
//     exactly once, with 0 duplicate frames on subsequent gossip ticks.
func TestP1_3_LaggingPeerCatchesUpAndReceivesMissedVotes(t *testing.T) {
	c := newA5Cluster(t, "p1-3-lagging-peer", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)

	// Connect nodes[0] <-> nodes[3] while both are at committed height 0 (consensus height 1).
	if err := c.nodes[0].Connect(c.nodes[3].Addr()); err != nil {
		t.Fatalf("connect 0->3: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return c.nodes[0].handshakesCompleteCount() == 1 && c.nodes[3].handshakesCompleteCount() == 1
	}, "nodes[0] and nodes[3] handshake processing completed")

	// Commit Block #1 locally on nodes[0] ONLY (simulating Block #1 delayed on the
	// link to lagging peer nodes[3], which stays at committed height 0 / deciding height 1).
	blk1 := buildSignedBlockForHeight1(t, c, 1_800_000_001)
	c.nodes[0].chainMu.Lock()
	if err := c.nodes[0].Chain.ApplyBlock(blk1); err != nil {
		c.nodes[0].chainMu.Unlock()
		t.Fatalf("nodes[0] ApplyBlock(1): %v", err)
	}
	c.nodes[0].chainMu.Unlock()
	c.nodes[0].markSeen(blk1.Hash())
	// Both chains validate the original certified block. Only the local
	// round notification omits its QC. Publishing the votes then clearing
	// them lets the gossip loop snapshot the QC between those operations.
	// The lagging peer could then fetch block 1 before our manual delivery.
	notification := *blk1
	notification.QC = nil
	c.nodes[0].onBFTHeightCommitted(&notification)
	c.nodes[0].bftMu.Lock()
	for _, vote := range c.nodes[0].bft.lastCommitVotes {
		if vote != nil {
			c.nodes[0].bftMu.Unlock()
			t.Fatal("lagging-peer fixture published a height-1 precommit")
		}
	}
	c.nodes[0].bftMu.Unlock()
	c.nodes[0].GossipCurrentBFTVotes()

	// Verify PeerRoundState tracking: nodes[0] knows nodes[3] is at height 1,
	// while nodes[3] received nodes[0]'s MsgNewRoundStep{Height: 2}.
	waitExamCond(t, 2*time.Second, func() bool {
		peers3 := c.nodes[3].connectedPeers(nil)
		return len(peers3) == 1 && peers3[0].peerRoundState().Height == 2
	}, "nodes[3] received MsgNewRoundStep{Height:2} from nodes[0]")
	peers0 := c.nodes[0].connectedPeers(nil)
	if len(peers0) != 1 || peers0[0].peerRoundState().Height != 1 {
		t.Fatalf("expected nodes[0] to see nodes[3] at PeerRoundState height 1, got peers=%d prs=%+v",
			len(peers0), func() NewRoundStepMsg {
				if len(peers0) == 1 {
					return peers0[0].peerRoundState()
				}
				return NewRoundStepMsg{}
			}())
	}

	// Feed a valid height-2 prevote into nodes[0] while nodes[3] is still lagging at height 1.
	genHash := c.nodes[0].Chain.GenesisHash()
	hashH2 := ncrypto.DomainHash("p1-3-test", []byte("blk-h2"))
	v0H2, err := ledger.SignPrevote(c.kps[0], genHash, 2, 0, hashH2)
	if err != nil {
		t.Fatal(err)
	}
	vmH2 := BFTVoteMsg{
		Height:    2,
		Round:     0,
		VoteType:  ledger.VoteTypePrevote,
		BlockHash: hashH2,
		Vote:      v0H2,
	}
	if inv := c.nodes[0].processBFTVote(nil, MsgPrevote, vmH2); inv {
		t.Fatalf("valid height-2 vote unexpectedly flagged invalid")
	}

	// Run repeated gossip ticks while nodes[3] is lagging at height 1:
	// height filtering MUST send 0 frames and MUST NOT mark vmH2 as sent!
	for i := 0; i < 5; i++ {
		c.nodes[0].GossipCurrentBFTVotes()
	}
	if got := c.nodes[0].GossipVotesSent(); got != 0 {
		t.Fatalf("must not send or mark height-2 vote for peer lagging at height 1: got GossipVotesSent=%d, want 0", got)
	}

	// Now lagging peer nodes[3] catches up by committing Block #1 -> broadcasts MsgNewRoundStep{Height: 2}!
	c.nodes[3].chainMu.Lock()
	if err := c.nodes[3].Chain.ApplyBlock(blk1); err != nil {
		c.nodes[3].chainMu.Unlock()
		t.Fatalf("nodes[3] ApplyBlock(1): %v", err)
	}
	c.nodes[3].chainMu.Unlock()
	c.nodes[3].markSeen(blk1.Hash())
	c.nodes[3].onBFTHeightCommitted(blk1)

	// nodes[0] must advance nodes[3]'s PeerRoundState to height 2 and deliver the previously missed vote!
	waitExamCond(t, 2*time.Second, func() bool {
		c.nodes[3].bftMu.Lock()
		defer c.nodes[3].bftMu.Unlock()
		got, ok := c.nodes[3].bft.prevotes[hrKey{Height: 2, Round: 0}][c.kps[0].Address]
		return ok && got.BlockHash == hashH2
	}, "lagging peer nodes[3] caught up to height 2 and received previously missed height-2 vote")

	if got := c.nodes[0].GossipVotesSent(); got != 1 {
		t.Fatalf("expected exactly 1 vote frame sent after nodes[3] caught up, got %d", got)
	}
	// Further gossip ticks must send 0 redundant duplicates now that nodes[3] has vmH2 at height 2.
	for i := 0; i < 5; i++ {
		c.nodes[0].GossipCurrentBFTVotes()
	}
	if got := c.nodes[0].GossipVotesSent(); got != 1 {
		t.Fatalf("expected 0 duplicate vote frames after catch-up delivery, got %d", got)
	}
}

// TestP1_3_PreVerifyDedupBeforeValidatorSetAndZeroDeepCopy verifies Round-7
// Architect P1 #3 performance and ordering invariants:
//  1. Pre-verify deduplication executes BEFORE fetching the validator set.
//  2. Non-duplicate votes and periodic gossip ticks at the same height reuse
//     the per-height immutable validator-set cache without deep-copying
//     Chain.Validators() on every vote or tick.
func TestP1_3_PreVerifyDedupBeforeValidatorSetAndZeroDeepCopy(t *testing.T) {
	c := newA5Cluster(t, "p1-3-zero-copy", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	node := c.nodes[0]
	genHash := node.Chain.GenesisHash()
	hashA := ncrypto.DomainHash("p1-3-zero-copy", []byte("blk-A"))

	// Seed height 1 with validator 0's vote -> exactly 1 validator-set cache fetch.
	v0, err := ledger.SignPrevote(c.kps[0], genHash, 1, 0, hashA)
	if err != nil {
		t.Fatal(err)
	}
	vm0 := BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: hashA, Vote: v0}
	if inv := node.processBFTVote(nil, MsgPrevote, vm0); inv {
		t.Fatalf("valid vote 0 flagged invalid")
	}
	if got := node.ValidatorSetFetches(); got != 1 {
		t.Fatalf("expected exactly 1 initial validator-set fetch, got %d", got)
	}

	// Send 50 duplicate votes (with corrupted signatures to prove pre-verify dedup
	// short-circuits BEFORE validator-set lookup and BEFORE VerifyBFTVote).
	for i := 0; i < 50; i++ {
		dup := vm0
		dup.Vote.Signature = append([]byte(nil), vm0.Vote.Signature...)
		dup.Vote.Signature[i%len(dup.Vote.Signature)] ^= 0xFF
		if inv := node.processBFTVote(nil, MsgPrevote, dup); inv {
			t.Fatalf("duplicate vote %d unexpectedly flagged invalid", i)
		}
	}
	if got := node.DedupedVotes(); got != 50 {
		t.Fatalf("expected 50 deduped votes, got %d", got)
	}
	if got := node.RejectedVotes(); got != 0 {
		t.Fatalf("expected 0 rejected votes on pre-verify dedup, got %d", got)
	}
	if got := node.ValidatorSetFetches(); got != 1 {
		t.Fatalf("dedup path must not fetch/clone ValidatorSet: got %d fetches, want 1", got)
	}

	// Feed remaining distinct validators' votes AND run 10 gossip ticks at height 1:
	// validator-set cache MUST stay at 1 fetch (zero deep-copy per vote / per tick).
	for i := 1; i < len(c.kps); i++ {
		vi, err := ledger.SignPrevote(c.kps[i], genHash, 1, 0, hashA)
		if err != nil {
			t.Fatal(err)
		}
		vmi := BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: hashA, Vote: vi}
		if inv := node.processBFTVote(nil, MsgPrevote, vmi); inv {
			t.Fatalf("valid vote %d flagged invalid", i)
		}
	}
	for i := 0; i < 10; i++ {
		node.GossipCurrentBFTVotes()
	}
	if got := node.ValidatorSetFetches(); got != 1 {
		t.Fatalf("distinct votes and gossip ticks at same height must not deep-copy ValidatorSet: got %d fetches, want 1", got)
	}

	// Commit Block #1 -> advancing to height 2 refreshes the cache ONCE on the first height-2 vote.
	blk1 := buildSignedBlockForHeight1(t, c, 1_800_000_001)
	node.chainMu.Lock()
	if err := node.Chain.ApplyBlock(blk1); err != nil {
		node.chainMu.Unlock()
		t.Fatalf("ApplyBlock(1): %v", err)
	}
	node.chainMu.Unlock()
	node.onBFTHeightCommitted(blk1)

	v0H2, err := ledger.SignPrevote(c.kps[0], genHash, 2, 0, hashA)
	if err != nil {
		t.Fatal(err)
	}
	if inv := node.processBFTVote(nil, MsgPrevote, BFTVoteMsg{
		Height: 2, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: hashA, Vote: v0H2,
	}); inv {
		t.Fatalf("valid height-2 vote flagged invalid")
	}
	if got := node.ValidatorSetFetches(); got != 2 {
		t.Fatalf("expected validator-set cache refresh once at height 2, got %d fetches, want 2", got)
	}
}

// TestP1_3_AdversarialInvalidAndRegressiveNewRoundStep verifies that:
//  1. A malicious peer cannot roll back its PeerRoundState via regressive
//     MsgNewRoundStep messages to force vote re-gossip amplification.
//  2. Out-of-range MsgNewRoundStep messages (Height==0, Round>MaxBFTRound,
//     Step>StepPrecommit) penalize and ban the offending peer.
func TestP1_3_AdversarialInvalidAndRegressiveNewRoundStep(t *testing.T) {
	c := newA5Cluster(t, "p1-3-adversarial-nrs", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	target := c.nodes[0]
	target.BanThreshold = 50 // 2 invalid MsgNewRoundStep * 25 = 50 -> ban

	conn, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial target: %v", err)
	}
	defer conn.Close()

	hello := HelloMsg{
		PeerID:          "adversarial-nrs-peer",
		NetworkID:       target.NetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		PolicyHash:      target.Chain.Policy().PolicyHash(),
		GenesisHash:     target.Chain.GenesisHash(),
		Height:          0,
	}
	if err := writeFrame(conn, MsgHello, hello); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return len(target.connectedPeers(nil)) == 1
	}, "adversarial peer completed handshake")

	// Advance PeerRoundState to (h=2, r=1, step=1).
	if err := writeFrame(conn, MsgNewRoundStep, NewRoundStepMsg{Height: 2, Round: 1, Step: uint8(StepPrevote)}); err != nil {
		t.Fatalf("send advance nrs: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		peers := target.connectedPeers(nil)
		return len(peers) == 1 && peers[0].peerRoundState() == (NewRoundStepMsg{Height: 2, Round: 1, Step: uint8(StepPrevote)})
	}, "PeerRoundState advanced to (2,1,1)")

	// Attempt regressive rollbacks (lower height, lower round, lower step) -> must be ignored!
	for _, stale := range []NewRoundStepMsg{
		{Height: 1, Round: 0, Step: 0},
		{Height: 2, Round: 0, Step: uint8(StepPrecommit)},
		{Height: 2, Round: 1, Step: uint8(StepPropose)},
	} {
		if err := writeFrame(conn, MsgNewRoundStep, stale); err != nil {
			t.Fatalf("send stale nrs %+v: %v", stale, err)
		}
	}
	// Send a valid forward step (2, 1, 2) as a FIFO barrier so we know all stale frames were processed.
	if err := writeFrame(conn, MsgNewRoundStep, NewRoundStepMsg{Height: 2, Round: 1, Step: uint8(StepPrecommit)}); err != nil {
		t.Fatalf("send barrier nrs: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		peers := target.connectedPeers(nil)
		return len(peers) == 1 && peers[0].peerRoundState() == (NewRoundStepMsg{Height: 2, Round: 1, Step: uint8(StepPrecommit)})
	}, "PeerRoundState ignored regressions and reached (2,1,2)")

	// Send 2 invalid out-of-range MsgNewRoundStep frames -> peer must be penalized and banned.
	if err := writeFrame(conn, MsgNewRoundStep, NewRoundStepMsg{Height: 0, Round: 0, Step: 0}); err != nil {
		t.Fatalf("send invalid height=0 nrs: %v", err)
	}
	if err := writeFrame(conn, MsgNewRoundStep, NewRoundStepMsg{Height: 2, Round: ledger.MaxBFTRound + 1, Step: 0}); err != nil {
		t.Fatalf("send invalid round nrs: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return target.BannedCount() >= 1 && target.PeerCount() == 0
	}, "peer sending invalid MsgNewRoundStep frames gets penalized and banned")
}
