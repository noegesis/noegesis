package p2p

import (
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// TestP0_3_DefaultMinPeerVersionRejectsV7Handshake verifies the hard pre-genesis
// Wire v9 cutover: DefaultMinPeerVersion == 9 unconditionally rejects legacy v8
// peers during the MsgHello handshake with no coexistence window.
func TestP0_3_DefaultMinPeerVersionRejectsV7Handshake(t *testing.T) {
	if DefaultMinPeerVersion != 9 {
		t.Fatalf("DefaultMinPeerVersion = %d, want 9", DefaultMinPeerVersion)
	}
	chainA := newUpgradeTestChain(t)
	chainB := newUpgradeTestChain(t)

	v9Node := NewPeerNode("v9-node", chainA)
	if err := v9Node.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start v9Node: %v", err)
	}
	defer v9Node.Close()

	legacyNode := NewPeerNode("legacy-v8", chainB)
	legacyNode.SetProtocolIdentity(DefaultNetworkID, 8, 1, "noegesis-node/0.8.0")
	if err := legacyNode.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start legacyNode: %v", err)
	}
	defer legacyNode.Close()

	if err := legacyNode.Connect(v9Node.Addr()); err != nil {
		t.Fatalf("connect: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v9Node.RejectedPeers() >= 1 && v9Node.PeerCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected v9 node to reject legacy v8 handshake: rejected=%d peers=%d",
		v9Node.RejectedPeers(), v9Node.PeerCount())
}

// TestP0_3_AutoEquivocationEvidenceOnConflictingVotes verifies that observing
// two conflicting votes for the same (height, round, voteType) from one validator
// automatically constructs a valid TxEquivocationEvidence, admits it to the
// local mempool, and gossips it to connected peers.
func TestP0_3_AutoEquivocationEvidenceOnConflictingVotes(t *testing.T) {
	c := newA5Cluster(t, "p0-3-equiv", ledger.DefaultTestnetSchedule(), 1_700_000_000, true, true)

	genesisHash := c.nodes[0].Chain.GenesisHash()
	offender := c.kps[0]
	hashA := ncrypto.DomainHash("equiv-test", []byte("block-A"))
	hashB := ncrypto.DomainHash("equiv-test", []byte("block-B"))

	voteA, err := ledger.SignPrevote(offender, genesisHash, 1, 0, hashA)
	if err != nil {
		t.Fatalf("SignPrevote A: %v", err)
	}
	voteB, err := ledger.SignPrevote(offender, genesisHash, 1, 0, hashB)
	if err != nil {
		t.Fatalf("SignPrevote B: %v", err)
	}

	// Deliver conflicting prevotes directly to honest validator c.nodes[1].
	c.nodes[1].processBFTVote(nil, MsgPrevote, BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: hashA, Vote: voteA,
	})
	c.nodes[1].processBFTVote(nil, MsgPrevote, BFTVoteMsg{
		Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: hashB, Vote: voteB,
	})

	if got := c.nodes[1].DetectedEquivocations(); got != 1 {
		t.Fatalf("nodes[1] DetectedEquivocations = %d, want 1", got)
	}

	// Verify valid EquivocationEvidence landed in nodes[1]'s independent EvidencePool
	// (NOT account mempool) AND was gossiped to peer nodes[2] via MsgEvidence!
	hasValidEvidence := func(n *PeerNode) bool {
		n.chainMu.RLock()
		defer n.chainMu.RUnlock()
		if n.Chain.MempoolCount() != 0 {
			return false // evidence MUST NOT enter the account-nonce mempool
		}
		for _, ev := range n.Chain.PendingEvidence() {
			if ev != nil &&
				ev.Height == 1 && ev.Round == 0 &&
				ev.VoteType == ledger.VoteTypePrevote &&
				ev.VoteA.ValidatorAddr == offender.Address &&
				ledger.VerifyEquivocationEvidence(ev) == nil {
				return true
			}
		}
		return false
	}

	if !hasValidEvidence(c.nodes[1]) {
		t.Fatalf("expected nodes[1] independent EvidencePool to contain valid EquivocationEvidence")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hasValidEvidence(c.nodes[2]) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected EquivocationEvidence to gossip to peer nodes[2] via MsgEvidence")
}

// TestP0_3_PeerStateSelectiveVoteGossipPreVerifyDedupAndBadSigPenalty verifies
// Round-5 Architect P0 #3 (CometBFT PeerState vote gossip, SPEC-003 §4.5.6):
//  1. Per-peer PeerState tracks known votes and transmits ONLY missing votes:
//     repeated GossipCurrentBFTVotes() sends zero redundant frames to peers
//     that already have the vote, while a late-connecting peer receives it once.
//  2. Pre-verify deduplication by (height, round, voteType, validator) skips
//     ML-DSA-65 verification for already-accepted votes (proven by mutating the
//     signature on a duplicate same-BlockHash vote: DedupedVotes increments and
//     RejectedVotes stays 0), whereas a conflicting BlockHash STILL runs
//     VerifyBFTVote (forged -> rejected & penalized).
//  3. Peers transmitting invalid-signature BFT votes over TCP are penalized and
//     banned upon reaching BanThreshold.
func TestP0_3_PeerStateSelectiveVoteGossipPreVerifyDedupAndBadSigPenalty(t *testing.T) {
	c := newA5Cluster(t, "p0-3-peerstate", ledger.DefaultTestnetSchedule(), 1_800_000_000, false, true)
	// Connect nodes[0] <-> nodes[1] only; keep nodes[2] disconnected initially.
	if err := c.nodes[0].Connect(c.nodes[1].Addr()); err != nil {
		t.Fatalf("connect 0->1: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return c.nodes[0].PeerCount() == 1 && c.nodes[1].PeerCount() == 1
	}, "nodes[0] and nodes[1] connected")

	genesisHash := c.nodes[0].Chain.GenesisHash()
	hashA := ncrypto.DomainHash("peerstate-test", []byte("blk-A"))
	hashB := ncrypto.DomainHash("peerstate-test", []byte("blk-B"))
	v0Vote, err := ledger.SignPrevote(c.kps[0], genesisHash, 1, 0, hashA)
	if err != nil {
		t.Fatal(err)
	}
	vm := BFTVoteMsg{
		Height:    1,
		Round:     0,
		VoteType:  ledger.VoteTypePrevote,
		BlockHash: hashA,
		Vote:      v0Vote,
	}

	// 1. Feed valid vote into nodes[0] -> broadcasts ONCE to nodes[1].
	if inv := c.nodes[0].processBFTVote(nil, MsgPrevote, vm); inv {
		t.Fatalf("valid vote unexpectedly flagged invalid")
	}
	waitExamCond(t, 2*time.Second, func() bool {
		c.nodes[1].bftMu.Lock()
		defer c.nodes[1].bftMu.Unlock()
		_, ok := c.nodes[1].bft.prevotes[hrKey{Height: 1, Round: 0}][c.kps[0].Address]
		return ok
	}, "nodes[1] received vote from nodes[0]")

	sentAfterInitial := c.nodes[0].GossipVotesSent()
	if sentAfterInitial != 1 {
		t.Fatalf("expected exactly 1 vote frame sent to nodes[1], got %d", sentAfterInitial)
	}

	// Repeated GossipCurrentBFTVotes() must send 0 duplicate frames to nodes[1]!
	for i := 0; i < 5; i++ {
		c.nodes[0].GossipCurrentBFTVotes()
	}
	if got := c.nodes[0].GossipVotesSent(); got != sentAfterInitial {
		t.Fatalf("PeerState leaked duplicate vote frames on repeat gossip: got %d, want %d", got, sentAfterInitial)
	}

	// Connecting nodes[2] (which lacks vm) -> GossipCurrentBFTVotes sends vm to nodes[2] ONCE
	// and sends 0 frames to nodes[1] (which already has vm in its PeerState).
	// Clear nodes[0]'s PEX table so nodes[2] does not auto-dial nodes[1] via PEX during this check.
	c.nodes[0].peersMu.Lock()
	c.nodes[0].knownAddrs = make(map[string]struct{})
	c.nodes[0].peersMu.Unlock()
	if err := c.nodes[0].Connect(c.nodes[2].Addr()); err != nil {
		t.Fatalf("connect 0->2: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return c.nodes[0].PeerCount() == 2 && c.nodes[2].PeerCount() == 1
	}, "nodes[2] connected to nodes[0]")
	c.nodes[0].GossipCurrentBFTVotes()
	waitExamCond(t, 2*time.Second, func() bool {
		c.nodes[2].bftMu.Lock()
		defer c.nodes[2].bftMu.Unlock()
		_, ok := c.nodes[2].bft.prevotes[hrKey{Height: 1, Round: 0}][c.kps[0].Address]
		return ok
	}, "late peer nodes[2] received missing vote via PeerState gossip")
	sentAfterPeer2 := c.nodes[0].GossipVotesSent()
	if sentAfterPeer2 != sentAfterInitial+1 {
		t.Fatalf("expected exactly +1 vote sent to late peer nodes[2], got %d (was %d)", sentAfterPeer2, sentAfterInitial)
	}
	c.nodes[0].GossipCurrentBFTVotes()
	if got := c.nodes[0].GossipVotesSent(); got != sentAfterPeer2 {
		t.Fatalf("repeat gossip after nodes[2] caught up must send 0 frames, got %d != %d", got, sentAfterPeer2)
	}

	// 2. Pre-verify deduplication: duplicate (h,r,type,validator) with SAME BlockHash
	//    skips VerifyBFTVote even if signature bytes are mutated!
	dupMutated := vm
	dupMutated.Vote.Signature = append([]byte(nil), vm.Vote.Signature...)
	dupMutated.Vote.Signature[0] ^= 0xFF
	if inv := c.nodes[0].processBFTVote(nil, MsgPrevote, dupMutated); inv {
		t.Fatalf("pre-verify dedup should ignore duplicate same-hash vote without re-verifying")
	}
	if c.nodes[0].DedupedVotes() < 1 || c.nodes[0].RejectedVotes() != 0 {
		t.Fatalf("expected DedupedVotes>=1 and RejectedVotes==0, got dedup=%d rejected=%d",
			c.nodes[0].DedupedVotes(), c.nodes[0].RejectedVotes())
	}

	// Differing BlockHash for same (h,r,type,validator) MUST still run VerifyBFTVote!
	forgedConflict := dupMutated
	forgedConflict.BlockHash = hashB
	if inv := c.nodes[0].processBFTVote(nil, MsgPrevote, forgedConflict); !inv {
		t.Fatalf("forged conflicting-BlockHash vote must run VerifyBFTVote and return invalid=true")
	}
	if c.nodes[0].RejectedVotes() != 1 {
		t.Fatalf("expected RejectedVotes==1 after forged conflicting vote, got %d", c.nodes[0].RejectedVotes())
	}

	// 3. Invalid vote signature over TCP penalizes and bans the sending peer!
	target := c.nodes[3]
	target.BanThreshold = 50 // 2 invalid votes * 25 points = 50 -> ban!
	conn, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial target: %v", err)
	}
	defer conn.Close()
	if err := completeClientHello(conn, "bad-vote-attacker"); err != nil {
		t.Fatalf("hello: %v", err)
	}
	for i := 0; i < 2; i++ {
		badVote := vm
		badVote.BlockHash = hashB
		badVote.Vote.Signature = append([]byte(nil), vm.Vote.Signature...)
		badVote.Vote.Signature[i] ^= 0xAA
		if err := writeFrame(conn, MsgPrevote, badVote); err != nil {
			t.Fatalf("write bad vote %d: %v", i, err)
		}
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return target.RejectedVotes() >= 2 && target.BannedCount() >= 1
	}, "peer sending forged BFT vote signatures gets penalized and banned")
}
