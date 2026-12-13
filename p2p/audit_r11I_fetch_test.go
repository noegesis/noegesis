package p2p

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type r11IEnv struct {
	kps    []*ncrypto.KeyPair
	vs     *ledger.ValidatorSet
	victim *PeerNode
	mal    *PeerNode
	cand   *ledger.Block
	pm     *ProposalMsg
	gen    ncrypto.Hash
}

// newR11IEnv: victim (non-validator follower) + mal peer connected over TCP.
// victim has observed a valid +2/3 precommit quorum for cand at h=1 but never
// received the body, so it holds pendingQuorumQC.
func newR11IEnv(t *testing.T, tag string, withQuorum bool) *r11IEnv {
	t.Helper()
	const t0 int64 = 1796930000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("%s-v%d", tag, i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		bals[kps[i].Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	clockFn := func() time.Time { return time.Unix(t0+10, 0) }
	mk := func(id string) *PeerNode {
		ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		pn := NewPeerNode(id, ch)
		pn.NowFunc = clockFn
		pn.DisableAutoTimers = true
		return pn
	}
	victim := mk(tag + "-victim")
	mal := mk(tag + "-mal")
	prop, err := vs.ProposerForRound(1, 0, mal.Chain.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop.Address {
			propKP = kp
		}
	}
	mal.SetValidatorKey(propKP)
	if err := mal.InitSignStatePath(filepath.Join(t.TempDir(), "mal.json"), 0); err != nil {
		t.Fatal(err)
	}
	for _, n := range []*PeerNode{victim, mal} {
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		nn := n
		t.Cleanup(func() { _ = nn.Close() })
	}
	cand, err := mal.Chain.BuildCandidateBlockForRoundWithExam(propKP, 0, t0+10, nil)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := mal.BuildSignedProposalMsg(0, -1, cand, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := victim.Connect(mal.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return victim.PeerCount() == 1 && mal.PeerCount() == 1 }, "connected")
	gen := victim.Chain.GenesisHash()
	if withQuorum {
		for i := 0; i < 3; i++ {
			cv, err := ledger.SignBFTVote(kps[i], gen, 1, 0, ledger.VoteTypeCommit, cand.Hash())
			if err != nil {
				t.Fatal(err)
			}
			victim.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: cand.Hash(), Vote: cv})
		}
		if victim.pendingQuorumQCFor(1, cand.Hash()) == nil {
			t.Fatal("precondition: victim has no pendingQuorumQC")
		}
	}
	return &r11IEnv{kps: kps, vs: vs, victim: victim, mal: mal, cand: cand, pm: pm, gen: gen}
}

// tampered returns a block whose HEADER (hence Hash()) equals cand but whose
// body carries an extra tx not committed by Header.TxRoot.
func (e *r11IEnv) tampered(t *testing.T) *ledger.Block {
	t.Helper()
	bad := e.cand.Clone()
	tx, err := ledger.NewTransferTx(e.kps[1], e.kps[2].Address, 1, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	bad.Txs = append(bad.Txs, tx)
	if bad.Hash() != e.cand.Hash() {
		t.Fatal("precondition: header hash changed")
	}
	if ledger.ComputeTxRoot(bad.Txs) == bad.Header.TxRoot {
		t.Fatal("precondition: TxRoot still matches")
	}
	return bad
}

// Vector 1: any peer serves a body that matches the quorum hash (header) but not
// the header's TxRoot. Correct (S3 / CometBFT): commitment mismatch => reject
// body, penalize the peer, keep waiting / fetch from another peer. Never fatal.
func TestAuditR11I_TamperedBodyViaMsgBlockFatalsHonestVictim(t *testing.T) {
	e := newR11IEnv(t, "r11i-blk", true)
	wb, err := toWireBlock(e.tampered(t))
	if err != nil {
		t.Fatal(err)
	}
	pc := e.mal.connectedPeers(nil)[0]
	if err := pc.send(MsgBlock, wb); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	if ferr := e.victim.FatalError(); ferr != nil {
		t.Fatalf("ATTACK: a single peer serving a header-matching/TxRoot-mismatching body made an honest node fatal-exit: %v", ferr)
	}
}

// Vector 2: same via MsgProposal. ProposerSig only covers the block hash, so a
// relaying peer can swap the body; processProposalMsg stores it into
// blocksByHash because matchesPending bypasses the `valid` check.
func TestAuditR11I_TamperedBodyViaProposalFatalsHonestVictim(t *testing.T) {
	e := newR11IEnv(t, "r11i-prop", true)
	wb, err := toWireBlock(e.tampered(t))
	if err != nil {
		t.Fatal(err)
	}
	fake := *e.pm
	fake.Block = wb
	pc := e.mal.connectedPeers(nil)[0]
	if err := pc.send(MsgProposal, fake); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	if ferr := e.victim.FatalError(); ferr != nil {
		t.Fatalf("ATTACK: relayed proposal with swapped body made an honest node fatal-exit: %v", ferr)
	}
}

// Fetch is not rate limited on the requester side: every new vote while a quorum
// is pending re-broadcasts MsgGetBlocks to ALL peers; honest servers rate-limit
// GetBlocks (burst 8, 4/s) and penalize 20 per excess request => the honest
// requester gets itself banned by honest peers. Votes here are from a single
// validator over distinct rounds (all validly signed).
func TestAuditR11I_PendingQuorumFetchStormGetsRequesterBanned(t *testing.T) {
	e := newR11IEnv(t, "r11i-storm", true)
	// mal plays an honest server that simply does not have the body yet
	// (bft.height != 1 so cachedProposalsForHeight returns nothing).
	sent := 0
	for r := uint32(1); r <= 30; r++ {
		cv, err := ledger.SignBFTVote(e.kps[3], e.gen, 1, r, ledger.VoteTypePrevote, ncrypto.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		e.victim.processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, Round: r, VoteType: ledger.VoteTypePrevote, BlockHash: ncrypto.Hash{}, Vote: cv})
		sent++
	}
	time.Sleep(700 * time.Millisecond)
	t.Logf("votes=%d victimPeers=%d malPeers=%d", sent, e.victim.PeerCount(), e.mal.PeerCount())
	if e.mal.PeerCount() == 0 || e.victim.PeerCount() == 0 {
		t.Fatalf("honest requester with pending quorum was disconnected/banned by its own GetBlocks storm (victimPeers=%d malPeers=%d)", e.victim.PeerCount(), e.mal.PeerCount())
	}
}

// halted must gate every APPLYING path; the plain MsgBlock sync path
// (peer.go ApplyBlock) has no halted / FatalError check.
func TestAuditR11I_HaltedNodeStillAppliesSyncedBlock(t *testing.T) {
	e := newR11IEnv(t, "r11i-halt", false)
	votes := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(e.kps[i], e.gen, 1, 0, ledger.VoteTypeCommit, e.cand.Hash())
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	blk := e.cand.Clone()
	blk.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: e.cand.Hash(), Votes: votes}
	// sanity: block is applicable on a fresh chain
	e.victim.TriggerFatalConsensusStop(fmt.Errorf("audit: injected fatal"))
	if !e.victim.IsBFTHalted() {
		t.Fatal("precondition: not halted")
	}
	wb, err := toWireBlock(blk)
	if err != nil {
		t.Fatal(err)
	}
	pcs := e.mal.connectedPeers(nil)
	if len(pcs) == 0 {
		t.Skip("connection closed on halt (no apply path reachable)")
	}
	_ = pcs[0].send(MsgBlock, wb)
	time.Sleep(700 * time.Millisecond)
	e.victim.chainMu.RLock()
	h := e.victim.Chain.Height()
	e.victim.chainMu.RUnlock()
	if h != 0 {
		t.Fatalf("halted node applied a block via MsgBlock sync path: height=%d", h)
	}
}

// Control: identical vote stream WITHOUT a pending quorum keeps the link up,
// proving the ban above is caused by requestPendingQuorumBlockIfNeeded.
func TestAuditR11I_StormControlNoPendingQuorum(t *testing.T) {
	e := newR11IEnv(t, "r11i-storm-ctl", false)
	for r := uint32(1); r <= 30; r++ {
		cv, err := ledger.SignBFTVote(e.kps[3], e.gen, 1, r, ledger.VoteTypePrevote, ncrypto.Hash{})
		if err != nil {
			t.Fatal(err)
		}
		e.victim.processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, Round: r, VoteType: ledger.VoteTypePrevote, BlockHash: ncrypto.Hash{}, Vote: cv})
	}
	time.Sleep(700 * time.Millisecond)
	if e.mal.PeerCount() == 0 || e.victim.PeerCount() == 0 {
		t.Fatalf("control disconnected too (victimPeers=%d malPeers=%d)", e.victim.PeerCount(), e.mal.PeerCount())
	}
}

// Honest-only: no byzantine votes at all. Body unavailable (e.g. proposer went
// offline after the precommits). The 200ms vote-gossip loop alone re-sends
// MsgGetBlocks to every peer each tick (5/s > honest server refill 4/s).
func TestAuditR11I_PendingQuorumGossipLoopAloneGetsRequesterBanned(t *testing.T) {
	t.Parallel()
	e := newR11IEnv(t, "r11i-loop", true)
	deadline := time.Now().Add(15 * time.Second)
	start := time.Now()
	for time.Now().Before(deadline) {
		if e.mal.PeerCount() == 0 || e.victim.PeerCount() == 0 {
			t.Fatalf("honest requester banned by honest server after %.1fs of pending-quorum fetch retries (no byzantine input)", time.Since(start).Seconds())
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("still connected after 15s (>10.9s buggy ban threshold)")
}
