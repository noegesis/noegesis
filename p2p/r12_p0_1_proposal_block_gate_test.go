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

// TestR12_P0_1_ProposalEntryGatePenalizesRelayAndAllowsHonestCopy verifies
// Round-11/12 P0 #1 over live TCP: when a malicious relay delivers a proposal
// with a tampered block body (Tx appended, ProposerSig flipped, etc.), the
// shared stateless gate rejects it, penalizes the sender (+50, banning on
// repeat), does NOT occupy the (h,r) dedup slot or trigger fatal stop, and
// allows a subsequent honest copy from an honest peer to be accepted and
// prevoted normally.
func TestR12_P0_1_ProposalEntryGatePenalizesRelayAndAllowsHonestCopy(t *testing.T) {
	kps, vs, chain := buildR8WALTestChain(t)
	honest, cand, propKP := auditR11BHonestProposal(t, kps, vs, chain)

	var victimKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address != propKP.Address {
			victimKP = kp
			break
		}
	}

	victim := NewPeerNode("r12-p0-1-victim", chain)
	victim.DisablePBTSClock = true
	victim.DisableAutoTimers = true
	victim.SetValidatorKey(victimKP)
	if err := victim.InitSignStatePath(filepath.Join(t.TempDir(), "victim.json"), 0); err != nil {
		t.Fatal(err)
	}
	if err := victim.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = victim.Close() })

	// Connect malicious relay peer and honest peer over live TCP.
	_, _, chBad := buildR8WALTestChain(t)
	badRelay := NewPeerNode("r12-p0-1-bad-relay", chBad)
	badRelay.DisableAutoTimers = true
	if err := badRelay.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = badRelay.Close() })

	_, _, chGood := buildR8WALTestChain(t)
	goodRelay := NewPeerNode("r12-p0-1-good-relay", chGood)
	goodRelay.DisableAutoTimers = true
	if err := goodRelay.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = goodRelay.Close() })

	peerConnTo := func(from *PeerNode, targetID string) *peerConn {
		for _, pc := range from.connectedPeers(nil) {
			if pc.remoteID == targetID {
				return pc
			}
		}
		return nil
	}

	if err := badRelay.Connect(victim.Addr()); err != nil {
		t.Fatal(err)
	}
	if err := goodRelay.Connect(victim.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		return victim.PeerCount() == 2 && peerConnTo(badRelay, victim.ID) != nil && peerConnTo(goodRelay, victim.ID) != nil
	}, "both relays connected to victim")

	// Send mutated proposal from badRelay twice: each must fail stateless gate
	// (+50 penalty -> 100 >= DefaultBanThreshold -> disconnected/banned) without
	// occupying proposalsByHR[(1,0)] or triggering fatal.
	mut := auditR11BCloneWire(t, honest)
	tx, err := ledger.NewTransferTx(kps[1], kps[2].Address, 1, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	wtx, err := toWireTx(tx)
	if err != nil {
		t.Fatal(err)
	}
	mut.Block.Txs = append(mut.Block.Txs, *wtx)

	badConn := peerConnTo(badRelay, victim.ID)
	if err := badConn.send(MsgProposal, *mut); err != nil {
		t.Fatal(err)
	}
	// Second tampered proposal pushes badRelay over BanThreshold (50+50=100).
	mut2 := auditR11BCloneWire(t, honest)
	mut2.Block.ProposerSig[3] ^= 0x80
	_ = badConn.send(MsgProposal, *mut2)

	waitExamCond(t, 3*time.Second, func() bool {
		return victim.PeerCount() == 1
	}, "bad relay penalized and disconnected after tampered proposals")

	victim.bftMu.Lock()
	spBefore := victim.bft.proposalsByHR[hrKey{Height: 1, Round: 0}]
	_, hasBlockBefore := victim.bft.blocksByHash[cand.Hash()]
	victim.bftMu.Unlock()
	if spBefore != nil || hasBlockBefore {
		t.Fatalf("tampered proposal poisoned (1,0) slot: sp=%v hasBlock=%v", spBefore, hasBlockBefore)
	}
	if victim.FatalError() != nil {
		t.Fatalf("tampered proposal must not fatal honest node: %v", victim.FatalError())
	}

	// Now goodRelay sends the honest proposal; victim must accept, store, and prevote it.
	goodConn := peerConnTo(goodRelay, victim.ID)
	if err := goodConn.send(MsgProposal, *honest); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		victim.bftMu.Lock()
		defer victim.bftMu.Unlock()
		pv, ok := victim.bft.prevotes[hrKey{Height: 1, Round: 0}][victimKP.Address]
		return ok && pv.BlockHash == cand.Hash()
	}, "victim accepted honest proposal and prevoted honest block after rejecting tampered relay copies")
}

// TestR12_P0_1_PendingQuorumRotatesFromTamperingPeerToHonestPeer verifies
// Round-11/12 P0 #1 + #2 end-to-end: when a node holds pendingQuorumQC for
// height 1 and peer A serves a header-matching/TxRoot-mismatching body, the
// victim rejects it, penalizes peer A, does NOT fatal, rotates to honest peer B,
// fetches the honest body, and commits height 1.
func TestR12_P0_1_PendingQuorumRotatesFromTamperingPeerToHonestPeer(t *testing.T) {
	const t0 int64 = 1796940000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r12-p0-1-rot-v%d", i))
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
	victim := mk("victim")
	badPeer := mk("bad-peer")
	goodPeer := mk("good-peer")

	prop, err := vs.ProposerForRound(1, 0, goodPeer.Chain.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop.Address {
			propKP = kp
		}
	}
	goodPeer.SetValidatorKey(propKP)
	if err := goodPeer.InitSignStatePath(filepath.Join(t.TempDir(), "good.json"), 0); err != nil {
		t.Fatal(err)
	}
	for _, n := range []*PeerNode{victim, badPeer, goodPeer} {
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		nn := n
		t.Cleanup(func() { _ = nn.Close() })
	}

	cand, err := goodPeer.Chain.BuildCandidateBlockForRoundWithExam(propKP, 0, t0+10, nil)
	if err != nil {
		t.Fatal(err)
	}
	pm, err := goodPeer.BuildSignedProposalMsg(0, -1, cand, nil)
	if err != nil {
		t.Fatal(err)
	}
	candHash := cand.Hash()

	// Cache honest proposal on goodPeer so MsgGetBlocks(1) serves it.
	goodPeer.bftMu.Lock()
	goodPeer.resetHeightLocked(1)
	goodPeer.bft.blocksByHash[candHash] = cand
	goodPeer.bft.proposalsByHR[hrKey{Height: 1, Round: 0}] = &storedProposal{
		Msg: pm, Block: cand, BlockHash: candHash, Valid: true, Timely: true,
	}
	goodPeer.bftMu.Unlock()

	peerConnTo := func(from *PeerNode, targetID string) *peerConn {
		for _, pc := range from.connectedPeers(nil) {
			if pc.remoteID == targetID {
				return pc
			}
		}
		return nil
	}

	if err := victim.Connect(badPeer.Addr()); err != nil {
		t.Fatal(err)
	}
	if err := victim.Connect(goodPeer.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		return victim.PeerCount() == 2 && peerConnTo(badPeer, victim.ID) != nil && peerConnTo(goodPeer, victim.ID) != nil
	}, "victim connected to badPeer and goodPeer")

	// Deliver +2/3 precommit quorum for candHash to victim.
	gen := victim.Chain.GenesisHash()
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], gen, 1, 0, ledger.VoteTypeCommit, candHash)
		if err != nil {
			t.Fatal(err)
		}
		victim.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: candHash, Vote: cv})
	}

	// Race a tampered body from badPeer ahead of honest fetch.
	badBlk := cand.Clone()
	tx, err := ledger.NewTransferTx(kps[1], kps[2].Address, 1, ledger.DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	badBlk.Txs = append(badBlk.Txs, tx)
	wbBad, err := toWireBlock(badBlk)
	if err != nil {
		t.Fatal(err)
	}
	_ = peerConnTo(badPeer, victim.ID).send(MsgBlock, wbBad)

	// Victim must reject badPeer's tampered body, NOT fatal, rotate to goodPeer,
	// fetch the honest body, and commit height 1.
	waitExamCond(t, 4*time.Second, func() bool {
		return victim.Height() == 1
	}, "victim rotated from badPeer to goodPeer and committed honest block #1")

	if victim.FatalError() != nil {
		t.Fatalf("unexpected fatal error after badPeer tampering: %v", victim.FatalError())
	}
	victim.chainMu.RLock()
	got, ok := victim.Chain.BlockAt(1)
	victim.chainMu.RUnlock()
	if !ok || got.Hash() != candHash {
		t.Fatalf("committed wrong block: ok=%v hash=%v want=%s", ok, got, candHash.Short())
	}
}
