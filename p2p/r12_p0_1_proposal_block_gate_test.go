package p2p

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"
	"time"
	"unsafe"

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

// TestR13_P0_2_StatelessGateRunsCheapChecksBeforeVerifyTx verifies Round-13/14 P0 #2:
// validateBlockBodyStateless checks cheap count/size/SHA-256 commitments (TxCount,
// TxRoot, EvidenceHash, ExamRoot) BEFORE expensive ML-DSA-65 signature verifications,
// asserted at the real execution point via ncrypto.VerifyCallCount() == 0.
func TestR13_P0_2_StatelessGateRunsCheapChecksBeforeVerifyTx(t *testing.T) {
	cand, propKP, chain := auditR13B2BaseBlock(t)
	alice, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r13p02-cheap", []byte("alice")))
	bob, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r13p02-cheap", []byte("bob")))

	// 1. Multi-tx block with wrong TxRoot -> MUST fail with 0 ML-DSA verifies.
	const numTxs = 8
	txs := make([]*ledger.Tx, numTxs)
	for i := 0; i < numTxs; i++ {
		tx, err := ledger.NewTransferTx(alice, bob.Address, 1, ledger.DefaultMinMempoolFeeNoets, uint64(i))
		if err != nil {
			t.Fatal(err)
		}
		txs[i] = tx
	}
	blk := cand.Clone()
	blk.Txs = txs
	blk.Header.TxCount = numTxs
	blk.Header.TxRoot = ncrypto.DomainHash("wrong-tx-root", []byte{1})
	auditR13B2Resign(t, propKP, blk)

	before := ncrypto.VerifyCallCount()
	err := validateBlockBodyStateless(blk, nil, true)
	verifies := ncrypto.VerifyCallCount() - before
	if err == nil {
		t.Fatal("expected cheap TxRoot rejection on tampered multi-tx block")
	}
	if verifies != 0 {
		t.Fatalf("expected 0 ML-DSA verifies before cheap TxRoot rejection, got %d (err=%v)", verifies, err)
	}

	// Positive control: matching TxRoot executes real ML-DSA verifies (proposer + numTxs).
	blkValid := blk.Clone()
	blkValid.Header.TxRoot = ledger.ComputeTxRoot(blkValid.Txs)
	auditR13B2Resign(t, propKP, blkValid)
	beforeValid := ncrypto.VerifyCallCount()
	if verr := validateBlockBodyStateless(blkValid, nil, true); verr != nil {
		t.Fatalf("positive control valid multi-tx block rejected: %v", verr)
	}
	if got := ncrypto.VerifyCallCount() - beforeValid; got < numTxs+1 {
		t.Fatalf("positive control VerifyCallCount delta = %d, want >= %d", got, numTxs+1)
	}

	// 2. Corrupt evidence AND wrong EvidenceHash -> MUST fail with 0 ML-DSA verifies.
	ev := &ledger.EquivocationEvidence{
		Height:         1,
		GenesisHash:    chain.GenesisHash(),
		VoteType:       ledger.VoteTypePrevote,
		OffenderPubKey: alice.PublicKeyBytes(),
	}
	blk2 := cand.Clone()
	blk2.Evidence = []*ledger.EquivocationEvidence{ev}
	blk2.Header.EvidenceHash = ncrypto.DomainHash("wrong-ev-root", []byte{2})
	auditR13B2Resign(t, propKP, blk2)
	beforeEv := ncrypto.VerifyCallCount()
	errEv := validateBlockBodyStateless(blk2, nil, true)
	verifiesEv := ncrypto.VerifyCallCount() - beforeEv
	if errEv == nil {
		t.Fatal("expected cheap EvidenceHash rejection")
	}
	if verifiesEv != 0 {
		t.Fatalf("expected 0 ML-DSA verifies before cheap EvidenceHash rejection, got %d (err=%v)", verifiesEv, errEv)
	}
}

// TestR13_P0_2_SyncPathQCVerifiedExecutionFailureFatalsWithoutPenalizingHonestPeer
// verifies Round-13 P0 #2 on the MsgBlock sync path:
//   - Case A (bad QC): rejected as peer fault (+50 penalty), NO fatal stop.
//   - Case B (valid stateless body + valid +2/3 QC + valid PrevHash/Height,
//     but local StateRoot execution divergence): triggers unified
//     ErrFatalConsensusStop / LockOutFatal with ZERO penalty to the honest peer.
func TestR13_P0_2_SyncPathQCVerifiedExecutionFailureFatalsWithoutPenalizingHonestPeer(t *testing.T) {
	const t0 int64 = 1796960000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r13-syncfatal-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		bals[kps[i].Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}

	newNode := func(id string) *PeerNode {
		ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		pn := NewPeerNode(id, ch)
		pn.DisableAutoTimers = true
		pn.DisablePBTSClock = true
		if err := pn.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pn.Close() })
		return pn
	}

	sender := newNode("r13-sync-sender")
	victim := newNode("r13-sync-victim")
	if err := victim.Connect(sender.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		return victim.PeerCount() == 1 && sender.PeerCount() == 1
	}, "victim connected to sender")

	prop, err := vs.ProposerForRound(1, 0, sender.Chain.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop.Address {
			propKP = kp
			break
		}
	}

	// Build a valid height-1 candidate block, then alter ONLY StateRoot and
	// re-sign BOTH the proposer signature AND a valid +2/3 QC over the block
	// (simulating local execution divergence against a +2/3 QC-committed block).
	cand, err := sender.Chain.BuildCandidateBlockForRoundWithExam(propKP, 0, t0+10, nil)
	if err != nil {
		t.Fatal(err)
	}
	divBlk := cand.Clone()
	divBlk.Header.StateRoot[0] ^= 0x55
	auditR13B2Resign(t, propKP, divBlk)

	// Case A: deliver divBlk with an INVALID (empty/insufficient) QC -> peer fault (+50), NO fatal.
	badQCBlk := divBlk.Clone()
	badQCBlk.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: badQCBlk.Hash()}
	wbBadQC, err := toWireBlock(badQCBlk)
	if err != nil {
		t.Fatal(err)
	}
	_ = sender.connectedPeers(nil)[0].send(MsgBlock, wbBadQC)
	waitExamCond(t, 3*time.Second, func() bool {
		pcs := victim.connectedPeers(nil)
		if len(pcs) != 1 {
			return false
		}
		victim.peersMu.RLock()
		sc := pcs[0].score
		victim.peersMu.RUnlock()
		return sc >= 50
	}, "bad-QC block penalized sender by 50")
	if victim.FatalError() != nil || victim.IsBFTHalted() {
		t.Fatalf("bad-QC block must NOT fatal victim: ferr=%v halted=%v", victim.FatalError(), victim.IsBFTHalted())
	}

	// Reset sender's score on victim to 0 before Case B so we can assert 0 penalty on fatal.
	victim.peersMu.Lock()
	for pc := range victim.peers {
		pc.score = 0
	}
	victim.peersMu.Unlock()

	// Case B: attach a VALID +2/3 QC over divBlk and deliver via MsgBlock sync.
	// Must trigger unified ErrFatalConsensusStop + halted with ZERO peer penalty!
	genHash := sender.Chain.GenesisHash()
	votes := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, divBlk.Hash())
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	divBlk.QC = &ledger.QuorumCertificate{
		Height:    1,
		Round:     0,
		BlockHash: divBlk.Hash(),
		Votes:     votes,
	}
	wbGoodQC, err := toWireBlock(divBlk)
	if err != nil {
		t.Fatal(err)
	}
	_ = sender.connectedPeers(nil)[0].send(MsgBlock, wbGoodQC)

	waitExamCond(t, 3*time.Second, func() bool {
		return victim.IsBFTHalted() && victim.FatalError() != nil
	}, "QC-verified sync execution divergence triggered fatal stop")

	if !errors.Is(victim.FatalError(), ErrFatalConsensusStop) || !errors.Is(victim.FatalError(), ErrFatalConsensusCommit) {
		t.Fatalf("victim FatalError = %v, want ErrFatalConsensusStop + ErrFatalConsensusCommit", victim.FatalError())
	}
	// Verify honest sender was NOT penalized (score == 0, not banned).
	victim.peersMu.RLock()
	bannedCount := len(victim.bannedIPs)
	var senderScore int
	for pc := range victim.peers {
		senderScore = pc.score
	}
	victim.peersMu.RUnlock()
	if bannedCount != 0 || senderScore != 0 {
		t.Fatalf("honest sender penalized on local execution divergence: score=%d banned=%d, want 0/0", senderScore, bannedCount)
	}
}

// TestR14_P0_2_SyncPathQCVerifiedPeerClassSentinelStillFatals verifies Round-14/15 P0 #1:
// once Stage 1 (Height/PrevHash + >2/3 QC) and Stage 2 (validateBlockBodyStateless)
// pass on the MsgBlock sync path, ANY Stage 3 PrepareBlock execution failure — even
// one wrapping an overloaded "peer-class" sentinel such as ledger.ErrInvalidBlock
// (specifically ledger/chain.go:1303 "header epoch != active epoch" caused by local
// state divergence) — MUST trigger LockOutFatal with zero peer penalty, matching
// commitWithQC identically. Re-introducing the deleted isSyncPeerFaultError sentinel
// classifier turns this test RED (penalizing sender +50 instead of fataling).
func TestR14_P0_2_SyncPathQCVerifiedPeerClassSentinelStillFatals(t *testing.T) {
	const t0 int64 = 1796960000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r14-syncinv-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		bals[kps[i].Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	newNode := func(id string) *PeerNode {
		ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		pn := NewPeerNode(id, ch)
		pn.DisableAutoTimers = true
		pn.DisablePBTSClock = true
		if err := pn.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pn.Close() })
		return pn
	}
	sender := newNode("r14-inv-sender")
	victim := newNode("r14-inv-victim")
	if err := victim.Connect(sender.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return victim.PeerCount() == 1 && sender.PeerCount() == 1 }, "connected")

	// Simulate local state divergence on victim: corrupt victim.Chain's local
	// activeEpoch to epoch 2 while still at height 0 (sender remains honest at
	// epoch 1). The honest QC-sealed height-1 block (Epoch=1) passes Stage 1
	// (Height/PrevHash + >2/3 QC) and Stage 2 (validateBlockBodyStateless),
	// then fails Stage 3 PrepareBlock at ledger/chain.go:1303 wrapping
	// ledger.ErrInvalidBlock ("header epoch 1 != active epoch 2").
	divergedEp, err := protocol.NewEpochEngine(2, policy, protocol.NewLedger(), testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	cv := reflect.ValueOf(victim.Chain)
	epField, ok := cv.Elem().Type().FieldByName("activeEpoch")
	if !ok {
		t.Fatal("ledger.Chain missing expected field activeEpoch")
	}
	slot := reflect.NewAt(epField.Type, unsafe.Add(cv.UnsafePointer(), epField.Offset)).Elem()
	slot.Set(reflect.ValueOf(divergedEp))

	prop, err := vs.ProposerForRound(1, 0, sender.Chain.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop.Address {
			propKP = kp
		}
	}
	cand, err := sender.Chain.BuildCandidateBlockForRoundWithExam(propKP, 0, t0+10, nil)
	if err != nil {
		t.Fatal(err)
	}
	blk := cand.Clone()
	if gerr := validateBlockBodyStateless(blk, &sched, false); gerr != nil {
		t.Fatalf("precondition: honest block must pass stateless gate: %v", gerr)
	}
	genHash := sender.Chain.GenesisHash()
	votes := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, blk.Hash())
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	blk.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: blk.Hash(), Votes: votes}
	if _, perr := victim.Chain.PrepareBlock(blk); !errors.Is(perr, ledger.ErrInvalidBlock) {
		t.Fatalf("precondition: expected PrepareBlock to wrap ErrInvalidBlock (header epoch != active epoch), got %v", perr)
	}

	wb, err := toWireBlock(blk)
	if err != nil {
		t.Fatal(err)
	}
	_ = sender.connectedPeers(nil)[0].send(MsgBlock, wb)
	waitExamCond(t, 3*time.Second, func() bool {
		return victim.IsBFTHalted() && victim.FatalError() != nil
	}, "post-QC ErrInvalidBlock execution failure triggered LockOutFatal")

	if !errors.Is(victim.FatalError(), ErrFatalConsensusStop) {
		t.Fatalf("victim FatalError = %v, want ErrFatalConsensusStop", victim.FatalError())
	}
	victim.peersMu.RLock()
	var score int
	for pc := range victim.peers {
		score = pc.score
	}
	banned := len(victim.bannedIPs)
	victim.peersMu.RUnlock()
	if score != 0 || banned != 0 {
		t.Fatalf("honest sender penalized on post-QC ErrInvalidBlock: score=%d banned=%d, want 0/0", score, banned)
	}
}
