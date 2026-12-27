package p2p

import (
	"errors"
	"fmt"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// Item 2 (gate ordering), measured at the real execution point
// (crypto.VerifyCallCount counts every ML-DSA-65 Verify).
func TestAuditR14B2_TamperedTxRootZeroSignatureVerifies(t *testing.T) {
	cand, propKP, _ := auditR13B2BaseBlock(t)
	mk := func(n int) *ledger.Block {
		alice, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r14b2-cheap", []byte("alice")))
		bob, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r14b2-cheap", []byte("bob")))
		txs := make([]*ledger.Tx, n)
		for i := range txs {
			tx, err := ledger.NewTransferTx(alice, bob.Address, 1, ledger.DefaultMinMempoolFeeNoets, uint64(i))
			if err != nil {
				t.Fatal(err)
			}
			txs[i] = tx
		}
		blk := cand.Clone()
		blk.Txs = txs
		blk.Header.TxCount = uint32(n)
		blk.Header.TxRoot = ncrypto.DomainHash("r14b2-wrong-root", []byte{1})
		auditR13B2Resign(t, propKP, blk)
		return blk
	}
	for _, n := range []int{ledger.MaxBlockTxs, 1550} {
		blk := mk(n)
		var bytes uint64
		for _, tx := range blk.Txs {
			bytes += ledger.EstimateTxBytesV10(tx)
		}
		before := ncrypto.VerifyCallCount()
		t0 := time.Now()
		err := validateBlockBodyStateless(blk, nil, true)
		el := time.Since(t0)
		got := ncrypto.VerifyCallCount() - before
		t.Logf("n=%d txBytes=%d gate err=%v verifies=%d elapsed=%v", n, bytes, err, got, el)
		if err == nil {
			t.Fatalf("n=%d tampered TxRoot accepted", n)
		}
		if got != 0 {
			t.Errorf("n=%d: %d ML-DSA verifies executed before cheap rejection", n, got)
		}
	}
	// Sanity: a correct-root block does verify every tx (counter is live).
	blk := mk(4)
	blk.Header.TxRoot = ledger.ComputeTxRoot(blk.Txs)
	auditR13B2Resign(t, propKP, blk)
	before := ncrypto.VerifyCallCount()
	err := validateBlockBodyStateless(blk, nil, true)
	t.Logf("valid-root n=4 err=%v verifies=%d", err, ncrypto.VerifyCallCount()-before)
}

// Item 1 (classification): a QC-verified, gate-passing block whose execution fails
// in applyEvidence with ErrUnknownValidator. Per r13 prompt ("QC 已验证后执行失败 ⇒ fatal")
// this is the same class as the StateRoot case in
// TestR13_P0_2_SyncPathQCVerifiedExecutionFailureFatalsWithoutPenalizingHonestPeer,
// but isSyncPeerFaultError matches the overloaded ErrUnknownValidator sentinel
// anywhere in the wrap chain and penalizes the sender instead. The same block via
// commitWithQC (fetch-by-hash / proposal path) is fatal => paths disagree.
func TestAuditR14B2_QCVerifiedEvidenceFailureMisclassifiedAsPeerFault(t *testing.T) {
	const t0 int64 = 1796960000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r14b2-ev-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		bals[kps[i].Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	newNode := func(id string, start bool) *PeerNode {
		ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		pn := NewPeerNode(id, ch)
		pn.DisableAutoTimers = true
		pn.DisablePBTSClock = true
		if start {
			if err := pn.Start("127.0.0.1:0"); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { _ = pn.Close() })
		return pn
	}
	sender := newNode("r14b2-ev-sender", true)
	victim := newNode("r14b2-ev-victim", true)
	other := newNode("r14b2-ev-commitwithqc", false)
	if err := victim.Connect(sender.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return victim.PeerCount() == 1 && sender.PeerCount() == 1 }, "connected")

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
	genHash := sender.Chain.GenesisHash()
	outsider := p2pSecKey(t, "r14b2-ev-outsider")
	hA := ncrypto.DomainHash("r14b2-ev", []byte("A"))
	hB := ncrypto.DomainHash("r14b2-ev", []byte("B"))
	vA, _ := ledger.SignPrevote(outsider, genHash, 1, 0, hA)
	vB, _ := ledger.SignPrevote(outsider, genHash, 1, 0, hB)
	ev := &ledger.EquivocationEvidence{GenesisHash: genHash, Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote,
		BlockHashA: hA, BlockHashB: hB, OffenderPubKey: outsider.PublicKeyBytes(), VoteA: vA, VoteB: vB}
	blk := cand.Clone()
	blk.Evidence = []*ledger.EquivocationEvidence{ev}
	blk.Header.EvidenceHash = ledger.ComputeEvidenceRoot(blk.Evidence)
	auditR13B2Resign(t, propKP, blk)
	if gerr := validateBlockBodyStateless(blk, &sched, false); gerr != nil {
		t.Fatalf("block must pass stateless gate: %v", gerr)
	}
	votes := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, blk.Hash())
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	blk.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: blk.Hash(), Votes: votes}
	if qerr := ledger.VerifyQuorumCertificate(vs, genHash, blk.Header, blk.QC); qerr != nil {
		t.Fatalf("QC must verify: %v", qerr)
	}
	_, perr := victim.Chain.PrepareBlock(blk)
	t.Logf("PrepareBlock err=%v", perr)

	// commitWithQC path on a separate node.
	_, cerr := other.commitWithQC(blk.Clone(), blk.QC.Clone())
	t.Logf("commitWithQC path: err=%v fatal=%v", cerr, other.FatalError() != nil)

	wb, err := toWireBlock(blk)
	if err != nil {
		t.Fatal(err)
	}
	_ = sender.connectedPeers(nil)[0].send(MsgBlock, wb)
	deadline := time.Now().Add(3 * time.Second)
	var score int
	for time.Now().Before(deadline) {
		if victim.FatalError() != nil {
			break
		}
		pcs := victim.connectedPeers(nil)
		if len(pcs) == 1 {
			victim.peersMu.RLock()
			score = pcs[0].score
			victim.peersMu.RUnlock()
			if score >= 50 {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("sync path: victim fatal=%v halted=%v senderScore=%d", victim.FatalError(), victim.IsBFTHalted(), score)
	if victim.FatalError() == nil || !errors.Is(victim.FatalError(), ErrFatalConsensusStop) {
		t.Errorf("MISCLASSIFIED: QC-verified post-gate execution failure (applyEvidence ErrUnknownValidator) penalized honest sender (score=%d) instead of LockOutFatal; commitWithQC on same block fatal=%v", score, other.FatalError() != nil)
	}
}
