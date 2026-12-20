package p2p

import (
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// auditR13B2Resign re-signs blk's header with the scheduled proposer key so the
// block is proposer-authentic; used to build blocks whose body is committed.
func auditR13B2Resign(t *testing.T, kp *ncrypto.KeyPair, blk *ledger.Block) {
	t.Helper()
	sig, err := kp.SignDeterministic(ledger.ContextBlock, blk.Header.Encode())
	if err != nil {
		t.Fatal(err)
	}
	blk.ProposerPubKey = kp.PublicKeyBytes()
	blk.ProposerSig = sig
}

func auditR13B2BaseBlock(t *testing.T) (*ledger.Block, *ncrypto.KeyPair, *ledger.Chain) {
	t.Helper()
	kps, vs, chain := buildR8WALTestChain(t)
	propKP := auditR10BProposerKP(t, kps, vs, chain)
	cand, err := chain.BuildCandidateBlock(propKP, chain.Tip().Header.TimestampUnix+1)
	if err != nil {
		t.Fatal(err)
	}
	return cand, propKP, chain
}

// Item 3a: a Reveal tx's ClaimedSteps is NOT covered by Tx.ID() (payloadHash)
// nor by the RevealSubmission signature, yet protocol/epoch.go:884-925 uses it
// to decide ClaimantDishonest => slashing => balances/StateRoot. A relay that
// swaps it keeps TxRoot/Block.Hash and passes the shared gate.
func TestAuditR13B2_RevealClaimedStepsMalleableThroughGate(t *testing.T) {
	t.Skip("known Wire v10 gap: Reveal.ClaimedSteps is not covered by the v10 reveal signature, so a relay can alter it before inclusion; fixed in Wire v11 by SPEC-003 §4.5.9 (v1 reveal signature covers ClaimedSteps, plan item 02b). WTxID only freezes the transaction after inclusion.")
	cand, propKP, _ := auditR13B2BaseBlock(t)
	miner, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r13b2", []byte("miner")))
	brain := testfixtures.NewGenesisUniformBrain()
	steps := []ncrypto.Hash{ncrypto.DomainHash("s", []byte{1}), ncrypto.DomainHash("s", []byte{2})}
	var nonce [ncrypto.NonceSize]byte
	rev, err := protocol.SignReveal(miner, protocol.DefaultEdgePolicy().Tier.TierID, 1, brain, nonce, 1000, 1000, steps[1], steps)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewRevealTx(miner, rev, 10_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.VerifyTx(tx); err != nil {
		t.Fatalf("honest reveal tx invalid: %v", err)
	}
	blk := cand.Clone()
	blk.Txs = []*ledger.Tx{tx}
	blk.Header.TxCount = 1
	blk.Header.TxRoot = ledger.ComputeTxRoot(blk.Txs)
	auditR13B2Resign(t, propKP, blk)
	if err := validateBlockBodyStateless(blk, nil, true); err != nil {
		t.Fatalf("honest block rejected by gate: %v", err)
	}
	// Relay mutation: replace ClaimedSteps (honest claimant now "fraudulent").
	mut := blk.Clone()
	mut.Txs[0].Reveal.ClaimedSteps = []ncrypto.Hash{{0xde, 0xad}}
	// round-trip through the wire codec like a relay would
	wb, err := toWireBlock(mut)
	if err != nil {
		t.Fatal(err)
	}
	mut2, err := fromWireBlock(wb)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("wire-preserved ClaimedSteps len=%d, hash equal=%v, TxID equal=%v",
		len(mut2.Txs[0].Reveal.ClaimedSteps), mut2.Hash() == blk.Hash(), mut2.Txs[0].ID() == tx.ID())
	gateErr := validateBlockBodyStateless(mut2, nil, true)
	t.Logf("gate on mutated body: %v", gateErr)
	if gateErr == nil && mut2.Hash() == blk.Hash() && len(mut2.Txs[0].Reveal.ClaimedSteps) == 1 {
		t.Errorf("BODY MALLEABLE: relay-swapped Reveal.ClaimedSteps keeps Block.Hash/TxRoot and passes the shared gate (state-affecting field outside every commitment)")
	}
}

// Item 3b: ExamPayload.Name is not part of Exam.Hash()/CanonicalExamRoot.
func TestAuditR13B2_ExamPayloadNameMalleableThroughGate(t *testing.T) {
	t.Skip("known Wire v10 format gap: ExamPayload.Name is uncommitted in CanonicalExamRoot; fixed in Wire v11 by SPEC #35 ExamRoot Name commitment")
	cand, propKP, _ := auditR13B2BaseBlock(t)
	blk := cand.Clone()
	blk.ExamPayload = &ledger.BlockExamPayload{Name: "honest", CanaryTokens: []uint32{1, 2, 3}, FullTokens: []uint32{4, 5, 6}}
	blk.Header.ExamRoot = blk.ExamPayload.CanonicalExamRoot(blk.Header.Epoch, blk.Header.PrevHash)
	auditR13B2Resign(t, propKP, blk)
	if err := validateBlockBodyStateless(blk, nil, true); err != nil {
		t.Fatalf("honest exam block rejected: %v", err)
	}
	mut := blk.Clone()
	mut.ExamPayload.Name = "relay-chosen-name"
	if err := validateBlockBodyStateless(mut, nil, true); err == nil && mut.Hash() == blk.Hash() {
		t.Errorf("BODY MALLEABLE: ExamPayload.Name swap keeps hash and passes gate")
	}
}

// Item 3c: proposer-signed bodies that are stateless-invalid but correctly
// committed (proposer fault) must be rejected by the gate.
func TestAuditR13B2_CommittedButStatelessInvalidRejected(t *testing.T) {
	cand, propKP, chain := auditR13B2BaseBlock(t)
	// (i) ProposerSig valid, but over a different header.
	other, err := chain.BuildCandidateBlock(propKP, chain.Tip().Header.TimestampUnix+2)
	if err != nil {
		t.Fatal(err)
	}
	b1 := cand.Clone()
	b1.ProposerSig = append([]byte(nil), other.ProposerSig...)
	if validateBlockBodyStateless(b1, nil, true) == nil {
		t.Errorf("sig-over-other-header accepted")
	}
	// (ii) evidence whose hash is committed but which is invalid (A==B).
	kp, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r13b2", []byte("ev")))
	ev := &ledger.EquivocationEvidence{Height: 1, GenesisHash: chain.GenesisHash(), VoteType: ledger.VoteTypePrevote, OffenderPubKey: kp.PublicKeyBytes()}
	ev.VoteA.ValidatorAddr, ev.VoteB.ValidatorAddr = kp.Address, kp.Address
	b2 := cand.Clone()
	b2.Evidence = []*ledger.EquivocationEvidence{ev}
	b2.Header.EvidenceHash = ledger.ComputeEvidenceRoot(b2.Evidence)
	auditR13B2Resign(t, propKP, b2)
	if validateBlockBodyStateless(b2, nil, true) == nil {
		t.Errorf("committed invalid evidence accepted")
	}
	// (iii) tx with bad signature but TxRoot recomputed over it.
	alice, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r13b2", []byte("alice")))
	tx, _ := ledger.NewTransferTx(alice, kp.Address, 1, 10_000, 0)
	tx.Signature[3] ^= 1
	b3 := cand.Clone()
	b3.Txs = []*ledger.Tx{tx}
	b3.Header.TxCount = 1
	b3.Header.TxRoot = ledger.ComputeTxRoot(b3.Txs)
	auditR13B2Resign(t, propKP, b3)
	if validateBlockBodyStateless(b3, nil, true) == nil {
		t.Errorf("committed bad-sig tx accepted")
	}
	// (iv) duplicate tx (same ID twice) — stateless gate result recorded only.
	tx2, _ := ledger.NewTransferTx(alice, kp.Address, 1, 10_000, 0)
	b4 := cand.Clone()
	b4.Txs = []*ledger.Tx{tx2, tx2.Clone()}
	b4.Header.TxCount = 2
	b4.Header.TxRoot = ledger.ComputeTxRoot(b4.Txs)
	auditR13B2Resign(t, propKP, b4)
	t.Logf("duplicate-tx block gate=%v (stateful reject expected later)", validateBlockBodyStateless(b4, nil, true))
}

// Item 3d (end-to-end, proposal path): relay stuffs fields of a transfer tx that
// are outside Tx.ID(); mutated copy arrives first and owns the (h,r) slot, the
// honest copy is deduped, and the victim stores/commits the relay's body.
func TestAuditR13B2_RelayTxFieldStuffingOwnsSlot(t *testing.T) {
	t.Skip("known Wire v10 format gap: unused tx fields (ChallengeEpoch/ChallengeTier/etc.) are uncommitted in Tx.ID(); fixed in Wire v11 by SPEC #35 S3-1 (WTxID) and R4 (unused fields MUST be zero)")
	kps, vs, _ := buildR8WALTestChain(t)
	alice, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r13b2", []byte("alice")))
	bob, _ := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r13b2", []byte("bob")))
	sched := ledger.DefaultTestnetSchedule()
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	chain, err := ledger.NewChainWithCommittee(sched, pol, kps[0], map[ncrypto.Address]uint64{alice.Address: 100 * protocol.NoetsPerNOE}, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	tx, _ := ledger.NewTransferTx(alice, bob.Address, protocol.NoetsPerNOE, 10_000, 0)
	if err := chain.SubmitTx(tx); err != nil {
		t.Fatal(err)
	}
	honest, cand, propKP := auditR11BHonestProposal(t, kps, vs, chain)
	if len(cand.Txs) != 1 {
		t.Fatalf("want 1 tx in candidate, got %d", len(cand.Txs))
	}
	mutated := auditR11BCloneWire(t, honest)
	mutated.Block.Txs[0].ChallengeEpoch = 99
	mutated.Block.Txs[0].ChallengeTier = 7
	mb, _ := fromWireBlock(mutated.Block)
	t.Logf("mutated hash equal=%v gate=%v", mb.Hash() == cand.Hash(), validateBlockBodyStateless(mb, nil, true))

	var me *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address != propKP.Address {
			me = kp
			break
		}
	}
	node := NewPeerNode("r13b2-stuff", chain)
	node.DisablePBTSClock = true
	node.DisableAutoTimers = true
	node.SetValidatorKey(me)
	if err := node.InitSignStatePath(filepath.Join(t.TempDir(), "pv.json"), 0); err != nil {
		t.Fatal(err)
	}
	pen1 := node.processProposalMsg(nil, mutated)
	pen2 := node.processProposalMsg(nil, honest)
	node.bftMu.Lock()
	sp := node.bft.proposalsByHR[hrKey{Height: 1, Round: 0}]
	stored := node.bft.blocksByHash[cand.Hash()]
	_, prevoted := node.bft.prevotes[hrKey{Height: 1, Round: 0}][me.Address]
	node.bftMu.Unlock()
	if sp == nil || stored == nil {
		t.Fatalf("no stored proposal (pen1=%d pen2=%d)", pen1, pen2)
	}
	t.Logf("pen1=%d pen2=%d valid=%v prevoted=%v storedChallengeEpoch=%d", pen1, pen2, sp.Valid, prevoted, stored.Txs[0].ChallengeEpoch)
	if stored.Txs[0].ChallengeEpoch != 0 || sp.Block.Txs[0].ChallengeEpoch != 0 {
		t.Errorf("SLOT OWNED BY RELAY BODY: victim stored relay-stuffed tx (ChallengeEpoch=%d) for the honest block hash; honest copy deduped", stored.Txs[0].ChallengeEpoch)
	}
}
