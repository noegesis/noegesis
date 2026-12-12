package p2p

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// buildR11BProposal returns an honestly signed ProposalMsg for (1, 0, -1).
func auditR11BHonestProposal(t *testing.T, kps []*ncrypto.KeyPair, vs *ledger.ValidatorSet, chain *ledger.Chain) (*ProposalMsg, *ledger.Block, *ncrypto.KeyPair) {
	t.Helper()
	propKP := auditR10BProposerKP(t, kps, vs, chain)
	cand, err := chain.BuildCandidateBlock(propKP, chain.Tip().Header.TimestampUnix+1)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.VerifyCandidateBlock(cand); err != nil {
		t.Fatalf("honest candidate invalid: %v", err)
	}
	sig, err := ledger.SignProposal(propKP, chain.GenesisHash(), 1, 0, -1, cand.Hash())
	if err != nil {
		t.Fatal(err)
	}
	wb, err := toWireBlock(cand)
	if err != nil {
		t.Fatal(err)
	}
	return &ProposalMsg{Height: 1, Round: 0, ValidRound: -1, Block: wb, Proposer: propKP.Address, ProposerPubKey: propKP.PublicKeyBytes(), ProposerSig: sig}, cand, propKP
}

func auditR11BCloneWire(t *testing.T, pm *ProposalMsg) *ProposalMsg {
	t.Helper()
	blk, err := fromWireBlock(pm.Block)
	if err != nil {
		t.Fatal(err)
	}
	wb, err := toWireBlock(blk)
	if err != nil {
		t.Fatal(err)
	}
	cp := *pm
	cp.Block = wb
	cp.ProposerSig = append([]byte(nil), pm.ProposerSig...)
	cp.ProposerPubKey = append([]byte(nil), pm.ProposerPubKey...)
	cp.POLPrevotes = append([]ledger.CommitVote(nil), pm.POLPrevotes...)
	return &cp
}

// Relay-side attack: a non-proposer relay mutates a field of the proposal that
// is NOT covered by the proposal signature (which signs only the header hash)
// and races it ahead of the honest copy. The honest validator must still lock +
// precommit the honest block once it sees the honest copy + 2/3 prevotes.
func TestAuditR11B_RelayMutatedProposalFieldsMustNotPoisonRound(t *testing.T) {
	kpsX, _, _ := buildR8WALTestChain(t)
	_ = kpsX
	mutations := []struct {
		name string
		mut  func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair)
	}{
		{"none", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {}},
		{"junk_QC", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {
			pm.Block.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: pm.Block.Header.Hash()}
		}},
		{"block_ProposerSig_flip", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {
			pm.Block.ProposerSig[7] ^= 0x01
		}},
		{"block_ProposerSig_empty", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {
			pm.Block.ProposerSig = nil
		}},
		{"block_ProposerPubKey_swap", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {
			pm.Block.ProposerPubKey = kps[3].PublicKeyBytes()
		}},
		{"block_Txs_append", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {
			tx, err := ledger.NewTransferTx(kps[1], kps[2].Address, 1, 1, 0)
			if err != nil {
				t.Fatal(err)
			}
			wtx, err := toWireTx(tx)
			if err != nil {
				t.Fatal(err)
			}
			pm.Block.Txs = append(pm.Block.Txs, *wtx)
		}},
		{"block_Evidence_append", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {
			pm.Block.Evidence = append(pm.Block.Evidence, &ledger.EquivocationEvidence{})
		}},
		{"block_ExamPayload_set", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {
			pm.Block.ExamPayload = &ledger.BlockExamPayload{Name: "junk"}
		}},
		{"POLPrevotes_on_fresh", func(t *testing.T, pm *ProposalMsg, kps []*ncrypto.KeyPair) {
			pm.POLPrevotes = []ledger.CommitVote{{ValidatorAddr: kps[1].Address, Signature: []byte{1}}}
		}},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			dir := t.TempDir()
			kps, vs, chain := buildR8WALTestChain(t)
			genHash := chain.GenesisHash()
			honest, cand, propKP := auditR11BHonestProposal(t, kps, vs, chain)
			// pick an honest non-proposer validator
			var me *ncrypto.KeyPair
			for _, kp := range kps {
				if kp.Address != propKP.Address {
					me = kp
					break
				}
			}
			node := NewPeerNode("r11b-relay", chain)
			node.DisablePBTSClock = true
			node.DisableAutoTimers = true
			node.SetValidatorKey(me)
			if err := node.InitSignStatePath(filepath.Join(dir, "pv.json"), 0); err != nil {
				t.Fatal(err)
			}
			mutated := auditR11BCloneWire(t, honest)
			m.mut(t, mutated, kps)
			node.processProposalMsg(nil, mutated) // attacker copy arrives first
			node.processProposalMsg(nil, honest)  // honest copy
			h := cand.Hash()
			// 2/3+ prevotes from the other validators for the honest hash
			n := 0
			for _, kp := range kps {
				if kp.Address == me.Address || n >= 3 {
					continue
				}
				cv, err := ledger.SignBFTVote(kp, genHash, 1, 0, ledger.VoteTypePrevote, h)
				if err != nil {
					t.Fatal(err)
				}
				node.processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: h, Vote: cv})
				n++
			}
			node.bftMu.Lock()
			sp := node.bft.proposalsByHR[hrKey{Height: 1, Round: 0}]
			myPV, prevoted := node.bft.prevotes[hrKey{Height: 1, Round: 0}][me.Address]
			myPC, precommitted := node.bft.precommits[hrKey{Height: 1, Round: 0}][me.Address]
			lockedR := node.bft.lockedRound
			node.bftMu.Unlock()
			spValid := sp != nil && sp.Valid
			t.Logf("%s: storedValid=%v prevote=%v(for honest=%v) precommit=%v(for honest=%v) lockedRound=%d fatal=%v",
				m.name, spValid, prevoted, myPV.BlockHash == h, precommitted, myPC.BlockHash == h, lockedR, node.FatalError())
			if !(precommitted && myPC.BlockHash == h && lockedR == 0) {
				t.Errorf("LIVENESS (%s): relay-mutated proposal poisoned (1,0); honest validator did not lock/precommit honest block", m.name)
			}
		})
	}
}

// After a fatal WAL persist failure, every exported / handler signing entry
// point must refuse to sign, and the on-disk WAL must not change.
func TestAuditR11B_FatalLocksEverySigningEntrypoint(t *testing.T) {
	dir := t.TempDir()
	kps, vs, chain := buildR8WALTestChain(t)
	genHash := chain.GenesisHash()
	honest, cand, propKP := auditR11BHonestProposal(t, kps, vs, chain)
	walPath := filepath.Join(dir, "pv.json")
	node := NewPeerNode("r11b-fatal", chain)
	node.DisablePBTSClock = true
	node.DisableAutoTimers = true
	node.SetValidatorKey(propKP) // proposer key so proposal entrypoints are reachable
	if err := node.InitSignStatePath(walPath, 0); err != nil {
		t.Fatal(err)
	}
	node.bftMu.Lock()
	node.bft.signState.dirSyncer = failingWALDirSyncer{err: errors.New("EIO")}
	node.bftMu.Unlock()
	node.processProposalMsg(nil, honest) // prevote -> persist fails -> fatal
	if !errors.Is(node.FatalError(), ErrFatalWALPersist) {
		t.Fatalf("precondition: fatal not triggered: %v", node.FatalError())
	}
	node.bftMu.Lock()
	node.bft.signState.dirSyncer = nil // disk "recovers"
	store := node.bft.signState
	node.bftMu.Unlock()
	walBefore, _ := os.ReadFile(walPath)
	countOwn := func() int {
		node.bftMu.Lock()
		defer node.bftMu.Unlock()
		c := 0
		for _, m := range node.bft.prevotes {
			if _, ok := m[propKP.Address]; ok {
				c++
			}
		}
		for _, m := range node.bft.precommits {
			if _, ok := m[propKP.Address]; ok {
				c++
			}
		}
		return c
	}
	own0 := countOwn()
	type res struct {
		name string
		err  error
	}
	var out []res
	node.GossipCurrentBFTVotes()
	node.OnTimeoutPropose(1, 0)
	node.OnTimeoutPrevote(1, 0)
	node.OnTimeoutPrecommit(1, 0)
	cand2, _ := chain.BuildCandidateBlock(propKP, chain.Tip().Header.TimestampUnix+2)
	_, err := node.BuildSignedProposalMsg(0, -1, cand2, nil)
	out = append(out, res{"BuildSignedProposalMsg", err})
	_, err = node.ProposeBFTBlockOverP2PForRound(1, chain.Tip().Header.TimestampUnix+3, 50e6)
	out = append(out, res{"ProposeBFTBlockOverP2PForRound", err})
	h := cand.Hash()
	for _, kp := range kps[:3] {
		cv, _ := ledger.SignBFTVote(kp, genHash, 1, 0, ledger.VoteTypePrevote, h)
		node.processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: h, Vote: cv})
	}
	_, err = store.SignAndPersistVote(propKP, genHash, 1, 5, ledger.VoteTypePrevote, h)
	out = append(out, res{"store.SignAndPersistVote", err})
	_, _, err = store.SignAndPersistProposal(propKP, genHash, 5, -1, cand)
	out = append(out, res{"store.SignAndPersistProposal", err})
	err = store.PersistLockAndValid(1, true, -1, ncrypto.Hash{}, nil, -1, ncrypto.Hash{}, nil, nil)
	out = append(out, res{"store.PersistLockAndValid", err})
	for _, r := range out {
		t.Logf("%s -> %v", r.name, r.err)
		if r.err == nil {
			t.Errorf("NOT LOCKED: %s succeeded after fatal", r.name)
		}
	}
	walAfter, _ := os.ReadFile(walPath)
	own1 := countOwn()
	t.Logf("own votes before=%d after=%d walChanged=%v", own0, own1, !bytes.Equal(walBefore, walAfter))
	if own1 != own0 || !bytes.Equal(walBefore, walAfter) {
		t.Errorf("NOT LOCKED: signing state changed after fatal")
	}
	// Restart: on-disk state is the last good state (no signature was released
	// for the failed write), reopening should succeed and must NOT carry the
	// failed sign; record the behaviour.
	st2, err := OpenSignStateStore(walPath, genHash)
	t.Logf("restart OpenSignStateStore err=%v", err)
	if err == nil {
		t.Logf("restart state: h=%d r=%d step=%d fatal=%v", st2.State().LastHeight, st2.State().LastRound, st2.State().LastStep, st2.FatalError())
	}
}

// Same (h, r) proposal re-sign matrix (CometBFT FilePV semantics).
func TestAuditR11B_SameHRProposalMatrix(t *testing.T) {
	kps, vs, chain := buildR8WALTestChain(t)
	genHash := chain.GenesisHash()
	propKP := auditR10BProposerKP(t, kps, vs, chain)
	ts := chain.Tip().Header.TimestampUnix + 1
	blk, err := chain.BuildCandidateBlock(propKP, ts)
	if err != nil {
		t.Fatal(err)
	}
	blkTs, err := chain.BuildCandidateBlock(propKP, ts+1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := chain.BuildCandidateBlockForRound(propKP, 2, ts)
	if err != nil {
		t.Logf("BuildCandidateBlockForRound: %v (fallback: tweak StateRoot)", err)
	}
	if other == nil || other.Hash() == blk.Hash() {
		cp := *blk
		cp.Header.StateRoot[0] ^= 1
		other = &cp
	}
	cases := []struct {
		name    string
		vr      int64
		b       *ledger.Block
		wantErr bool
	}{
		{"same_block_same_vr", -1, blk, false},
		{"same_block_diff_vr", 1, blk, true},
		{"diff_block_same_vr", -1, other, true},
		{"ts_only_same_vr", -1, blkTs, false},
		{"ts_only_diff_vr", 1, blkTs, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			walPath := filepath.Join(t.TempDir(), "pv.json")
			s1, err := InitSignStateStore(walPath, genHash, 0)
			if err != nil {
				t.Fatal(err)
			}
			emit1, sig1, err := s1.SignAndPersistProposal(propKP, genHash, 2, -1, blk)
			if err != nil {
				t.Fatal(err)
			}
			s2, err := OpenSignStateStore(walPath, genHash)
			if err != nil {
				t.Fatal(err)
			}
			emit2, sig2, err := s2.SignAndPersistProposal(propKP, genHash, 2, c.vr, c.b)
			t.Logf("%s: err=%v", c.name, err)
			if c.wantErr {
				if !errors.Is(err, ErrDoubleSignPrevented) {
					t.Errorf("%s: want ErrDoubleSignPrevented, got %v", c.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected refusal %v", c.name, err)
			}
			if !bytes.Equal(sig1, sig2) || emit2.Hash() != emit1.Hash() {
				t.Errorf("%s: did not re-emit original block/signature", c.name)
			}
		})
	}

	// Legacy WAL (no cached sig / sign bytes) + different validRound.
	t.Run("legacy_no_sig_diff_vr", func(t *testing.T) {
		walPath := filepath.Join(t.TempDir(), "pv.json")
		s1, _ := InitSignStateStore(walPath, genHash, 0)
		if _, _, err := s1.SignAndPersistProposal(propKP, genHash, 2, -1, blk); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(walPath)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		delete(m, "last_sign_bytes_hex")
		delete(m, "last_signature_hex")
		raw2, _ := json.Marshal(m)
		_ = os.WriteFile(walPath, raw2, 0o600)
		s2, err := OpenSignStateStore(walPath, genHash)
		if err != nil {
			t.Logf("legacy WAL refused on open: %v", err)
			return
		}
		_, sig2, err := s2.SignAndPersistProposal(propKP, genHash, 2, 1, blk)
		t.Logf("legacy diff vr: err=%v sigLen=%d persistedVR=%d", err, len(sig2), s2.State().LastProposalValidRound)
		if err == nil {
			t.Errorf("LEGACY DOUBLE-SIGN: legacy WAL recorded validRound=-1 but fallback re-signed (h=1,r=2) with validRound=1")
		}
	})
}
