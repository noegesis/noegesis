package p2p

import (
	"bytes"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

func buildValidPOL(t *testing.T, kps []*ncrypto.KeyPair, genHash ncrypto.Hash, height uint64, round uint32, blkHash ncrypto.Hash, count int) []ledger.CommitVote {
	t.Helper()
	votes := make([]ledger.CommitVote, 0, count)
	for i := 0; i < count; i++ {
		cv, err := ledger.SignPrevote(kps[i], genHash, height, round, blkHash)
		if err != nil {
			t.Fatalf("SignPrevote[%d]: %v", i, err)
		}
		votes = append(votes, cv)
	}
	return votes
}

func signBlockHeader(t *testing.T, kp *ncrypto.KeyPair, blk *ledger.Block) {
	t.Helper()
	sig, err := kp.SignDeterministic(ledger.ContextBlock, blk.Header.Encode())
	if err != nil {
		t.Fatalf("SignDeterministic block header: %v", err)
	}
	blk.ProposerPubKey = kp.PublicKeyBytes()
	blk.ProposerSig = sig
}

// TestR8_P1_6_WALRejectsTrailingBytes verifies Round-8 P1 #6: trailing bytes
// after the gob-encoded WireBlock in LockedBlockHex or ValidBlockHex, as well
// as trailing bytes in priv_validator_state.json itself, MUST fail closed.
func TestR8_P1_6_WALRejectsTrailingBytes(t *testing.T) {
	c, blkA, wireA, blkB, wireB := buildDistinctHeight1BlocksForWALTest(t)
	genHash := c.nodes[0].Chain.GenesisHash()
	polA := buildValidPOL(t, c.kps, genHash, 1, 0, blkA.Hash(), 3)
	polB := buildValidPOL(t, c.kps, genHash, 1, 1, blkB.Hash(), 3)

	writeWAL := func(t *testing.T, st ValidatorSignState) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "priv_validator_state.json")
		if err := atomicWriteSyncJSON(p, st); err != nil {
			t.Fatalf("write WAL: %v", err)
		}
		return p
	}

	// 1. Trailing bytes appended to LockedBlockHex.
	wireATrailing := append(append([]byte(nil), wireA...), 0x00, 0xAB, 0xCD)
	stLockedTrail := ValidatorSignState{
		GenesisHashHex:   genHash.Hex(),
		LastHeight:       1,
		LastRound:        0,
		LastStep:         ledger.VoteTypeCommit,
		LastBlockHash:    blkA.Hash().Hex(),
		LockedHeight:     1,
		LockedRound:      0,
		LockedBlockHash:  blkA.Hash().Hex(),
		LockedBlockHex:   hex.EncodeToString(wireATrailing),
		ValidHeight:      1,
		ValidRound:       0,
		ValidBlockHash:   blkA.Hash().Hex(),
		ValidPOLPrevotes: polA,
	}
	p1 := writeWAL(t, stLockedTrail)
	if _, err := OpenSignStateStore(p1, genHash); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("expected ErrSignStateCorrupt for trailing bytes in LockedBlockHex, got %v", err)
	}
	if err := NewPeerNode("trail-locked", c.nodes[0].Chain).SetSignStatePath(p1); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("SetSignStatePath must reject trailing bytes in LockedBlockHex, got %v", err)
	}

	// 2. Trailing bytes appended to ValidBlockHex (distinct from LockedBlockHex).
	wireBTrailing := append(append([]byte(nil), wireB...), 0x42)
	stValidTrail := ValidatorSignState{
		GenesisHashHex:   genHash.Hex(),
		LastHeight:       1,
		LastRound:        1,
		LastStep:         ledger.VoteTypeCommit,
		LastBlockHash:    blkB.Hash().Hex(),
		LockedHeight:     1,
		LockedRound:      0,
		LockedBlockHash:  blkA.Hash().Hex(),
		LockedBlockHex:   hex.EncodeToString(wireA),
		ValidHeight:      1,
		ValidRound:       1,
		ValidBlockHash:   blkB.Hash().Hex(),
		ValidBlockHex:    hex.EncodeToString(wireBTrailing),
		ValidPOLPrevotes: polB,
	}
	p2 := writeWAL(t, stValidTrail)
	if _, err := OpenSignStateStore(p2, genHash); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("expected ErrSignStateCorrupt for trailing bytes in ValidBlockHex, got %v", err)
	}

	// 3. Trailing garbage appended to priv_validator_state.json itself.
	cleanPath := writeWAL(t, ValidatorSignState{
		GenesisHashHex:   genHash.Hex(),
		LastHeight:       1,
		LastRound:        0,
		LastStep:         ledger.VoteTypeCommit,
		LastBlockHash:    blkA.Hash().Hex(),
		LockedHeight:     1,
		LockedRound:      0,
		LockedBlockHash:  blkA.Hash().Hex(),
		LockedBlockHex:   hex.EncodeToString(wireA),
		ValidHeight:      1,
		ValidRound:       0,
		ValidBlockHash:   blkA.Hash().Hex(),
		ValidPOLPrevotes: polA,
	})
	rawJSON, err := os.ReadFile(cleanPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cleanPath, append(rawJSON, []byte("{\"extra\":true}")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSignStateStore(cleanPath, genHash); err == nil {
		t.Fatalf("expected OpenSignStateStore to reject trailing JSON garbage")
	}
}

// TestR8_P1_6_WALStatelessBlockBodyValidation verifies Round-8 P1 #6: WAL load
// MUST perform full stateless validation (proposer signature over Header.Encode,
// pubkey/proposer binding, TxCount/TxRoot, EvidenceHash, ExamPayload/ExamRoot,
// and schedule ExamRoot bounds), rejecting tampered blocks EVEN WHEN
// LockedBlockHash is recomputed to match the tampered header!
func TestR8_P1_6_WALStatelessBlockBodyValidation(t *testing.T) {
	c, blkA, _, _, _ := buildDistinctHeight1BlocksForWALTest(t)
	genHash := c.nodes[0].Chain.GenesisHash()
	var prop0 *ncrypto.KeyPair
	for _, kp := range c.kps {
		if kp.Address == blkA.Header.Proposer {
			prop0 = kp
			break
		}
	}
	if prop0 == nil {
		t.Fatalf("failed to locate proposer keypair")
	}
	outsider := p2pKey(t, "wal-outsider-attacker")

	writeLockedOnlyWAL := func(t *testing.T, blk *ledger.Block) string {
		t.Helper()
		raw, err := encodeBlockForWAL(blk)
		if err != nil {
			t.Fatalf("encodeBlockForWAL: %v", err)
		}
		h := blk.Hash()
		st := ValidatorSignState{
			GenesisHashHex:  genHash.Hex(),
			LastHeight:      blk.Header.Height,
			LastRound:       blk.Header.Round,
			LastStep:        ledger.VoteTypeCommit,
			LastBlockHash:   h.Hex(),
			LockedHeight:    blk.Header.Height,
			LockedRound:     int64(blk.Header.Round),
			LockedBlockHash: h.Hex(),
			LockedBlockHex:  hex.EncodeToString(raw),
			ValidRound:      -1,
		}
		p := filepath.Join(t.TempDir(), "priv_validator_state.json")
		if err := atomicWriteSyncJSON(p, st); err != nil {
			t.Fatalf("write WAL: %v", err)
		}
		return p
	}

	cases := []struct {
		name               string
		makeTampered       func(t *testing.T) *ledger.Block
		requireContextOnly bool
	}{
		{
			name: "tampered_proposer_signature",
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				b.ProposerSig[0] ^= 0xFF
				return b
			},
		},
		{
			name: "proposer_pubkey_mismatch_re_signed_by_outsider",
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				// Header.Proposer stays prop0, but signed by outsider key!
				sig, err := outsider.SignDeterministic(ledger.ContextBlock, b.Header.Encode())
				if err != nil {
					t.Fatal(err)
				}
				b.ProposerPubKey = outsider.PublicKeyBytes()
				b.ProposerSig = sig
				return b
			},
		},
		{
			name: "tampered_tx_root_with_valid_proposer_sig",
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				b.Header.TxRoot[0] ^= 0x55
				signBlockHeader(t, prop0, b)
				return b
			},
		},
		{
			name: "tampered_tx_count_with_valid_proposer_sig",
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				b.Header.TxCount = 1 // len(Txs) == 0
				signBlockHeader(t, prop0, b)
				return b
			},
		},
		{
			name: "tampered_evidence_hash_with_valid_proposer_sig",
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				b.Header.EvidenceHash[0] ^= 0xAA
				signBlockHeader(t, prop0, b)
				return b
			},
		},
		{
			name: "exam_payload_root_mismatch_with_valid_proposer_sig",
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				b.ExamPayload = &ledger.BlockExamPayload{
					Name:         "forged-exam",
					CanaryTokens: []uint32{1, 2, 3, 4},
					FullTokens:   []uint32{5, 6, 7, 8},
				}
				// Header.ExamRoot does NOT equal CanonicalExamRoot(Epoch, PrevHash)!
				b.Header.ExamRoot = ncrypto.DomainHash("test/wrong-exam-root", []byte("wrong"))
				signBlockHeader(t, prop0, b)
				return b
			},
		},
		{
			name: "invalid_exam_payload_too_few_tokens",
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				b.ExamPayload = &ledger.BlockExamPayload{
					Name:         "short-exam",
					CanaryTokens: []uint32{1}, // < 2 tokens -> Validate fails
					FullTokens:   []uint32{2},
				}
				b.Header.ExamRoot = b.ExamPayload.CanonicalExamRoot(b.Header.Epoch, b.Header.PrevHash)
				signBlockHeader(t, prop0, b)
				return b
			},
		},
		{
			name:               "premature_nonzero_exam_root_at_height_1_le_hexam",
			requireContextOnly: true,
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				b.ExamPayload = nil
				b.Header.ExamRoot = ncrypto.DomainHash("test/premature-root", []byte("premature"))
				signBlockHeader(t, prop0, b)
				return b
			},
		},
		{
			name:               "outsider_proposer_self_signed_valid_block",
			requireContextOnly: true,
			makeTampered: func(t *testing.T) *ledger.Block {
				b := blkA.Clone()
				b.Header.Proposer = outsider.Address
				signBlockHeader(t, outsider, b)
				return b
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := tc.makeTampered(t)
			walPath := writeLockedOnlyWAL(t, tampered)
			if !tc.requireContextOnly {
				if _, err := OpenSignStateStore(walPath, genHash); !errors.Is(err, ErrSignStateCorrupt) {
					t.Fatalf("OpenSignStateStore(%s): expected ErrSignStateCorrupt, got %v", tc.name, err)
				}
			}
			node := NewPeerNode("wal-stateless-"+tc.name, c.nodes[0].Chain)
			if err := node.SetSignStatePath(walPath); !errors.Is(err, ErrSignStateCorrupt) {
				t.Fatalf("SetSignStatePath(%s): expected ErrSignStateCorrupt, got %v", tc.name, err)
			}
		})
	}
}

// TestR8_P1_6_WALLockedHeightRequiresBlockBody verifies Round-8 P1 #6:
// LockedHeight > 0 MUST carry a verified LockedBlockHex block body (never
// accepted with empty LockedBlockHex, even when ValidHeight == 0).
func TestR8_P1_6_WALLockedHeightRequiresBlockBody(t *testing.T) {
	c, blkA, _, _, _ := buildDistinctHeight1BlocksForWALTest(t)
	genHash := c.nodes[0].Chain.GenesisHash()

	st := ValidatorSignState{
		GenesisHashHex:  genHash.Hex(),
		LastHeight:      1,
		LastRound:       0,
		LastStep:        ledger.VoteTypeCommit,
		LastBlockHash:   blkA.Hash().Hex(),
		LockedHeight:    1,
		LockedRound:     0,
		LockedBlockHash: blkA.Hash().Hex(),
		LockedBlockHex:  "", // MISSING block body!
		ValidRound:      -1,
	}
	walPath := filepath.Join(t.TempDir(), "priv_validator_state.json")
	if err := atomicWriteSyncJSON(walPath, st); err != nil {
		t.Fatalf("write WAL: %v", err)
	}
	if _, err := OpenSignStateStore(walPath, genHash); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("OpenSignStateStore with LockedHeight>0 and empty LockedBlockHex: expected ErrSignStateCorrupt, got %v", err)
	}
	if err := NewPeerNode("missing-locked-body", c.nodes[0].Chain).SetSignStatePath(walPath); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("SetSignStatePath with LockedHeight>0 and empty LockedBlockHex: expected ErrSignStateCorrupt, got %v", err)
	}
}

// TestR8_P1_6_WALVerifiesPOLSignatures verifies Round-8 P1 #6: WAL load MUST
// verify ValidPOLPrevotes cryptographically against the validator set,
// rejecting missing POL, forged signatures, unknown signers, duplicates,
// insufficient quorum, and cross-round/cross-genesis/cross-hash POLs.
func TestR8_P1_6_WALVerifiesPOLSignatures(t *testing.T) {
	c, blkA, wireA, blkB, _ := buildDistinctHeight1BlocksForWALTest(t)
	genHash := c.nodes[0].Chain.GenesisHash()
	otherGen := ncrypto.DomainHash("test/other-genesis", []byte("other"))
	outsider := p2pKey(t, "pol-outsider")
	vs := c.nodes[0].Chain.Validators()
	goodPOL := buildValidPOL(t, c.kps, genHash, 1, 0, blkA.Hash(), 3)

	base := ValidatorSignState{
		GenesisHashHex:   genHash.Hex(),
		LastHeight:       1,
		LastRound:        0,
		LastStep:         ledger.VoteTypeCommit,
		LastBlockHash:    blkA.Hash().Hex(),
		LockedHeight:     1,
		LockedRound:      0,
		LockedBlockHash:  blkA.Hash().Hex(),
		LockedBlockHex:   hex.EncodeToString(wireA),
		ValidHeight:      1,
		ValidRound:       0,
		ValidBlockHash:   blkA.Hash().Hex(),
		ValidPOLPrevotes: goodPOL,
	}

	writeWAL := func(t *testing.T, st ValidatorSignState) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "priv_validator_state.json")
		if err := atomicWriteSyncJSON(p, st); err != nil {
			t.Fatalf("write WAL: %v", err)
		}
		return p
	}

	// Sanity: genuine 3/4 POL opens via OpenSignStateStoreWithValidators and SetSignStatePath.
	cleanPath := writeWAL(t, base)
	if _, err := OpenSignStateStoreWithValidators(cleanPath, genHash, vs); err != nil {
		t.Fatalf("expected clean POL to verify, got %v", err)
	}
	if err := NewPeerNode("pol-clean", c.nodes[0].Chain).SetSignStatePath(cleanPath); err != nil {
		t.Fatalf("SetSignStatePath clean POL: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(st *ValidatorSignState)
	}{
		{
			name: "missing_pol_prevotes",
			mutate: func(st *ValidatorSignState) {
				st.ValidPOLPrevotes = nil
			},
		},
		{
			name: "forged_signature_bitflip",
			mutate: func(st *ValidatorSignState) {
				pol := make([]ledger.CommitVote, len(goodPOL))
				for i, v := range goodPOL {
					v.Signature = append([]byte(nil), v.Signature...)
					pol[i] = v
				}
				pol[1].Signature[0] ^= 0xFF
				st.ValidPOLPrevotes = pol
			},
		},
		{
			name: "non_validator_outsider_in_pol",
			mutate: func(st *ValidatorSignState) {
				pol := append([]ledger.CommitVote(nil), goodPOL[:2]...)
				outVote, err := ledger.SignPrevote(outsider, genHash, 1, 0, blkA.Hash())
				if err != nil {
					t.Fatal(err)
				}
				pol = append(pol, outVote)
				st.ValidPOLPrevotes = pol
			},
		},
		{
			name: "duplicate_validator_in_pol",
			mutate: func(st *ValidatorSignState) {
				st.ValidPOLPrevotes = []ledger.CommitVote{goodPOL[0], goodPOL[0], goodPOL[1]}
			},
		},
		{
			name: "insufficient_quorum_2_of_4",
			mutate: func(st *ValidatorSignState) {
				st.ValidPOLPrevotes = goodPOL[:2]
			},
		},
		{
			name: "pol_signed_for_wrong_round",
			mutate: func(st *ValidatorSignState) {
				st.ValidPOLPrevotes = buildValidPOL(t, c.kps, genHash, 1, 1, blkA.Hash(), 3)
			},
		},
		{
			name: "pol_signed_for_wrong_block_hash",
			mutate: func(st *ValidatorSignState) {
				st.ValidPOLPrevotes = buildValidPOL(t, c.kps, genHash, 1, 0, blkB.Hash(), 3)
			},
		},
		{
			name: "pol_signed_for_wrong_genesis_hash",
			mutate: func(st *ValidatorSignState) {
				st.ValidPOLPrevotes = buildValidPOL(t, c.kps, otherGen, 1, 0, blkA.Hash(), 3)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := base
			tc.mutate(&st)
			walPath := writeWAL(t, st)
			if _, err := OpenSignStateStoreWithValidators(walPath, genHash, vs); !errors.Is(err, ErrSignStateCorrupt) {
				t.Fatalf("OpenSignStateStoreWithValidators(%s): expected ErrSignStateCorrupt, got %v", tc.name, err)
			}
			if err := NewPeerNode("pol-"+tc.name, c.nodes[0].Chain).SetSignStatePath(walPath); !errors.Is(err, ErrSignStateCorrupt) {
				t.Fatalf("SetSignStatePath(%s): expected ErrSignStateCorrupt, got %v", tc.name, err)
			}
		})
	}
}

// TestR8_P1_6_ProposalPersistedToWALBeforeBroadcast verifies Round-8 P1 #6
// (CometBFT FilePV write-WAL-before-broadcast):
//  1. BuildSignedProposalMsg refuses to sign without a WAL (ErrSignStateRequired).
//  2. Calling BuildSignedProposalMsg atomically fsyncs (h, r, SignStepPropose,
//     blkHash) to priv_validator_state.json BEFORE signing or broadcasting
//     MsgProposal (even before any prevote is cast).
//  3. When a peer receives MsgProposal over TCP from ProposeBFTBlockOverP2PForRound,
//     priv_validator_state.json on disk ALREADY contains the persisted proposal.
//  4. If the proposer crashes immediately after broadcasting MsgProposal (before
//     prevoting) and restarts, proposing a conflicting block at the same (h, r)
//     is refused with ErrDoubleSignPrevented, while advancing to Prevote(h, r)
//     or proposing at (h, r+1) remains permitted.
func TestR8_P1_6_ProposalPersistedToWALBeforeBroadcast(t *testing.T) {
	c, blkA, _, _, _ := buildDistinctHeight1BlocksForWALTest(t)
	genHash := c.nodes[0].Chain.GenesisHash()
	var propIdx int
	for i, kp := range c.kps {
		if kp.Address == blkA.Header.Proposer {
			propIdx = i
			break
		}
	}
	propKP := c.kps[propIdx]
	blkAConflict, _, err := c.nodes[0].Chain.BuildCandidateBlockForRoundWithExamReport(propKP, 0, 1_800_000_009, nil)
	if err != nil {
		t.Fatalf("build conflicting cand: %v", err)
	}
	if blkA.Hash() == blkAConflict.Hash() {
		t.Fatalf("expected distinct hashes for blkA and blkAConflict")
	}

	// 1. No WAL -> BuildSignedProposalMsg MUST refuse with ErrSignStateRequired.
	noWAL := NewPeerNode("no-wal-prop", c.nodes[0].Chain)
	defer noWAL.Close()
	noWAL.SetValidatorKey(propKP)
	if _, err := noWAL.BuildSignedProposalMsg(0, -1, blkA, nil); !errors.Is(err, ErrSignStateRequired) {
		t.Fatalf("expected ErrSignStateRequired without WAL, got %v", err)
	}

	// 2. Crash right after BuildSignedProposalMsg (BEFORE any prevote!):
	walPath := filepath.Join(t.TempDir(), "priv_validator_state.json")
	run1 := NewPeerNode("prop-wal-run1", c.nodes[1].Chain)
	run1.SetValidatorKey(propKP)
	if err := run1.InitSignStatePath(walPath, 0); err != nil {
		t.Fatalf("InitSignStatePath: %v", err)
	}
	pmA, err := run1.BuildSignedProposalMsg(0, -1, blkA, nil)
	if err != nil {
		t.Fatalf("BuildSignedProposalMsg(blkA): %v", err)
	}
	if pmA == nil {
		t.Fatalf("expected non-nil ProposalMsg")
	}
	// Verify WAL on disk ALREADY has (h=1, r=0, step=SignStepPropose, blkA) BEFORE broadcast/prevote!
	disk1, err := OpenSignStateStore(walPath, genHash)
	if err != nil {
		t.Fatalf("OpenSignStateStore right after BuildSignedProposalMsg: %v", err)
	}
	st1 := disk1.State()
	if st1.LastHeight != 1 || st1.LastRound != 0 || st1.LastStep != SignStepPropose ||
		st1.LastBlockHash != blkA.Hash().Hex() || st1.LastProposalBlockHash != blkA.Hash().Hex() {
		t.Fatalf("WAL not persisted at SignStepPropose before broadcast: %+v", st1)
	}
	run1.Close()

	// 3. Restart from disk WAL (still zero prevotes cast):
	//    - Conflicting proposal at (1, 0) MUST fail with ErrDoubleSignPrevented.
	//    - Exact same proposal at (1, 0) is idempotent.
	//    - Advancing to VoteTypePrevote at (1, 0) succeeds.
	//    - After VoteTypePrevote at (1, 0), proposing again at (1, 0) fails (step regression).
	//    - Advancing to proposal at (1, 1) succeeds.
	run2 := NewPeerNode("prop-wal-run2", c.nodes[2].Chain)
	defer run2.Close()
	run2.SetValidatorKey(propKP)
	if err := run2.SetSignStatePath(walPath); err != nil {
		t.Fatalf("SetSignStatePath run2: %v", err)
	}
	if _, err := run2.BuildSignedProposalMsg(0, -1, blkAConflict, nil); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("restarted proposer must refuse conflicting proposal before prevote: got %v", err)
	}
	if _, err := run2.BuildSignedProposalMsg(0, -1, blkA, nil); err != nil {
		t.Fatalf("idempotent re-sign of exact same proposal at SignStepPropose failed: %v", err)
	}
	if err := run2.bft.signState.CheckAndPersistVote(1, 0, ledger.VoteTypePrevote, blkA.Hash()); err != nil {
		t.Fatalf("advancing from SignStepPropose to VoteTypePrevote at (1,0) failed: %v", err)
	}
	if _, err := run2.BuildSignedProposalMsg(0, -1, blkA, nil); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("proposing after already prevoting at (1,0) must fail step regression, got %v", err)
	}
	if err := run2.bft.signState.CheckAndPersistProposal(1, 1, blkAConflict.Hash()); err != nil {
		t.Fatalf("proposing at higher round (1,1) must succeed, got %v", err)
	}

	// 4. End-to-end TCP broadcast ordering check: attach a raw TCP observer to a
	//    fresh proposer; the moment MsgProposal arrives over TCP, assert WAL on
	//    disk ALREADY reflects the proposal hash for (h=1, r=0).
	walTCP := filepath.Join(t.TempDir(), "priv_validator_state.json")
	propNode := NewPeerNode("prop-tcp-order", c.nodes[3].Chain)
	defer propNode.Close()
	propNode.DisableAutoTimers = true
	propNode.NowFunc = func() time.Time { return time.Unix(1_800_000_001, 0) }
	propNode.SetValidatorKey(propKP)
	if err := propNode.InitSignStatePath(walTCP, 0); err != nil {
		t.Fatalf("InitSignStatePath TCP: %v", err)
	}
	if err := propNode.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("Start: %v", err)
	}

	obsConn, err := net.DialTimeout("tcp", propNode.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proposer: %v", err)
	}
	defer obsConn.Close()
	if err := completeClientHello(obsConn, "wal-tcp-observer"); err != nil {
		t.Fatalf("observer hello: %v", err)
	}
	waitExamCond(t, 2*time.Second, func() bool { return propNode.PeerCount() == 1 }, "observer connected")

	propDone := make(chan struct{})
	go func() {
		defer close(propDone)
		_, _ = propNode.ProposeBFTBlockOverP2PForRound(0, 1_800_000_001, 200*time.Millisecond)
	}()

	_ = obsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var gotProposal ProposalMsg
	gotMsg := false
	for !gotMsg {
		mt, payload, rerr := readFrame(obsConn)
		if rerr != nil {
			t.Fatalf("readFrame waiting for MsgProposal: %v", rerr)
		}
		if mt == MsgProposal {
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&gotProposal); err != nil {
				t.Fatalf("decode MsgProposal: %v", err)
			}
			gotMsg = true
		}
	}

	// Immediately upon receiving MsgProposal over TCP, WAL on disk MUST already have the proposal persisted!
	diskTCP, err := OpenSignStateStore(walTCP, genHash)
	if err != nil {
		t.Fatalf("OpenSignStateStore upon TCP MsgProposal receipt: %v", err)
	}
	propBlk, err := fromWireBlock(gotProposal.Block)
	if err != nil {
		t.Fatalf("fromWireBlock: %v", err)
	}
	stTCP := diskTCP.State()
	if stTCP.LastHeight != 1 || stTCP.LastRound != 0 || stTCP.LastProposalBlockHash != propBlk.Hash().Hex() {
		t.Fatalf("WAL on disk did not contain proposal before TCP broadcast: got %+v, want proposal hash %s",
			stTCP, propBlk.Hash().Hex())
	}
	<-propDone
}
