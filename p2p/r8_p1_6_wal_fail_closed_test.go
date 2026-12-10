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
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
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
	blkATsOnly, _, err := c.nodes[0].Chain.BuildCandidateBlockForRoundWithExamReport(propKP, 0, 1_800_000_009, nil)
	if err != nil {
		t.Fatalf("build timestamp-only cand: %v", err)
	}
	if blkA.Hash() == blkATsOnly.Hash() {
		t.Fatalf("expected distinct hashes for blkA and blkATsOnly")
	}
	blkAConflict := blkA.Clone()
	blkAConflict.Header.StateRoot[0] ^= 0x55
	signBlockHeader(t, propKP, blkAConflict)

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
	// Round-9 P1 #4 (CometBFT FilePV): timestamp-only diff at same (1, 0) MUST re-emit original signature & block!
	pmTsReemit, err := run2.BuildSignedProposalMsg(0, -1, blkATsOnly, nil)
	if err != nil {
		t.Fatalf("same-(1,0) restart with timestamp-only diff must re-emit original proposal: %v", err)
	}
	if !bytes.Equal(pmTsReemit.ProposerSig, pmA.ProposerSig) {
		t.Fatalf("re-emitted signature on timestamp-only diff must equal original pmA.ProposerSig")
	}
	if _, err := run2.BuildSignedProposalMsg(0, -1, blkA, nil); err != nil {
		t.Fatalf("idempotent re-sign of exact same proposal at SignStepPropose failed: %v", err)
	}
	if _, err := run2.bft.signState.SignAndPersistVote(propKP, run2.Chain.GenesisHash(), 1, 0, ledger.VoteTypePrevote, blkA.Hash()); err != nil {
		t.Fatalf("advancing from SignStepPropose to VoteTypePrevote at (1,0) failed: %v", err)
	}
	if _, err := run2.BuildSignedProposalMsg(0, -1, blkA, nil); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("proposing after already prevoting at (1,0) must fail step regression, got %v", err)
	}
	if _, _, err := run2.bft.signState.SignAndPersistProposal(propKP, run2.Chain.GenesisHash(), 1, -1, blkAConflict); err != nil {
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

type failingWALDirSyncer struct {
	err error
}

func (f failingWALDirSyncer) SyncDir(string) error {
	return f.err
}

func buildR8WALTestChain(t *testing.T) ([]*ncrypto.KeyPair, *ledger.ValidatorSet, *ledger.Chain) {
	t.Helper()
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	for i := 0; i < 4; i++ {
		kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r9-p1-4-wal-val", []byte{byte(i + 1)}))
		if err != nil {
			t.Fatal(err)
		}
		kps[i] = kp
		vals[i] = ledger.Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE,
		}
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	sched := ledger.DefaultTestnetSchedule()
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	chain, err := ledger.NewChainWithCommittee(sched, pol, kps[0], nil, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	return kps, vs, chain
}

// TestR9_P1_4_WALRejectsTxSenderPubKeyFlipAndNonNilQC reproduces the Round-9
// P1 #4 single-byte flip scan audit finding:
//  1. Flipping a byte in blk.Txs[0].SenderPubKey preserves Tx.ID(), TxRoot, and
//     Block.Hash() under Wire v10, yet validateWALBlockStateless MUST call
//     ledger.VerifyTx on every transaction and reject it with ErrSignStateCorrupt.
//  2. Attaching a non-nil QC to a pre-finality WAL block MUST be rejected with
//     ErrSignStateCorrupt.
func TestR9_P1_4_WALRejectsTxSenderPubKeyFlipAndNonNilQC(t *testing.T) {
	dir := t.TempDir()
	kps, vs, chain := buildR8WALTestChain(t)
	genHash := chain.GenesisHash()

	// Build a real signed block containing a real ML-DSA-65 TxTransfer.
	aliceKP, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r9-p1-4", []byte("alice")))
	if err != nil {
		t.Fatal(err)
	}
	bobKP, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("r9-p1-4", []byte("bob")))
	if err != nil {
		t.Fatal(err)
	}
	// Fund Alice in a fresh chain with the same committee.
	sched := ledger.DefaultTestnetSchedule()
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	bals := map[ncrypto.Address]uint64{aliceKP.Address: 100 * protocol.NoetsPerNOE}
	txChain, err := ledger.NewChainWithCommittee(sched, pol, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewTransferTx(aliceKP, bobKP.Address, 1*protocol.NoetsPerNOE, 10_000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := txChain.SubmitTx(tx); err != nil {
		t.Fatalf("SubmitTx: %v", err)
	}
	prop, err := vs.ProposerForRound(1, 0, txChain.TipHash())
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
	blk, err := txChain.BuildCandidateBlock(propKP, 1_800_000_001)
	if err != nil || len(blk.Txs) != 1 {
		t.Fatalf("BuildCandidateBlockWithExam: err=%v txs=%d", err, len(blk.Txs))
	}
	genHash = txChain.GenesisHash()

	// Clean block passes stateless WAL validation.
	if err := validateWALBlockStateless("clean", blk); err != nil {
		t.Fatalf("clean block with real tx failed validateWALBlockStateless: %v", err)
	}

	// Attack 1: Flip a single byte in blk.Txs[0].SenderPubKey (leaving TxRoot & Block.Hash identical!).
	tamperedPub := blk.Clone()
	tamperedPub.Txs[0].SenderPubKey[0] ^= 0x01
	if tamperedPub.Hash() != blk.Hash() {
		t.Fatalf("expected Wire v10 SenderPubKey flip to preserve Block.Hash()")
	}
	if err := validateWALBlockStateless("tampered_tx_pubkey", tamperedPub); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("SenderPubKey single-byte flip MUST fail validateWALBlockStateless with ErrSignStateCorrupt, got %v", err)
	}
	// Persist the tampered block into priv_validator_state.json and verify OpenSignStateStore refuses startup!
	tamperedWire, err := encodeBlockForWAL(tamperedPub)
	if err != nil {
		t.Fatal(err)
	}
	walPath := filepath.Join(dir, "tampered_tx.json")
	st := ValidatorSignState{
		GenesisHashHex:  genHash.Hex(),
		LastHeight:      1,
		LastRound:       0,
		LastStep:        ledger.VoteTypePrevote,
		LastBlockHash:   blk.Hash().Hex(),
		LockedHeight:    1,
		LockedRound:     0,
		LockedBlockHash: blk.Hash().Hex(),
		LockedBlockHex:  hex.EncodeToString(tamperedWire),
		ValidRound:      -1,
	}
	if err := atomicWriteSyncJSON(walPath, st); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSignStateStore(walPath, genHash); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("OpenSignStateStore MUST refuse WAL with tampered tx SenderPubKey, got %v", err)
	}

	// Attack 2: Non-nil QC on pre-finality WAL block MUST be rejected with ErrSignStateCorrupt.
	withQC := blk.Clone()
	withQC.QC = &ledger.QuorumCertificate{
		Height:    1,
		Round:     0,
		BlockHash: blk.Hash(),
	}
	if err := validateWALBlockStateless("non_nil_qc", withQC); !errors.Is(err, ErrSignStateCorrupt) {
		t.Fatalf("non-nil QC on pre-finality WAL block MUST fail with ErrSignStateCorrupt, got %v", err)
	}
}

// TestR9_P1_4_WALPersistFailureTriggersFatalStopWithoutMutatingMemory verifies
// Round-9 P1 #4:
//  1. atomicWriteSyncJSONWithSyncer propagates parent directory fsync errors.
//  2. When PersistLockAndValid / SignAndPersistVote fails inside advanceBFTStateLocked
//     (via handleBFTVote or OnTimeoutPropose), the error is NEVER discarded,
//     in-memory lock/valid state is NOT mutated prior to persistence, and the node
//     triggers an unrecoverable fatal consensus stop (ErrFatalWALPersist).
func TestR9_P1_4_WALPersistFailureTriggersFatalStopWithoutMutatingMemory(t *testing.T) {
	dir := t.TempDir()
	kps, vs, chain := buildR8WALTestChain(t)
	genHash := chain.GenesisHash()

	// 1. Direct dir-fsync failure propagation test.
	fsyncBoom := errors.New("injected parent dir fsync EIO")
	walDirErrPath := filepath.Join(dir, "dir_fsync_fail.json")
	if err := atomicWriteSyncJSONWithSyncer(walDirErrPath, ValidatorSignState{
		GenesisHashHex: genHash.Hex(),
		LockedRound:    -1,
		ValidRound:     -1,
	}, failingWALDirSyncer{err: fsyncBoom}); !errors.Is(err, fsyncBoom) {
		t.Fatalf("atomicWriteSyncJSONWithSyncer MUST return directory fsync error, got %v", err)
	}

	// 2. Wire failing dirSyncer onto a live validator PeerNode and drive Rule 5
	//    (Proposal + >=2/3 Prevotes -> PersistLockAndValid). Memory MUST stay
	//    unlocked and FatalError() MUST record ErrFatalWALPersist!
	node := NewPeerNode("r9-wal-fatal", chain)
	node.SetValidatorKey(kps[0])
	walPath := filepath.Join(dir, "priv_validator_state.json")
	if err := node.InitSignStatePath(walPath, 0); err != nil {
		t.Fatalf("InitSignStatePath: %v", err)
	}
	fatalCh := make(chan error, 1)
	node.OnFatalConsensusError = func(ferr error) {
		select {
		case fatalCh <- ferr:
		default:
		}
	}

	prop, err := vs.ProposerForRound(1, 0, chain.TipHash())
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
	cand, err := chain.BuildCandidateBlock(propKP, 1_800_000_001)
	if err != nil {
		t.Fatal(err)
	}
	blkHash := cand.Hash()

	// Seed proposal & step=StepPrevote and inject directory fsync failure BEFORE Rule 5 fires.
	node.bftMu.Lock()
	node.resetHeightLocked(1)
	node.bft.step = StepPrevote
	node.bft.blocksByHash[blkHash] = cand
	node.bft.proposalsByHR[hrKey{Height: 1, Round: 0}] = &storedProposal{
		Block:     cand,
		BlockHash: blkHash,
		Valid:     true,
		Timely:    true,
	}
	node.bft.signState.dirSyncer = failingWALDirSyncer{err: fsyncBoom}
	node.bftMu.Unlock()

	// Feed 3 valid prevotes (quorum = 3/4) through handleBFTVote -> triggers advanceBFTStateLocked Rule 5.
	for i := 0; i < 3; i++ {
		cv, serr := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypePrevote, blkHash)
		if serr != nil {
			t.Fatal(serr)
		}
		var payload bytes.Buffer
		if err := gob.NewEncoder(&payload).Encode(BFTVoteMsg{
			Height:    1,
			Round:     0,
			VoteType:  ledger.VoteTypePrevote,
			BlockHash: blkHash,
			Vote:      cv,
		}); err != nil {
			t.Fatal(err)
		}
		node.handleBFTVote(nil, MsgPrevote, payload.Bytes())
	}

	// Verify fatal stop fired with ErrFatalWALPersist AND in-memory lock/valid were NOT mutated!
	if ferr := node.FatalError(); !errors.Is(ferr, ErrFatalWALPersist) {
		t.Fatalf("expected FatalError wrapping ErrFatalWALPersist, got %v", ferr)
	}
	select {
	case ferr := <-fatalCh:
		if !errors.Is(ferr, ErrFatalWALPersist) {
			t.Fatalf("OnFatalConsensusError got %v, want ErrFatalWALPersist", ferr)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("OnFatalConsensusError callback did not fire on WAL persist failure")
	}
	node.bftMu.Lock()
	lockedR := node.bft.lockedRound
	validR := node.bft.validRound
	node.bftMu.Unlock()
	if lockedR != -1 || validR != -1 {
		t.Fatalf("in-memory lock/valid state was mutated BEFORE WAL persist succeeded: lockedRound=%d validRound=%d", lockedR, validR)
	}
}

// TestR9_P1_4_SameHRRestartReEmitsOriginalSignatureWhenOnlyTimestampDiffers
// verifies CometBFT FilePV restart re-signing semantics (Round-9 P1 #4):
//  1. A proposer persists (h=1, r=0, SignStepPropose, blk1@T1, signBytes, sig1)
//     to priv_validator_state.json, then crashes and restarts.
//  2. On restart at the exact same (h=1, r=0), when the proposer constructs a
//     candidate block blk2@T2 that differs ONLY in Header.TimestampUnix,
//     SignAndPersistProposal / BuildSignedProposalMsg re-emits the EXACT
//     original blk1@T1 and original sig1 (zero equivocation, full liveness).
//  3. If a non-timestamp header field differs (e.g., StateRoot / TxRoot), it
//     MUST refuse with ErrDoubleSignPrevented.
//  4. Votes at the exact same (h, r, step, blockHash) after restart likewise
//     re-emit the exact persisted LastSignature.
func TestR9_P1_4_SameHRRestartReEmitsOriginalSignatureWhenOnlyTimestampDiffers(t *testing.T) {
	dir := t.TempDir()
	kps, vs, chain := buildR8WALTestChain(t)
	genHash := chain.GenesisHash()
	walPath := filepath.Join(dir, "priv_validator_state.json")

	prop, err := vs.ProposerForRound(1, 0, chain.TipHash())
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

	store1, err := InitSignStateStore(walPath, genHash, 0)
	if err != nil {
		t.Fatal(err)
	}
	blkT1, err := chain.BuildCandidateBlock(propKP, 1_800_000_001)
	if err != nil {
		t.Fatal(err)
	}
	emit1, sig1, err := store1.SignAndPersistProposal(propKP, genHash, 0, -1, blkT1)
	if err != nil {
		t.Fatalf("initial SignAndPersistProposal: %v", err)
	}
	if emit1.Hash() != blkT1.Hash() {
		t.Fatalf("initial emitted block hash mismatch")
	}

	// Simulate crash-restart: reopen priv_validator_state.json from disk!
	store2, err := OpenSignStateStore(walPath, genHash)
	if err != nil {
		t.Fatalf("reopen WAL after proposal crash: %v", err)
	}
	// Candidate with different timestamp T2 = T1 + 7 (all other consensus fields identical).
	blkT2, err := chain.BuildCandidateBlock(propKP, 1_800_000_008)
	if err != nil {
		t.Fatal(err)
	}
	if blkT2.Hash() == blkT1.Hash() {
		t.Fatalf("expected T1 and T2 blocks to have distinct hashes")
	}

	emit2, sig2, err := store2.SignAndPersistProposal(propKP, genHash, 0, -1, blkT2)
	if err != nil {
		t.Fatalf("same-(h,r) restart with timestamp-only difference MUST re-emit original signature, got err: %v", err)
	}
	if emit2.Hash() != blkT1.Hash() || emit2.Header.TimestampUnix != blkT1.Header.TimestampUnix {
		t.Fatalf("expected original persisted block T1 (%s, ts=%d), got (%s, ts=%d)",
			blkT1.Hash().Short(), blkT1.Header.TimestampUnix, emit2.Hash().Short(), emit2.Header.TimestampUnix)
	}
	if !bytes.Equal(sig2, sig1) {
		t.Fatalf("re-emitted proposal signature must match original persisted signature byte-for-byte")
	}

	// Non-timestamp header mutation at same (h=1, r=0) MUST be refused with ErrDoubleSignPrevented!
	blkConflict := blkT1.Clone()
	blkConflict.Header.StateRoot[0] ^= 0xFF
	sigConf, err := propKP.SignDeterministic(ledger.ContextBlock, blkConflict.Header.Encode())
	if err != nil {
		t.Fatal(err)
	}
	blkConflict.ProposerSig = sigConf
	if _, _, err := store2.SignAndPersistProposal(propKP, genHash, 0, -1, blkConflict); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("conflicting non-timestamp proposal at same (h,r) MUST fail with ErrDoubleSignPrevented, got %v", err)
	}

	// Same-(h, r, step, blockHash) vote re-emission after crash-restart returns exact persisted LastSignature.
	v1, err := store2.SignAndPersistVote(propKP, genHash, 1, 0, ledger.VoteTypePrevote, blkT1.Hash())
	if err != nil {
		t.Fatalf("SignAndPersistVote: %v", err)
	}
	store3, err := OpenSignStateStore(walPath, genHash)
	if err != nil {
		t.Fatalf("reopen WAL after prevote crash: %v", err)
	}
	v2, err := store3.SignAndPersistVote(propKP, genHash, 1, 0, ledger.VoteTypePrevote, blkT1.Hash())
	if err != nil {
		t.Fatalf("idempotent vote re-emit after restart failed: %v", err)
	}
	if !bytes.Equal(v1.Signature, v2.Signature) {
		t.Fatalf("re-emitted vote signature did not match persisted LastSignature")
	}
	if _, err := store3.SignAndPersistVote(propKP, genHash, 1, 0, ledger.VoteTypePrevote, blkT2.Hash()); !errors.Is(err, ErrDoubleSignPrevented) {
		t.Fatalf("conflicting prevote hash after restart MUST fail with ErrDoubleSignPrevented, got %v", err)
	}
}

// TestR10_P0_3_SignStateStorePermanentLockoutAndProposalQCRefusal verifies
// Round-10 P0 #3: once SignStateStore hits a disk/fsync failure it permanently
// latches fatalErr and refuses all subsequent signing even if disk recovers,
// and processProposalMsg rejects proposals carrying a non-nil QC at entry.
func TestR10_P0_3_SignStateStorePermanentLockoutAndProposalQCRefusal(t *testing.T) {
	dir := t.TempDir()
	kps, vs, chain := buildR8WALTestChain(t)
	genHash := chain.GenesisHash()
	propKP := auditR10BProposerKP(t, kps, vs, chain)

	// 1. Direct SignStateStore permanent lockout after transient EIO.
	walPath := filepath.Join(dir, "lockout_pv.json")
	st, err := InitSignStateStore(walPath, genHash, 0)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := chain.BuildCandidateBlock(propKP, 1_800_000_001)
	if err != nil {
		t.Fatal(err)
	}
	st.dirSyncer = failingWALDirSyncer{err: errors.New("transient EIO")}
	if _, _, err := st.SignAndPersistProposal(propKP, genHash, 0, -1, blk); !errors.Is(err, ErrFatalWALPersist) {
		t.Fatalf("expected ErrFatalWALPersist on EIO, got %v", err)
	}
	// Disk recovers: SignStateStore MUST remain permanently locked out.
	st.dirSyncer = nil
	if _, _, err := st.SignAndPersistProposal(propKP, genHash, 0, -1, blk); !errors.Is(err, ErrFatalWALPersist) {
		t.Fatalf("SignAndPersistProposal must stay locked out after fatal persist, got %v", err)
	}
	if _, err := st.SignAndPersistVote(propKP, genHash, 1, 0, ledger.VoteTypePrevote, blk.Hash()); !errors.Is(err, ErrFatalWALPersist) {
		t.Fatalf("SignAndPersistVote must stay locked out after fatal persist, got %v", err)
	}
	if st.FatalError() == nil {
		t.Fatal("expected non-nil SignStateStore.FatalError()")
	}

	// 2. processProposalMsg rejects ProposalMsg whose block carries junk QC at entry.
	node := NewPeerNode("r10-prop-qc-entry", chain)
	node.SetValidatorKey(kps[0])
	if err := node.InitSignStatePath(filepath.Join(dir, "entry_pv.json"), 0); err != nil {
		t.Fatal(err)
	}
	pm, err := node.BuildSignedProposalMsg(0, -1, blk, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Relay attaches junk QC to the wire block without invalidating ProposerSig.
	junkBlk := blk.Clone()
	junkBlk.QC = &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: blk.Hash()}
	wb, err := toWireBlock(junkBlk)
	if err != nil {
		t.Fatal(err)
	}
	pm.Block = wb

	recv := NewPeerNode("r10-prop-qc-recv", chain)
	recv.SetValidatorKey(kps[1])
	if err := recv.InitSignStatePath(filepath.Join(dir, "recv_pv.json"), 0); err != nil {
		t.Fatal(err)
	}
	recv.processProposalMsg(nil, pm)
	recv.bftMu.Lock()
	_, stored := recv.bft.proposalsByHR[hrKey{Height: 1, Round: 0}]
	rej := recv.bft.rejectedProposals
	recv.bftMu.Unlock()
	if stored || rej == 0 {
		t.Fatalf("proposal with junk QC must be rejected at processProposalMsg entry: stored=%v rejected=%d", stored, rej)
	}
}
