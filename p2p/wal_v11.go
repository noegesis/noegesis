package p2p

import (
	"bytes"
	"encoding/gob"
	"encoding/hex"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// Both codecs share the same durable height/round/step checks. The store
// selects its codec at open time, never from bytes supplied by a peer.
type walProposal struct {
	legacy *ledger.Block
	v11    *wireBlockV11
	header ledger.BlockHeaderV11
}

func (b *walProposal) coordinates() (uint64, ncrypto.Hash) {
	if b.v11 != nil {
		return b.header.Height, b.header.Hash()
	}
	return b.legacy.Header.Height, b.legacy.Hash()
}

func (b *walProposal) timestampOnly(other *walProposal) bool {
	if b.v11 == nil {
		return blocksDifferOnlyByTimestamp(b.legacy, other.legacy)
	}
	h := b.header
	h.TimestampUnix = other.header.TimestampUnix
	return h == other.header
}

func (b *walProposal) encode() ([]byte, error) {
	if b.v11 == nil {
		if err := validateWALBlockStateless("last_proposal_block_hex", b.legacy); err != nil {
			return nil, err
		}
		return encodeBlockForWAL(b.legacy)
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(b.v11); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodePendingBlockV11(raw []byte) (*wireBlockV11, error) {
	r := bytes.NewReader(raw)
	var b wireBlockV11
	if err := gob.NewDecoder(r).Decode(&b); err != nil || r.Len() != 0 || b.QC != nil {
		return nil, ErrSignStateCorrupt
	}
	return &b, nil
}

func decodeWALProposal(v11 bool, field, blockHex string, height uint64, hash ncrypto.Hash) (*walProposal, error) {
	if !v11 {
		blk, err := decodeAndVerifyWALBlock(field, blockHex, height, hash)
		if err != nil {
			return nil, err
		}
		return &walProposal{legacy: blk}, nil
	}
	invalid := fmt.Errorf("%w: %s invalid v11 block at height %d", ErrSignStateCorrupt, field, height)
	raw, err := hex.DecodeString(blockHex)
	if err != nil {
		return nil, invalid
	}
	b, err := decodePendingBlockV11(raw)
	if err != nil {
		return nil, invalid
	}
	h, err := ledger.DecodeBlockHeaderV11(b.Header)
	if err != nil || h.Height != height || h.Hash() != hash || h.Height == 0 || h.Round > ledger.MaxBFTRound {
		return nil, invalid
	}
	// This first pass checks only the stored bytes. The trusted epoch slot
	// and committee are checked against the replayed predecessor on recovery.
	var view blockViewV11
	if b.ExamPayload != nil || len(b.NoExamCertificate) > 0 {
		view.examSlot = &ledger.ExamSlotV11{Epoch: h.Epoch, FutureBlockHash: h.PrevHash, TechTestnet: len(b.NoExamCertificate) > 0}
	}
	if _, err := view.verifyBody(h, b); err != nil {
		return nil, invalid
	}
	return &walProposal{v11: b, header: h}, nil
}

// OpenSignStateStoreV11 checks the pending height against certified history
// before a validator may restore its lock or reuse a persisted signature.
func OpenSignStateStoreV11(path string, state *ledger.ExecutionStateV11, key *ncrypto.KeyPair) (*SignStateStore, error) {
	if state == nil || key == nil || state.State.Committee == nil || state.State.Committee.Validators == nil {
		return nil, ErrSignStateRequired
	}
	store, err := openSignStateStore(path, state.GenesisHash(), true)
	if err != nil {
		return nil, err
	}
	st := store.State()
	active := state.Height() + 1
	if st.LastHeight > active || st.LockedHeight > active || st.ValidHeight > active {
		return nil, ErrSignStateCorrupt
	}
	if st.LastHeight == active && !st.SkippedHeight {
		hash, err := decodeWALHashHex("last_block_hash", st.LastBlockHash)
		if err != nil || st.LastRound > ledger.MaxBFTRound {
			return nil, ErrSignStateCorrupt
		}
		var expected []byte
		context := ledger.ContextBFTCommit
		if st.LastStep == SignStepPropose {
			if st.LastProposalBlockHex == "" || st.LastProposalBlockHash != st.LastBlockHash || st.LastProposalRound != st.LastRound {
				return nil, ErrSignStateCorrupt
			}
			context = ledger.ContextBFTProposal
			expected = ledger.BFTProposalSignBytes(state.GenesisHash(), active, st.LastRound, st.LastProposalValidRound, hash)
		} else {
			expected = ledger.BFTVoteSignBytes(state.GenesisHash(), active, st.LastRound, st.LastStep, hash)
		}
		saved, _ := hex.DecodeString(st.LastSignBytesHex)
		sig, _ := hex.DecodeString(st.LastSignatureHex)
		if !bytes.Equal(saved, expected) || ncrypto.Verify(key.PublicKeyBytes(), context, saved, sig) != nil {
			return nil, ErrSignStateCorrupt
		}
	}
	if st.LastHeight == active && st.LastPrevoteBlockHash != "" {
		hash, err := decodeWALHashHex("last_prevote_block_hash", st.LastPrevoteBlockHash)
		saved, _ := hex.DecodeString(st.LastPrevoteSignBytesHex)
		sig, _ := hex.DecodeString(st.LastPrevoteSignatureHex)
		expected := ledger.BFTVoteSignBytes(state.GenesisHash(), active, st.LastPrevoteRound, ledger.VoteTypePrevote, hash)
		if err != nil || st.LastPrevoteRound != st.LastRound || !bytes.Equal(saved, expected) ||
			ncrypto.Verify(key.PublicKeyBytes(), ledger.ContextBFTCommit, saved, sig) != nil {
			return nil, ErrSignStateCorrupt
		}
	}
	if st.LastHeight == active && st.LastProposalBlockHex != "" {
		if err := checkPendingWALBlockV11(state, "last_proposal_block_hex", st.LastProposalBlockHex, st.LastProposalBlockHash); err != nil {
			return nil, err
		}
	}
	if st.LockedHeight == active {
		if err := checkPendingWALBlockV11(state, "locked_block_hex", st.LockedBlockHex, st.LockedBlockHash); err != nil {
			return nil, err
		}
	}
	if st.ValidHeight == active {
		if st.ValidBlockHex != "" {
			if err := checkPendingWALBlockV11(state, "valid_block_hex", st.ValidBlockHex, st.ValidBlockHash); err != nil {
				return nil, err
			}
		}
		hash, err := decodeWALHashHex("valid_block_hash", st.ValidBlockHash)
		if err != nil || ledger.VerifyPOLPrevotes(state.State.Committee.Validators, state.GenesisHash(), active, st.ValidRound, hash, st.ValidPOLPrevotes) != nil {
			return nil, ErrSignStateCorrupt
		}
	}
	return store, nil
}

func checkPendingWALBlockV11(state *ledger.ExecutionStateV11, field, blockHex, hashHex string) error {
	hash, err := decodeWALHashHex(field, hashHex)
	if err != nil {
		return err
	}
	blk, err := decodeWALProposal(true, field, blockHex, state.Height()+1, hash)
	if err != nil {
		return err
	}
	if err := checkUncommittedV11(state, blk.header, blk.v11); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrSignStateCorrupt, field, err)
	}
	return nil
}

func checkUncommittedV11(state *ledger.ExecutionStateV11, h ledger.BlockHeaderV11, b *wireBlockV11) error {
	body, err := executionViewV11(state).verifyBody(h, b)
	if err != nil {
		return err
	}
	_, err = (&syncRuntimeV11{state: state}).prepare(h, body, b)
	return err
}

// Validate the exact candidate without holding the vote lock. Only the
// final round check and the durable signature need to exclude a step change.
func (s *SignStateStore) prepareProposalV11(state *ledger.ExecutionStateV11, key *ncrypto.KeyPair, b *wireBlockV11, round uint32, validRound int64, pol []ledger.CommitVote) (*walProposal, error) {
	if s == nil || !s.wireV11 || key == nil || state == nil || b == nil {
		return nil, ErrSignStateRequired
	}
	view := executionViewV11(state)
	vs := view.committee.Validators
	h, err := b.votingHeader(len(vs.Validators))
	if err != nil {
		return nil, err
	}
	if err := checkUncommittedV11(state, h, b); err != nil {
		return nil, err
	}
	prop, err := vs.ProposerForRound(h.Height, round, view.tip.Hash())
	if err != nil || prop.Address != key.Address || round > ledger.MaxBFTRound || validRound < -1 || validRound >= int64(round) {
		return nil, ledger.ErrUnexpectedProposer
	}
	if validRound == -1 {
		if len(pol) != 0 || h.Round != round || h.Proposer != key.Address {
			return nil, ledger.ErrInvalidBlock
		}
	} else if h.Round > uint32(validRound) || ledger.VerifyPOLPrevotes(vs, view.genesis, h.Height, validRound, h.Hash(), pol) != nil {
		return nil, ledger.ErrInvalidBlock
	}
	return &walProposal{v11: b, header: h}, nil
}

func (s *SignStateStore) signPreparedProposalV11(state *ledger.ExecutionStateV11, key *ncrypto.KeyPair, prepared *walProposal, round uint32, validRound int64, pol []ledger.CommitVote) (*proposalMsgV11, error) {
	h := prepared.header
	// Re-emission also checks the stored block against today's limit.
	emit, sig, err := s.signAndPersistProposal(key, state.GenesisHash(), round, validRound, prepared)
	if err != nil {
		return nil, err
	}
	if _, err := emit.v11.checkProposal(len(state.State.Committee.Validators.Validators)); err != nil {
		return nil, err
	}
	return &proposalMsgV11{Height: h.Height, Round: round, ValidRound: validRound, Block: emit.v11,
		POLPrevotes: pol, Proposer: key.Address, ProposerPubKey: key.PublicKeyBytes(), ProposerSig: sig}, nil
}
