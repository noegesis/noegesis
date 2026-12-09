package p2p

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

var (
	// ErrDoubleSignPrevented is returned when a validator attempts to sign a
	// conflicting block hash for the same (Height, Round, Step) or regress below
	// its persisted high-water mark (Tendermint priv_validator_state).
	ErrDoubleSignPrevented = errors.New("p2p: double-sign prevented by persisted priv_validator_state")

	// ErrSignStateMissing is returned when priv_validator_state.json does not
	// exist. A validator MUST NOT silently start from height 0 without an
	// explicit operator init (P0 #2).
	ErrSignStateMissing = errors.New("p2p: priv_validator_state.json missing (run explicit init-validator-state before starting validator)")

	// ErrSignStateAlreadyExists is returned when InitSignStateStore is invoked
	// on an existing WAL file, preventing accidental watermark reset.
	ErrSignStateAlreadyExists = errors.New("p2p: priv_validator_state.json already exists")

	// ErrSignStateRequired is returned when a validator attempts to sign a BFT
	// vote without a persisted WAL (e.g., empty DataDir).
	ErrSignStateRequired = errors.New("p2p: refusing to sign BFT vote without persisted priv_validator_state WAL (non-empty DataDir required)")

	// ErrSignStateCorrupt is returned when priv_validator_state.json contains an
	// undecodable block body, a block whose canonical hash or height disagrees with
	// its committed LockedBlockHash/ValidBlockHash, or inconsistent hash/round fields.
	// Validators MUST refuse startup rather than silently downgrading WAL state (Round-7 P1 #4).
	ErrSignStateCorrupt = errors.New("p2p: corrupted priv_validator_state WAL")
)

// ValidatorSignState is the on-disk JSON schema for crash-safe Tendermint Wire v8
// anti-equivocation & Proof-of-Lock persistence (SPEC-003 §3.6 & §4.5.3).
type ValidatorSignState struct {
	GenesisHashHex       string              `json:"genesis_hash"`
	LastHeight           uint64              `json:"last_height"`
	LastRound            uint32              `json:"last_round"`
	LastStep             ledger.VoteType     `json:"last_step"`
	LastBlockHash        string              `json:"last_block_hash,omitempty"`
	LastPrevoteRound     uint32              `json:"last_prevote_round,omitempty"`
	LastPrevoteBlockHash string              `json:"last_prevote_block_hash,omitempty"`
	LockedHeight         uint64              `json:"locked_height,omitempty"`
	LockedRound          int64               `json:"locked_round"`
	LockedBlockHash      string              `json:"locked_block_hash,omitempty"`
	LockedBlockHex       string              `json:"locked_block_hex,omitempty"`
	ValidHeight          uint64              `json:"valid_height,omitempty"`
	ValidRound           int64               `json:"valid_round"`
	ValidBlockHash       string              `json:"valid_block_hash,omitempty"`
	ValidBlockHex        string              `json:"valid_block_hex,omitempty"`
	ValidPOLPrevotes     []ledger.CommitVote `json:"valid_pol_prevotes,omitempty"`
	SkippedHeight        bool                `json:"skipped_height,omitempty"` // Set by explicit init to skip the in-progress height
}

// SignStateStore persists the validator's last signed (Height, Round, Step, BlockHash)
// and active Tendermint lock (LockedHeight, LockedRound, LockedBlockHash) with
// atomic temp-file + fsync + rename + directory fsync BEFORE emitting any BFT
// vote signature, preventing accidental equivocation or lock loss across restarts.
type SignStateStore struct {
	mu          sync.Mutex
	path        string
	genesisHash ncrypto.Hash
	state       ValidatorSignState
}

// OpenSignStateStore strictly loads an existing priv_validator_state.json bound
// to genesisHash. If the WAL file is missing, it returns ErrSignStateMissing
// instead of silently resetting to height 0 (P0 #2).
func OpenSignStateStore(path string, genesisHash ncrypto.Hash) (*SignStateStore, error) {
	if path == "" {
		return nil, ErrSignStateRequired
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrSignStateMissing, path)
		}
		return nil, fmt.Errorf("p2p: read sign state %s: %w", path, err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty sign state file %s", ErrSignStateMissing, path)
	}
	var st ValidatorSignState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("p2p: parse sign state %s: %w", path, err)
	}
	if st.GenesisHashHex == "" || st.GenesisHashHex != genesisHash.Hex() {
		return nil, fmt.Errorf("p2p: sign state %s genesis %q != chain genesis %s", path, st.GenesisHashHex, genesisHash.Hex())
	}
	if err := validateWALSignState(&st); err != nil {
		return nil, fmt.Errorf("p2p: sign state %s: %w", path, err)
	}
	return &SignStateStore{
		path:        path,
		genesisHash: genesisHash,
		state:       st,
	}, nil
}

func decodeWALHashHex(field, hexStr string) (ncrypto.Hash, error) {
	raw, err := hex.DecodeString(hexStr)
	if err != nil || len(raw) != 32 {
		return ncrypto.Hash{}, fmt.Errorf("%w: invalid %s %q", ErrSignStateCorrupt, field, hexStr)
	}
	var h ncrypto.Hash
	copy(h[:], raw)
	return h, nil
}

func decodeAndVerifyWALBlock(field, blockHex string, expectedHeight uint64, expectedHash ncrypto.Hash) (*ledger.Block, error) {
	blkBytes, err := hex.DecodeString(blockHex)
	if err != nil {
		return nil, fmt.Errorf("%w: %s invalid hex: %v", ErrSignStateCorrupt, field, err)
	}
	blk, err := decodeBlockFromWAL(blkBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %s decode failed: %v", ErrSignStateCorrupt, field, err)
	}
	if blk.Header.Height != expectedHeight {
		return nil, fmt.Errorf("%w: %s height %d != committed height %d", ErrSignStateCorrupt, field, blk.Header.Height, expectedHeight)
	}
	if got := blk.Hash(); got != expectedHash {
		return nil, fmt.Errorf("%w: %s hash %s != committed hash %s", ErrSignStateCorrupt, field, got.Hex(), expectedHash.Hex())
	}
	return blk, nil
}

// validateWALSignState strictly verifies every persisted hash and block payload
// in priv_validator_state.json at startup (Round-7 P1 #4). Any decode error,
// block-body/hash mismatch, height mismatch, or missing distinct valid block
// body fails with ErrSignStateCorrupt instead of silently downgrading.
func validateWALSignState(st *ValidatorSignState) error {
	if st.LastBlockHash != "" {
		if _, err := decodeWALHashHex("last_block_hash", st.LastBlockHash); err != nil {
			return err
		}
	}
	if st.LastPrevoteBlockHash != "" {
		if _, err := decodeWALHashHex("last_prevote_block_hash", st.LastPrevoteBlockHash); err != nil {
			return err
		}
	}

	var lockedHash ncrypto.Hash
	var lockedBlk *ledger.Block
	if st.LockedHeight == 0 {
		if st.LockedBlockHash != "" || st.LockedBlockHex != "" {
			return fmt.Errorf("%w: locked block metadata present with locked_height=0", ErrSignStateCorrupt)
		}
		st.LockedRound = -1
	} else {
		if st.LockedRound < 0 {
			return fmt.Errorf("%w: locked_height=%d with negative locked_round=%d", ErrSignStateCorrupt, st.LockedHeight, st.LockedRound)
		}
		var err error
		lockedHash, err = decodeWALHashHex("locked_block_hash", st.LockedBlockHash)
		if err != nil {
			return err
		}
		if st.LockedBlockHex != "" {
			lockedBlk, err = decodeAndVerifyWALBlock("locked_block_hex", st.LockedBlockHex, st.LockedHeight, lockedHash)
			if err != nil {
				return err
			}
		}
	}

	if st.ValidHeight == 0 {
		if st.ValidBlockHash != "" || st.ValidBlockHex != "" || len(st.ValidPOLPrevotes) > 0 {
			return fmt.Errorf("%w: valid block metadata present with valid_height=0", ErrSignStateCorrupt)
		}
		st.ValidRound = -1
	} else {
		if st.ValidRound < 0 {
			return fmt.Errorf("%w: valid_height=%d with negative valid_round=%d", ErrSignStateCorrupt, st.ValidHeight, st.ValidRound)
		}
		validHash, err := decodeWALHashHex("valid_block_hash", st.ValidBlockHash)
		if err != nil {
			return err
		}
		if st.ValidBlockHex != "" {
			if _, err := decodeAndVerifyWALBlock("valid_block_hex", st.ValidBlockHex, st.ValidHeight, validHash); err != nil {
				return err
			}
		} else {
			// Single-copy WAL deduplication (Round-7 P1 #4): ValidBlockHex may be
			// omitted ONLY when ValidHeight/ValidBlockHash matches LockedHeight/
			// LockedBlockHash and the single verified block body is in LockedBlockHex.
			if !(st.LockedHeight == st.ValidHeight && st.LockedBlockHash == st.ValidBlockHash && lockedBlk != nil) {
				return fmt.Errorf("%w: valid_height=%d missing valid_block_hex without matching locked_block_hex", ErrSignStateCorrupt, st.ValidHeight)
			}
		}
	}
	return nil
}

// InitSignStateStore explicitly creates and fsyncs a new priv_validator_state.json
// bound to genesisHash. It refuses to overwrite an existing WAL file.
//
// When skipThroughHeight > 0 (required when recovering a validator on a live
// chain whose tip is H, passing skipThroughHeight = H + 1), the WAL marks
// LastHeight = skipThroughHeight with SkippedHeight = true so the validator
// refuses to sign the in-progress height and resumes safely at skipThroughHeight + 1.
// Pass skipThroughHeight = 0 only for brand-new genesis initialization (tip == 0).
func InitSignStateStore(path string, genesisHash ncrypto.Hash, skipThroughHeight uint64) (*SignStateStore, error) {
	if path == "" {
		return nil, ErrSignStateRequired
	}
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrSignStateAlreadyExists, path)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("p2p: stat sign state %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("p2p: mkdir sign state dir: %w", err)
	}
	st := ValidatorSignState{
		GenesisHashHex: genesisHash.Hex(),
		LastHeight:     skipThroughHeight,
		LockedRound:    -1,
		ValidRound:     -1,
		SkippedHeight:  skipThroughHeight > 0,
	}
	if skipThroughHeight > 0 {
		st.LastRound = ^uint32(0)
		st.LastStep = ledger.VoteTypeCommit
	}
	if err := atomicWriteSyncJSON(path, st); err != nil {
		return nil, fmt.Errorf("p2p: fsync init sign state %s: %w", path, err)
	}
	return &SignStateStore{
		path:        path,
		genesisHash: genesisHash,
		state:       st,
	}, nil
}

// State returns a deep-copied snapshot of the persisted ValidatorSignState.
func (s *SignStateStore) State() ValidatorSignState {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.state
	if len(s.state.ValidPOLPrevotes) > 0 {
		cp.ValidPOLPrevotes = make([]ledger.CommitVote, len(s.state.ValidPOLPrevotes))
		for i, v := range s.state.ValidPOLPrevotes {
			v.Signature = append([]byte(nil), v.Signature...)
			cp.ValidPOLPrevotes[i] = v
		}
	}
	return cp
}

// GenesisHash returns the chain genesis hash this WAL is bound to.
func (s *SignStateStore) GenesisHash() ncrypto.Hash {
	if s == nil {
		return ncrypto.Hash{}
	}
	return s.genesisHash
}

// CheckAndPersistVote checks whether signing (height, round, step, blockHash)
// is safe under Tendermint Wire v8 anti-equivocation rules, and if safe, fsyncs
// the new high-water mark to disk BEFORE returning nil so the caller may sign.
//
// Tendermint v8 invariant:
//   - Height MUST NOT regress below LastHeight.
//   - On LastHeight, if SkippedHeight is set, signing is refused.
//   - On LastHeight, Round MUST NOT regress below LastRound.
//   - On (LastHeight, LastRound), Step MUST NOT regress below LastStep, and
//     signing a conflicting BlockHash at the exact same (Height, Round, Step)
//     is refused with ErrDoubleSignPrevented.
//   - Advancing to a higher Round at the same Height IS permitted (supporting
//     Tendermint POL unlock and nil-vote progression across rounds).
func (s *SignStateStore) CheckAndPersistVote(height uint64, round uint32, step ledger.VoteType, blockHash ncrypto.Hash) error {
	if s == nil {
		return ErrSignStateRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	hashHex := hex.EncodeToString(blockHash[:])
	cur := s.state

	switch {
	case height < cur.LastHeight:
		return fmt.Errorf("%w: height %d < last_height %d", ErrDoubleSignPrevented, height, cur.LastHeight)
	case height == cur.LastHeight:
		if cur.SkippedHeight {
			return fmt.Errorf("%w: height %d was explicitly skipped by init-validator-state; wait for height %d",
				ErrDoubleSignPrevented, height, cur.LastHeight+1)
		}
		if round < cur.LastRound {
			return fmt.Errorf("%w: (h=%d, r=%d) < last_round %d", ErrDoubleSignPrevented, height, round, cur.LastRound)
		}
		if round == cur.LastRound {
			if step < cur.LastStep {
				return fmt.Errorf("%w: (h=%d, r=%d, step=%d) < last_step %d", ErrDoubleSignPrevented, height, round, step, cur.LastStep)
			}
			if step == cur.LastStep {
				if cur.LastBlockHash != "" && cur.LastBlockHash != hashHex {
					return fmt.Errorf("%w: conflicting block hash at (h=%d, r=%d, step=%d) prev=%s refused=%s",
						ErrDoubleSignPrevented, height, round, step, cur.LastBlockHash, hashHex)
				}
				if cur.LastBlockHash == hashHex {
					return nil // idempotent re-sign of exact same (h, r, step, hash)
				}
			}
		}
	}

	next := ValidatorSignState{
		GenesisHashHex:       s.genesisHash.Hex(),
		LastHeight:           height,
		LastRound:            round,
		LastStep:             step,
		LastBlockHash:        hashHex,
		LastPrevoteRound:     cur.LastPrevoteRound,
		LastPrevoteBlockHash: cur.LastPrevoteBlockHash,
		LockedHeight:         cur.LockedHeight,
		LockedRound:          cur.LockedRound,
		LockedBlockHash:      cur.LockedBlockHash,
		LockedBlockHex:       cur.LockedBlockHex,
		ValidHeight:          cur.ValidHeight,
		ValidRound:           cur.ValidRound,
		ValidBlockHash:       cur.ValidBlockHash,
		ValidBlockHex:        cur.ValidBlockHex,
		ValidPOLPrevotes:     cur.ValidPOLPrevotes,
		SkippedHeight:        false,
	}
	if height > cur.LastHeight {
		next.LockedHeight = 0
		next.LockedRound = -1
		next.LockedBlockHash = ""
		next.LockedBlockHex = ""
		next.ValidHeight = 0
		next.ValidRound = -1
		next.ValidBlockHash = ""
		next.ValidBlockHex = ""
		next.ValidPOLPrevotes = nil
		next.LastPrevoteRound = 0
		next.LastPrevoteBlockHash = ""
	}
	if step == ledger.VoteTypePrevote {
		next.LastPrevoteRound = round
		next.LastPrevoteBlockHash = hashHex
	} else if round > cur.LastRound {
		next.LastPrevoteRound = 0
		next.LastPrevoteBlockHash = ""
	}
	if err := atomicWriteSyncJSON(s.path, next); err != nil {
		return fmt.Errorf("p2p: fsync sign state %s: %w", s.path, err)
	}
	s.state = next
	return nil
}

// PersistLock atomically fsyncs the validator's Tendermint Proof-of-Lock state
// (LockedHeight, LockedRound, LockedBlockHash) so a crash-restart restores the
// exact lock before participating in subsequent rounds at height.
func (s *SignStateStore) PersistLock(height uint64, lockedRound int64, lockedBlockHash ncrypto.Hash) error {
	return s.PersistLockAndValid(height, true, lockedRound, lockedBlockHash, nil, -1, ncrypto.Hash{}, nil, nil)
}

// PersistLockAndValid atomically fsyncs the validator's Tendermint Proof-of-Lock
// (lockedValue, lockedRound) and ValidValue (validValue, validRound, validPOL)
// including full canonical WireBlock bytes so a crash-restart after locking
// retains the proposal block body for both direct commit and POL re-proposal
// (CometBFT WAL block persistence, SPEC-003 §3.6 & §4.5.3).
func (s *SignStateStore) PersistLockAndValid(
	height uint64,
	updateLock bool,
	lockedRound int64,
	lockedBlockHash ncrypto.Hash,
	lockedBlockWire []byte,
	validRound int64,
	validBlockHash ncrypto.Hash,
	validBlockWire []byte,
	validPOL []ledger.CommitVote,
) error {
	if s == nil {
		return ErrSignStateRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur := s.state
	next := cur

	// If Valid previously shared LockedBlockHex (single-copy dedup) and updateLock
	// is about to overwrite or clear LockedBlockHex, materialize ValidBlockHex first
	// so the existing valid block body is never lost.
	if updateLock &&
		cur.ValidHeight > 0 && cur.ValidBlockHash != "" && cur.ValidBlockHex == "" &&
		cur.LockedHeight == cur.ValidHeight && cur.LockedBlockHash == cur.ValidBlockHash &&
		cur.LockedBlockHex != "" {
		next.ValidBlockHex = cur.LockedBlockHex
	}

	if updateLock {
		if lockedRound >= 0 && !lockedBlockHash.IsZero() {
			next.LockedHeight = height
			next.LockedRound = lockedRound
			next.LockedBlockHash = hex.EncodeToString(lockedBlockHash[:])
			if len(lockedBlockWire) > 0 {
				next.LockedBlockHex = hex.EncodeToString(lockedBlockWire)
			} else {
				next.LockedBlockHex = ""
			}
		} else {
			next.LockedHeight = 0
			next.LockedRound = -1
			next.LockedBlockHash = ""
			next.LockedBlockHex = ""
		}
	}
	if validRound >= 0 && !validBlockHash.IsZero() {
		next.ValidHeight = height
		next.ValidRound = validRound
		next.ValidBlockHash = hex.EncodeToString(validBlockHash[:])
		if len(validBlockWire) > 0 {
			next.ValidBlockHex = hex.EncodeToString(validBlockWire)
		} else {
			next.ValidBlockHex = ""
		}
		if len(validPOL) > 0 {
			polCopy := make([]ledger.CommitVote, len(validPOL))
			for i, v := range validPOL {
				v.Signature = append([]byte(nil), v.Signature...)
				polCopy[i] = v
			}
			next.ValidPOLPrevotes = polCopy
		} else {
			next.ValidPOLPrevotes = nil
		}
	}

	// Single-copy WAL deduplication (Round-7 P1 #4): when Locked and Valid point
	// to the exact same block at the same height, store the block body once in
	// LockedBlockHex and omit ValidBlockHex.
	if next.LockedHeight > 0 && next.ValidHeight == next.LockedHeight &&
		next.LockedBlockHash != "" && next.LockedBlockHash == next.ValidBlockHash {
		if next.LockedBlockHex == "" && next.ValidBlockHex != "" {
			next.LockedBlockHex = next.ValidBlockHex
		}
		next.ValidBlockHex = ""
	}

	if err := atomicWriteSyncJSON(s.path, next); err != nil {
		return fmt.Errorf("p2p: fsync lock/valid state %s: %w", s.path, err)
	}
	s.state = next
	return nil
}

func atomicWriteSyncJSON(path string, v ValidatorSignState) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}
