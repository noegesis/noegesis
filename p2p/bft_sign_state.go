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

// ErrDoubleSignPrevented is returned when a validator attempts to sign a
// conflicting block hash at an already-signed (Height, Round, Step) or
// regress below its persisted high-water mark (Tendermint priv_validator_state).
var ErrDoubleSignPrevented = errors.New("p2p: double-sign prevented by persisted priv_validator_state")

// ValidatorSignState is the on-disk JSON schema for crash-safe anti-equivocation
// state (modeled after Tendermint/CometBFT priv_validator_state.json).
type ValidatorSignState struct {
	GenesisHashHex string          `json:"genesis_hash"`
	LastHeight     uint64          `json:"last_height"`
	LastRound      uint32          `json:"last_round"`
	LastStep       ledger.VoteType `json:"last_step"`
	LastBlockHash  string          `json:"last_block_hash,omitempty"`
}

// SignStateStore persists the validator's last signed (Height, Round, Step, BlockHash)
// with atomic temp-file + fsync + rename + directory fsync BEFORE emitting any
// BFT vote signature, preventing accidental double-signing after crashes/restarts.
type SignStateStore struct {
	mu          sync.Mutex
	path        string
	genesisHash ncrypto.Hash
	state       ValidatorSignState
}

// OpenSignStateStore loads an existing priv_validator_state.json or initializes
// a fresh state file bound to genesisHash.
func OpenSignStateStore(path string, genesisHash ncrypto.Hash) (*SignStateStore, error) {
	if path == "" {
		return nil, errors.New("p2p: empty sign state path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("p2p: mkdir sign state dir: %w", err)
	}
	st := ValidatorSignState{
		GenesisHashHex: genesisHash.Hex(),
	}
	raw, err := os.ReadFile(path)
	if err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, fmt.Errorf("p2p: parse sign state %s: %w", path, err)
		}
		if st.GenesisHashHex != "" && st.GenesisHashHex != genesisHash.Hex() {
			return nil, fmt.Errorf("p2p: sign state %s genesis %s != chain genesis %s", path, st.GenesisHashHex, genesisHash.Hex())
		}
		st.GenesisHashHex = genesisHash.Hex()
	} else if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("p2p: read sign state %s: %w", path, err)
	}
	return &SignStateStore{
		path:        path,
		genesisHash: genesisHash,
		state:       st,
	}, nil
}

// CheckAndPersistVote checks whether signing (height, round, step, blockHash)
// would violate anti-equivocation monotonicity, and if safe, fsyncs the new
// high-water mark to disk BEFORE returning nil so the caller may sign.
//
// Re-signing the exact same (height, round, step, blockHash) is idempotent.
func (s *SignStateStore) CheckAndPersistVote(height uint64, round uint32, step ledger.VoteType, blockHash ncrypto.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	hashHex := hex.EncodeToString(blockHash[:])
	cur := s.state

	switch {
	case height < cur.LastHeight:
		return fmt.Errorf("%w: height %d < last_height %d", ErrDoubleSignPrevented, height, cur.LastHeight)
	case height == cur.LastHeight:
		if round < cur.LastRound {
			return fmt.Errorf("%w: (h=%d, r=%d) < last_round %d", ErrDoubleSignPrevented, height, round, cur.LastRound)
		}
		if round == cur.LastRound {
			if step < cur.LastStep {
				return fmt.Errorf("%w: (h=%d, r=%d, step=%d) < last_step %d", ErrDoubleSignPrevented, height, round, step, cur.LastStep)
			}
			if step == cur.LastStep {
				if cur.LastBlockHash == hashHex {
					return nil // idempotent re-sign of exact same block
				}
				return fmt.Errorf("%w: conflicting block hash at (h=%d, r=%d, step=%d): already signed %s, refusing %s",
					ErrDoubleSignPrevented, height, round, step, cur.LastBlockHash, hashHex)
			}
		}
	}

	next := ValidatorSignState{
		GenesisHashHex: s.genesisHash.Hex(),
		LastHeight:     height,
		LastRound:      round,
		LastStep:       step,
		LastBlockHash:  hashHex,
	}
	if err := atomicWriteSyncJSON(s.path, next); err != nil {
		return fmt.Errorf("p2p: fsync sign state %s: %w", s.path, err)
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
