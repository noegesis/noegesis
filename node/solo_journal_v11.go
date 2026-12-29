package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

const soloJournalNameV11 = "solo-proposer-v11"
const soloJournalPrefixV11 = 32 + 32 + 8 + 32

// The caller holds the data directory lock. Every update replaces one
// complete record, including the exact frame later published to the log.
type soloJournalV11 struct {
	dir      string
	genesis  ncrypto.Hash
	proposer ncrypto.Address
	height   uint64
	hash     ncrypto.Hash
}

func newSoloJournalV11(dir string, state *ledger.ExecutionStateV11) *soloJournalV11 {
	return &soloJournalV11{dir: dir, genesis: state.GenesisHash(), proposer: state.State.Committee.SoloProposer, hash: state.GenesisHash()}
}

func (j *soloJournalV11) encode(height uint64, hash ncrypto.Hash, frame []byte) []byte {
	raw := make([]byte, 0, soloJournalPrefixV11+len(frame)+sha256.Size)
	raw = append(raw, j.genesis[:]...)
	raw = append(raw, j.proposer[:]...)
	raw = binary.BigEndian.AppendUint64(raw, height)
	raw = append(raw, hash[:]...)
	raw = append(raw, frame...)
	checksum := sha256.Sum256(raw)
	return append(raw, checksum[:]...)
}

func (j *soloJournalV11) initialize() error {
	created, err := publishFileNoReplace(j.dir, soloJournalNameV11, j.encode(0, j.genesis, nil))
	if err == nil && !created {
		return errors.New("node: refusing to replace single-proposer journal")
	}
	return err
}

func (j *soloJournalV11) save(height uint64, previous, hash ncrypto.Hash, frame []byte) error {
	if height == 0 || height != j.height+1 || previous != j.hash || len(frame) < 5 || len(frame) > p2p.MaxFrameBytes+4 {
		return ErrCorruptBlocksLog
	}
	f, err := os.CreateTemp(j.dir, "."+soloJournalNameV11+".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(j.encode(height, hash, frame))
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(j.dir, soloJournalNameV11)); err != nil {
		return err
	}
	if err := syncPersistDir(j.dir); err != nil {
		return err
	}
	j.height, j.hash = height, hash
	return nil
}

// recover accepts only the replayed tip or its exact signed successor. The
// successor is never rebuilt or signed again after a crash between writes.
func (j *soloJournalV11) recover(state *ledger.ExecutionStateV11, history *certifiedHistoryV11) (*ledger.ExecutionStateV11, error) {
	path := filepath.Join(j.dir, soloJournalNameV11)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	const minSize = soloJournalPrefixV11 + sha256.Size
	const maxSize = minSize + p2p.MaxFrameBytes + 4
	if !info.Mode().IsRegular() || info.Size() < minSize || info.Size() > maxSize {
		return nil, ErrCorruptBlocksLog
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != info.Size() {
		return nil, ErrCorruptBlocksLog
	}
	payload := raw[:len(raw)-sha256.Size]
	checksum := sha256.Sum256(payload)
	if !bytes.Equal(raw[len(payload):], checksum[:]) || !bytes.Equal(payload[:32], j.genesis[:]) ||
		!bytes.Equal(payload[32:64], j.proposer[:]) {
		return nil, ErrCorruptBlocksLog
	}
	height := binary.BigEndian.Uint64(payload[64:72])
	var hash ncrypto.Hash
	copy(hash[:], payload[72:soloJournalPrefixV11])
	frame := payload[soloJournalPrefixV11:]
	if height == state.Height() {
		if hash != state.TipHeader().Hash() || (height == 0 && len(frame) != 0) {
			return nil, ErrCorruptBlocksLog
		}
		if height != 0 {
			stored, err := history.ReadCertifiedV11(height)
			if err != nil || !bytes.Equal(stored, frame) {
				return nil, ErrCorruptBlocksLog
			}
		}
	} else if height == state.Height()+1 && height != 0 {
		record, err := p2p.ReplayCertifiedRecordV11(state, frame)
		if err != nil || record.State.TipHeader().Hash() != hash {
			return nil, ErrCorruptBlocksLog
		}
		if err := history.SaveCertifiedV11(height, frame); err != nil {
			return nil, err
		}
		history.index.AppendRecord(record)
		state = record.State
	} else {
		return nil, fmt.Errorf("%w: single-proposer journal height %d, log height %d", ErrCorruptBlocksLog, height, state.Height())
	}
	j.height, j.hash = height, hash
	return state, nil
}
