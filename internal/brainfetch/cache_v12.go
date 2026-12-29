package brainfetch

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/node"
)

// RecoveryCacheV12 stores only the authenticated tensor table beside D3.
// Nothing about votes, ranking or completed evaluations survives a restart.
type RecoveryCacheV12 struct {
	Store  *node.BrainChunkStore
	Dir    string // dedicated directory for verified tensor descriptors
	Peers  func(root ncrypto.Hash) []Peer
	Config Config
}

func (c RecoveryCacheV12) path(root ncrypto.Hash) string {
	return filepath.Join(c.Dir, fmt.Sprintf("%x.table", root[:]))
}

func (c RecoveryCacheV12) table(ctx context.Context, m Manifest) ([]Tensor, error) {
	f, err := os.Open(c.path(m.WeightRoot))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := io.LimitReader(f, int64(m.NumTensors)*53+1)
	result := make([]Tensor, m.NumTensors)
	leaves := make([]ncrypto.Hash, len(result))
	var size, count uint64
	for i := range result {
		var b [53]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, ErrLocal
		}
		be := binary.BigEndian
		t := Tensor{evalvm.TensorLeafFields{Index: be.Uint32(b[:]), Rows: be.Uint32(b[4:]), Cols: be.Uint32(b[8:]), Format: evalvm.TensorFormat(b[12]), ByteLen: be.Uint64(b[13:])}, ncrypto.Hash(b[21:])}
		if !t.valid() || t.Index != uint32(i) {
			return nil, ErrLocal
		}
		size += t.ByteLen
		count += t.count()
		leaves[i] = evalvm.ComputeTensorLeaf(t.TensorLeafFields, t.ChunkRoot)
		result[i] = t
	}
	var extra [1]byte
	if n, err := r.Read(extra[:]); n != 0 || err != io.EOF || size != m.TotalPayloadBytes || count != m.TotalChunks || ncrypto.ComputeMerkleRoot(leaves) != m.WeightRoot {
		return nil, ErrLocal
	}
	for _, t := range result {
		if err := checkStored(ctx, c.Store, m.WeightRoot, t); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (c RecoveryCacheV12) save(root ncrypto.Hash, tab []Tensor) error {
	if err := c.Store.Sync(); err != nil {
		return err
	}
	if err := os.MkdirAll(c.Dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(c.Dir, ".table-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	be := binary.BigEndian
	buf := make([]byte, 0, 53*len(tab))
	for _, t := range tab {
		buf = be.AppendUint32(buf, t.Index)
		buf = be.AppendUint32(buf, t.Rows)
		buf = be.AppendUint32(buf, t.Cols)
		buf = append(buf, byte(t.Format))
		buf = be.AppendUint64(buf, t.ByteLen)
		buf = append(buf, t.ChunkRoot[:]...)
	}
	if _, err = f.Write(buf); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), c.path(root))
}

// load never assembles a brain for retention alone. A missing or corrupt
// cache entry falls back to the same proof-checked multi-source fetch.
func (c RecoveryCacheV12) load(ctx context.Context, m ledger.BrainManifestV1, attesters []ncrypto.Address, tier evalvm.TierLimits, assemble bool) (*evalvm.Brain, error) {
	desc := Manifest{m.WeightRoot, m.NumTensors, m.TotalPayloadBytes, m.TotalChunks}
	if c.Store == nil || c.Dir == "" || !desc.valid() || m.TotalPayloadBytes > tier.MaxMemoryBytes || m.TierID != tier.TierID {
		return nil, ErrManifest
	}
	release, err := c.Store.Pin(m.WeightRoot)
	if err != nil {
		return nil, err
	}
	defer release()
	tab, err := c.table(ctx, desc)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrLocal) {
		if c.Peers == nil {
			return nil, ErrUnavailable
		}
		peers := slices.Clone(c.Peers(m.WeightRoot))
		for i := range peers {
			peers[i].Attester = slices.Contains(attesters, peers[i].ID)
		}
		tab, err = Fetch(ctx, desc, c.Store, peers, c.Config)
		if err == nil {
			err = c.save(m.WeightRoot, tab)
		}
	}
	if err != nil || !assemble {
		return nil, err
	}
	program, err := miner.DecodeManifestProgram(m.Program)
	if err != nil {
		return nil, err
	}
	b := &evalvm.Brain{Name: m.Name, Program: program, Weights: &evalvm.Weights{}}
	for _, entry := range tab {
		t := evalvm.WeightTensor{Rows: entry.Rows, Cols: entry.Cols, Format: entry.Format, Values: make([]int32, 0, entry.ByteLen/4)}
		for i := uint64(0); i < entry.count(); i++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			raw, err := c.Store.Get(m.WeightRoot, entry.Index, i)
			if err != nil {
				return nil, err
			}
			if len(raw) != entry.size(i) {
				return nil, ErrLocal
			}
			for len(raw) > 0 {
				t.Values = append(t.Values, int32(binary.LittleEndian.Uint32(raw)))
				raw = raw[4:]
			}
		}
		b.Weights.Tensors = append(b.Weights.Tensors, t)
	}
	if b.WeightRoot() != m.WeightRoot {
		return nil, ErrLocal
	}
	if _, err = b.ValidateForV11(tier); err != nil {
		return nil, err
	}
	return b, nil
}

// The dedicated metadata directory contains at most one table per root.
// Do not unlink temporary files, directories or unrecognized entries.
func (c RecoveryCacheV12) pruneTables(roots []ncrypto.Hash) error {
	entries, err := os.ReadDir(c.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		stem, ok := strings.CutSuffix(name, ".table")
		if !ok || len(stem) != 64 || !entry.Type().IsRegular() {
			continue
		}
		raw, err := hex.DecodeString(stem)
		if err != nil || slices.Contains(roots, ncrypto.Hash(raw)) {
			continue
		}
		if err = os.Remove(filepath.Join(c.Dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
