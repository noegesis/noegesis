package node

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
)

const (
	blocksLogFile     = "blocks.log"
	brainsSubDir      = "brains"
	examsSubDir       = "exams"
	realityCorpusFile = "reality_corpus.bin"
	nodeIdentityFile  = "node-identity.json"

	// MaxPersistedBlockRecordBytes decouples blocks.log reload capacity from the
	// P2P wire MaxFrameBytes limit (Round-15 P0 #2). Strictly larger than both
	// the sync payload and p2p.MaxFrameBytes (16 MiB) to allow larger legacy
	// records to reload. AppendBlock intentionally
	// does NOT reject writes by size on its own.
	MaxPersistedBlockRecordBytes = 32 * 1024 * 1024 // 32 MiB
)

// NodeIdentityFile is persisted under <dataDir>/node-identity.json with 0600
// permissions using the exact same P2MR dual-leaf wallet JSON schema as
// `noegesis-wallet` so operators can inspect or spend from it directly.
type NodeIdentityFile struct {
	Version         int    `json:"version"`
	MasterSeedHex   string `json:"master_seed_hex"`
	HashTreeHeight  uint8  `json:"hash_tree_height"`
	HashNextIndex   uint32 `json:"hash_next_index"`
	P2MRAddress     string `json:"p2mr_address"`
	P2MRAddressHex  string `json:"p2mr_address_hex"`
	MLDSAAddress    string `json:"mldsa_address"`
	MLDSAAddressHex string `json:"mldsa_address_hex"`
}

// DiskStore manages crash-safe append-only block persistence (<dataDir>/blocks.log)
// and canonical open-source winning brain exports (<dataDir>/brains/gen-*.noe).
type DiskStore struct {
	Dir string

	mu         sync.Mutex
	lastHeight uint64
	heightInit bool
}

// LoadOrCreateNodeIdentity loads an existing post-quantum P2MR/ML-DSA-65
// identity from <dataDir>/node-identity.json or generates and persists a fresh
// one with strict 0600 file permissions. When ds is nil (ephemeral node), it
// generates an in-memory identity and returns an empty path.
func (ds *DiskStore) LoadOrCreateNodeIdentity() (*ncrypto.P2MRAccount, string, error) {
	if ds != nil {
		path := filepath.Join(ds.Dir, nodeIdentityFile)
		raw, err := readSecretKeyFile(path, maxValidatorKeyFileBytes)
		if err == nil {
			var wf NodeIdentityFile
			if err := json.Unmarshal(raw, &wf); err != nil {
				return nil, "", fmt.Errorf("node: parse %s: %w", path, err)
			}
			seedBytes, err := hex.DecodeString(strings.TrimSpace(wf.MasterSeedHex))
			if err != nil || len(seedBytes) != 32 {
				return nil, "", fmt.Errorf("node: invalid 32-byte master_seed_hex in %s", path)
			}
			var seed [32]byte
			copy(seed[:], seedBytes)
			h := wf.HashTreeHeight
			if h == 0 {
				h = ncrypto.P2MRWOTSTreeHeight
			}
			acc, err := ncrypto.NewP2MRAccount(seed, h)
			if err != nil {
				return nil, "", fmt.Errorf("node: restore identity from %s: %w", path, err)
			}
			acc.HashKey.NextIndex = wf.HashNextIndex
			return acc, path, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, "", fmt.Errorf("node: load %s: %w", path, err)
		}
	}

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, "", fmt.Errorf("node: generate identity entropy: %w", err)
	}
	const defaultHashHeight uint8 = 4
	acc, err := ncrypto.NewP2MRAccount(seed, defaultHashHeight)
	if err != nil {
		return nil, "", fmt.Errorf("node: derive P2MR identity: %w", err)
	}
	if ds == nil {
		return acc, "", nil
	}

	wf := NodeIdentityFile{
		Version:         1,
		MasterSeedHex:   hex.EncodeToString(seed[:]),
		HashTreeHeight:  defaultHashHeight,
		HashNextIndex:   0,
		P2MRAddress:     acc.Address.String(),
		P2MRAddressHex:  acc.Address.Hex(),
		MLDSAAddress:    acc.LatticeKey.Address.String(),
		MLDSAAddressHex: acc.LatticeKey.Address.Hex(),
	}
	raw, err := json.MarshalIndent(wf, "", "  ")
	if err != nil {
		return nil, "", err
	}
	raw = append(raw, '\n')
	path := filepath.Join(ds.Dir, nodeIdentityFile)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, "", fmt.Errorf("node: write %s: %w", path, err)
	}
	_ = os.Chmod(path, 0o600)
	return acc, path, nil
}

// OpenDiskStore prepares dataDir and its brains/ subdirectory.
func OpenDiskStore(dataDir string) (*DiskStore, error) {
	if dataDir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Join(dataDir, brainsSubDir), 0o755); err != nil {
		return nil, fmt.Errorf("node: create data dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, examsSubDir), 0o755); err != nil {
		return nil, fmt.Errorf("node: create exams dir: %w", err)
	}
	return &DiskStore{Dir: dataDir}, nil
}

// AppendBlock encodes blk canonically and fsyncs a length-prefixed frame to blocks.log.
// Enforces strict sequential height continuity (Round-13 P0 #1): any block whose
// height is not persistedTip+1 is rejected before writing to disk.
func (ds *DiskStore) AppendBlock(blk *ledger.Block) error {
	if ds == nil || blk == nil || blk.Header.Height == 0 {
		return nil
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()

	if !ds.heightInit {
		existing, err := ds.loadBlocksLocked()
		if err != nil {
			return err
		}
		if len(existing) > 0 {
			ds.lastHeight = existing[len(existing)-1].Header.Height
		} else {
			ds.lastHeight = 0
		}
		ds.heightInit = true
	}
	if blk.Header.Height != ds.lastHeight+1 {
		return fmt.Errorf("node: AppendBlock out-of-order height %d (expected %d)", blk.Header.Height, ds.lastHeight+1)
	}

	raw, err := p2p.EncodeBlock(blk)
	if err != nil {
		return fmt.Errorf("node: encode block %d for disk: %w", blk.Header.Height, err)
	}
	path := filepath.Join(ds.Dir, blocksLogFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("node: open %s: %w", path, err)
	}
	defer f.Close()

	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := f.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	ds.lastHeight = blk.Header.Height
	return nil
}

// LoadBlocks reads all persisted non-genesis blocks sequentially from blocks.log.
// If no log file exists yet, it returns (nil, nil).
func (ds *DiskStore) LoadBlocks() ([]*ledger.Block, error) {
	if ds == nil {
		return nil, nil
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()

	blocks, err := ds.loadBlocksLocked()
	if err != nil {
		return nil, err
	}
	if len(blocks) > 0 {
		ds.lastHeight = blocks[len(blocks)-1].Header.Height
	} else {
		ds.lastHeight = 0
	}
	ds.heightInit = true
	return blocks, nil
}

func (ds *DiskStore) loadBlocksLocked() ([]*ledger.Block, error) {
	path := filepath.Join(ds.Dir, blocksLogFile)
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var blocks []*ledger.Block
	var hdr [4]byte
	for {
		_, err := io.ReadFull(f, hdr[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("node: read block header in %s: %w", path, err)
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > MaxPersistedBlockRecordBytes {
			return nil, fmt.Errorf("node: invalid block frame size %d in %s", n, path)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(f, buf); err != nil {
			return nil, fmt.Errorf("node: truncated block frame in %s: %w", path, err)
		}
		blk, err := p2p.DecodeBlock(buf)
		if err != nil {
			return nil, fmt.Errorf("node: decode persisted block: %w", err)
		}
		blocks = append(blocks, blk)
	}
	return blocks, nil
}

// SaveBrainNOE exports a winning open-source brain generation to <dataDir>/brains/.
func (ds *DiskStore) SaveBrainNOE(gen int, brain *evalvm.Brain) (string, error) {
	if ds == nil || brain == nil {
		return "", nil
	}
	raw, err := miner.EncodeBrain(brain)
	if err != nil {
		return "", err
	}
	safeName := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, brain.Name)
	filename := fmt.Sprintf("gen-%03d-%s.noe", gen, safeName)
	fullPath := filepath.Join(ds.Dir, brainsSubDir, filename)
	if err := os.WriteFile(fullPath, raw, 0o644); err != nil {
		return "", err
	}
	return fullPath, nil
}

// LoadOrSaveRealityCorpus pins the node's exam reality corpus inside dataDir
// so cold restarts replay blocks.log bit-identically regardless of the process
// working directory (CWD).
func (ds *DiskStore) LoadOrSaveRealityCorpus(initial []byte) ([]byte, error) {
	if ds == nil {
		return initial, nil
	}
	path := filepath.Join(ds.Dir, realityCorpusFile)
	if existing, err := os.ReadFile(path); err == nil && len(existing) >= 512 {
		return existing, nil
	}
	if len(initial) > 0 {
		if err := os.WriteFile(path, initial, 0o644); err != nil {
			return nil, fmt.Errorf("node: persist reality corpus: %w", err)
		}
	}
	return initial, nil
}

type persistedExamBundle struct {
	Epoch           uint64                   `json:"epoch"`
	CutoffUnix      int64                    `json:"cutoff_unix"`
	FutureBlockHash ncrypto.Hash             `json:"future_block_hash"`
	ExamRoot        ncrypto.Hash             `json:"exam_root"`
	CanaryRoot      ncrypto.Hash             `json:"canary_root"`
	SourceBytes     map[string]int           `json:"source_bytes"`
	Selected        []miner.SelectedArtifact `json:"selected"`
	RawBytes        []byte                   `json:"raw_bytes"`
	CanaryTokens    []uint32                 `json:"canary_tokens"`
	FullTokens      []uint32                 `json:"full_tokens"`
}

// SaveExamBundle persists an assembled Layer 1 RealityBundle to <dataDir>/exams/
// so cold WAL replays reconstruct the exact historical post-cutoff exam offline.
func (ds *DiskStore) SaveExamBundle(b *miner.RealityBundle) error {
	if ds == nil || b == nil || b.CanaryExam == nil || b.FullExam == nil {
		return nil
	}
	payload := persistedExamBundle{
		Epoch:           b.Epoch,
		CutoffUnix:      b.CutoffUnix,
		FutureBlockHash: b.FutureBlockHash,
		ExamRoot:        b.ExamRoot,
		CanaryRoot:      b.CanaryRoot,
		SourceBytes:     b.SourceBytes,
		Selected:        b.Selected,
		RawBytes:        b.RawBytes,
		CanaryTokens:    b.CanaryExam.Tokens,
		FullTokens:      b.FullExam.Tokens,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	path := filepath.Join(ds.Dir, examsSubDir, fmt.Sprintf("epoch-%04d.json", b.Epoch))
	return os.WriteFile(path, raw, 0o644)
}

// LoadExamBundle loads a previously persisted Layer 1 RealityBundle for epoch, if present.
func (ds *DiskStore) LoadExamBundle(epoch uint64, expectedFutureBH ncrypto.Hash) (*miner.RealityBundle, bool) {
	if ds == nil {
		return nil, false
	}
	path := filepath.Join(ds.Dir, examsSubDir, fmt.Sprintf("epoch-%04d.json", epoch))
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var p persistedExamBundle
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, false
	}
	if p.Epoch != epoch || p.FutureBlockHash != expectedFutureBH {
		return nil, false
	}
	return &miner.RealityBundle{
		Epoch:           p.Epoch,
		CutoffUnix:      p.CutoffUnix,
		FutureBlockHash: p.FutureBlockHash,
		ExamRoot:        p.ExamRoot,
		CanaryRoot:      p.CanaryRoot,
		SourceBytes:     p.SourceBytes,
		Selected:        p.Selected,
		RawBytes:        p.RawBytes,
		CanaryExam:      &evalvm.Exam{Name: fmt.Sprintf("ep%d-layer1-reality-canary", epoch), Tokens: p.CanaryTokens},
		FullExam:        &evalvm.Exam{Name: fmt.Sprintf("ep%d-layer1-reality-full", epoch), Tokens: p.FullTokens},
	}, true
}
