package node

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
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

var (
	// ErrTornBlocksLog indicates blocks.log ends with an incomplete trailing
	// record eligible for startup auto-recovery (1..3 trailing header bytes, or
	// valid 1..MaxPersistedBlockRecordBytes length with fewer bytes remaining
	// whose p2p.DecodeBlock returns io.EOF / io.ErrUnexpectedEOF).
	ErrTornBlocksLog = errors.New("node: blocks.log has incomplete trailing record")

	// ErrCorruptBlocksLog indicates blocks.log has non-recoverable corruption
	// (invalid length 0 or > MaxPersistedBlockRecordBytes, corrupted complete
	// record, trailing bytes after decoded block, corrupted length whose
	// remainder still decodes a complete block, or height discontinuity).
	ErrCorruptBlocksLog = errors.New("node: blocks.log corrupted")

	// ErrDiskStoreAppendPoisoned indicates a prior AppendBlock write/fsync
	// failed on this DiskStore, so all subsequent appends are refused to avoid
	// writing after potentially partial bytes.
	ErrDiskStoreAppendPoisoned = errors.New("node: DiskStore disabled after prior AppendBlock failure")
)

// TornBlocksTail describes an incomplete trailing record detected at EOF of
// blocks.log during read-only scanning.
type TornBlocksTail struct {
	Height           uint64
	Offset           int64
	RawBytes         []byte
	DeclaredSize     uint32
	IncompleteHeader bool
}

// TornRecoveryReport summarizes a completed blocks.log torn-tail recovery.
type TornRecoveryReport struct {
	Height     uint64
	Offset     int64
	TornBytes  int
	BackupPath string
}

// Unexported test-only hooks (ONLY set from node/*_test.go; zero production
// flags, environment variables, or exported switches).
var (
	testPersistHooksMu       sync.Mutex
	testAppendBlockWriteHook func(ds *DiskStore, height uint64, f *os.File, hdr, raw []byte) (bool, error)
	testAfterTornBackupHook  func(backupPath string) error
	testTornBackupStageHook  func(stage, tmpPath, backupPath string) error
)

func runTornBackupStageHook(stage, tmpPath, backupPath string) error {
	testPersistHooksMu.Lock()
	hook := testTornBackupStageHook
	testPersistHooksMu.Unlock()
	if hook != nil {
		return hook(stage, tmpPath, backupPath)
	}
	return nil
}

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

	mu           sync.Mutex
	lastHeight   uint64
	heightInit   bool
	appendFailed error
	dirSyncer    func(string) error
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
	created, err := createSecretFileNoReplace(ds.Dir, nodeIdentityFile, raw)
	if err != nil {
		return nil, "", fmt.Errorf("node: write %s: %w", path, err)
	}
	if !created {
		// Another creator published first. Apply the same checks as on restart.
		return ds.LoadOrCreateNodeIdentity()
	}
	return acc, path, nil
}

// OpenDiskStore prepares dataDir and its brains/ and exams/ subdirectories.
func OpenDiskStore(dataDir string) (*DiskStore, error) {
	if dataDir == "" {
		return nil, nil
	}
	ds := &DiskStore{Dir: dataDir}
	if err := ds.EnsureDirs(); err != nil {
		return nil, err
	}
	return ds, nil
}

// EnsureDirs creates brains/ and exams/ subdirectories under ds.Dir.
func (ds *DiskStore) EnsureDirs() error {
	if ds == nil || ds.Dir == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(ds.Dir, brainsSubDir), 0o755); err != nil {
		return fmt.Errorf("node: create data dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(ds.Dir, examsSubDir), 0o755); err != nil {
		return fmt.Errorf("node: create exams dir: %w", err)
	}
	return nil
}

func (ds *DiskStore) syncDir(dirPath string) error {
	if ds != nil && ds.dirSyncer != nil {
		return ds.dirSyncer(dirPath)
	}
	return syncPersistDir(dirPath)
}

// AppendBlock encodes blk canonically and fsyncs a length-prefixed frame to blocks.log.
// Enforces strict sequential height continuity (Round-13 P0 #1): any block whose
// height is not persistedTip+1 is rejected before writing to disk.
// On lazy initialization against an existing blocks.log, any torn tail is
// rejected without modifying or repairing the file. Once any write or fsync
// fails, the DiskStore is poisoned and refuses all subsequent AppendBlock calls.
func (ds *DiskStore) AppendBlock(blk *ledger.Block) error {
	if ds == nil || blk == nil || blk.Header.Height == 0 {
		return nil
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()

	if ds.appendFailed != nil {
		return fmt.Errorf("%w: %v", ErrDiskStoreAppendPoisoned, ds.appendFailed)
	}

	if !ds.heightInit {
		existing, torn, err := ds.scanBlocksLogLocked()
		if err != nil {
			return err
		}
		if torn != nil {
			return fmt.Errorf("%w: height %d offset %d (%d bytes); startup recovery required before appending",
				ErrTornBlocksLog, torn.Height, torn.Offset, len(torn.RawBytes))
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

	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))

	if err := ds.writeBlockFrameLocked(f, blk.Header.Height, hdr[:], raw); err != nil {
		ds.appendFailed = err
		return err
	}
	ds.lastHeight = blk.Header.Height
	return nil
}

// writeBlockFrameLocked writes a single length-prefixed block frame to f,
// fsyncs it, and closes f. Both real write/fsync/close failures and test-hook
// injected failures return through the single ds.appendFailed poisoning site
// in AppendBlock.
func (ds *DiskStore) writeBlockFrameLocked(f *os.File, height uint64, hdr, raw []byte) error {
	testPersistHooksMu.Lock()
	writeHook := testAppendBlockWriteHook
	testPersistHooksMu.Unlock()
	if writeHook != nil {
		handled, herr := writeHook(ds, height, f, hdr, raw)
		if handled {
			_ = f.Close()
			return herr
		}
	}

	if _, err := f.Write(hdr); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// LoadBlocks reads all persisted non-genesis blocks sequentially from blocks.log.
// If no log file exists yet, it returns (nil, nil). Any torn trailing record or
// corruption returns an error without modifying any file.
func (ds *DiskStore) LoadBlocks() ([]*ledger.Block, error) {
	if ds == nil {
		return nil, nil
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()

	blocks, torn, err := ds.scanBlocksLogLocked()
	if err != nil {
		return nil, err
	}
	if torn != nil {
		return nil, fmt.Errorf("%w: height %d offset %d (%d bytes)",
			ErrTornBlocksLog, torn.Height, torn.Offset, len(torn.RawBytes))
	}
	if len(blocks) > 0 {
		ds.lastHeight = blocks[len(blocks)-1].Header.Height
	} else {
		ds.lastHeight = 0
	}
	ds.heightInit = true
	return blocks, nil
}

// ScanBlocksReadOnly strictly scans blocks.log without modifying any file or
// mutating DiskStore state. If the log ends cleanly, torn is nil. If the final
// record is incomplete per the torn-tail rules, all preceding complete blocks
// are returned alongside a non-nil TornBlocksTail. Any non-recoverable
// corruption returns ErrCorruptBlocksLog.
func (ds *DiskStore) ScanBlocksReadOnly() ([]*ledger.Block, *TornBlocksTail, error) {
	if ds == nil {
		return nil, nil, nil
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.scanBlocksLogLocked()
}

// MarkLoadedHeight records the verified chain tip height on ds after startup
// replay and VerifyHeaders succeed without torn recovery.
func (ds *DiskStore) MarkLoadedHeight(tipHeight uint64) {
	if ds == nil {
		return
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.lastHeight = tipHeight
	ds.heightInit = true
}

// CommitTornBlocksRecovery persists the torn trailing bytes atomically to an
// 0600 backup file via a sibling .tmp file (write -> fsync -> close ->
// os.Rename -> fsync dir; stale .tmp files from prior interrupted recoveries
// are removed and rewritten; an existing final backup is reused only if
// byte-identical and otherwise rejected), then truncates blocks.log to
// torn.Offset, fsyncs blocks.log and the data directory, and marks ds
// initialized at verifiedTipHeight.
//
// Callers MUST have already replayed all preceding complete blocks and verified
// them with Chain.VerifyHeaders() BEFORE invoking CommitTornBlocksRecovery.
func (ds *DiskStore) CommitTornBlocksRecovery(torn *TornBlocksTail, verifiedTipHeight uint64) (*TornRecoveryReport, error) {
	if ds == nil || torn == nil {
		return nil, errors.New("node: CommitTornBlocksRecovery called with nil store or tail")
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()

	sum := sha256.Sum256(torn.RawBytes)
	hash8 := hex.EncodeToString(sum[:])[:8]
	backupName := fmt.Sprintf("%s.torn-%d-%s", blocksLogFile, torn.Offset, hash8)
	backupPath := filepath.Join(ds.Dir, backupName)
	tmpPath := backupPath + ".tmp"

	if existing, rerr := os.ReadFile(backupPath); rerr == nil {
		if !bytes.Equal(existing, torn.RawBytes) {
			return nil, fmt.Errorf("%w: existing torn backup %s content mismatch (refusing overwrite)", ErrCorruptBlocksLog, backupPath)
		}
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return nil, fmt.Errorf("node: remove stale torn backup tmp %s: %w", tmpPath, rmErr)
		}
		if serr := ds.syncDir(ds.Dir); serr != nil {
			return nil, serr
		}
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return nil, fmt.Errorf("node: read existing torn backup %s: %w", backupPath, rerr)
	} else {
		// Remove any stale .tmp left over from a prior interrupted recovery.
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return nil, fmt.Errorf("node: remove stale torn backup tmp %s: %w", tmpPath, rmErr)
		}
		bf, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("node: create torn backup tmp %s: %w", tmpPath, err)
		}
		if herr := runTornBackupStageHook("after_tmp_create", tmpPath, backupPath); herr != nil {
			_ = bf.Close()
			return nil, herr
		}
		mid := len(torn.RawBytes) / 2
		if mid > 0 {
			if _, werr := bf.Write(torn.RawBytes[:mid]); werr != nil {
				_ = bf.Close()
				_ = os.Remove(tmpPath)
				return nil, fmt.Errorf("node: write torn backup tmp %s: %w", tmpPath, werr)
			}
			if herr := runTornBackupStageHook("after_tmp_partial", tmpPath, backupPath); herr != nil {
				_ = bf.Close()
				return nil, herr
			}
		}
		if _, werr := bf.Write(torn.RawBytes[mid:]); werr != nil {
			_ = bf.Close()
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("node: write torn backup tmp %s: %w", tmpPath, werr)
		}
		if serr := bf.Sync(); serr != nil {
			_ = bf.Close()
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("node: fsync torn backup tmp %s: %w", tmpPath, serr)
		}
		if cerr := bf.Close(); cerr != nil {
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("node: close torn backup tmp %s: %w", tmpPath, cerr)
		}
		if herr := runTornBackupStageHook("after_tmp_sync", tmpPath, backupPath); herr != nil {
			return nil, herr
		}
		if rerr := os.Rename(tmpPath, backupPath); rerr != nil {
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("node: rename torn backup %s -> %s: %w", tmpPath, backupPath, rerr)
		}
		if serr := ds.syncDir(ds.Dir); serr != nil {
			return nil, serr
		}
	}

	testPersistHooksMu.Lock()
	afterBackupHook := testAfterTornBackupHook
	testPersistHooksMu.Unlock()
	if afterBackupHook != nil {
		if herr := afterBackupHook(backupPath); herr != nil {
			return nil, herr
		}
	}

	logPath := filepath.Join(ds.Dir, blocksLogFile)
	lf, err := os.OpenFile(logPath, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("node: open %s for torn truncate: %w", logPath, err)
	}
	if err := lf.Truncate(torn.Offset); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("node: truncate %s to %d: %w", logPath, torn.Offset, err)
	}
	if err := lf.Sync(); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("node: fsync truncated %s: %w", logPath, err)
	}
	if err := lf.Close(); err != nil {
		return nil, fmt.Errorf("node: close truncated %s: %w", logPath, err)
	}
	if err := ds.syncDir(ds.Dir); err != nil {
		return nil, err
	}
	if herr := runTornBackupStageHook("after_truncate", tmpPath, backupPath); herr != nil {
		return nil, herr
	}

	ds.lastHeight = verifiedTipHeight
	ds.heightInit = true
	return &TornRecoveryReport{
		Height:     torn.Height,
		Offset:     torn.Offset,
		TornBytes:  len(torn.RawBytes),
		BackupPath: backupPath,
	}, nil
}

func (ds *DiskStore) scanBlocksLogLocked() ([]*ledger.Block, *TornBlocksTail, error) {
	path := filepath.Join(ds.Dir, blocksLogFile)
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("node: stat %s: %w", path, err)
	}
	return scanBlocksLogReader(f, st.Size(), path)
}

func scanBlocksLogReader(r io.Reader, fileSize int64, path string) ([]*ledger.Block, *TornBlocksTail, error) {
	var blocks []*ledger.Block
	var hdr [4]byte
	var offset int64
	expectedHeight := uint64(1)
	for {
		nRead, err := io.ReadFull(r, hdr[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			// Case (a): 1..3 trailing bytes at EOF, incomplete 4-byte length header.
			torn := &TornBlocksTail{
				Height:           expectedHeight,
				Offset:           offset,
				RawBytes:         append([]byte(nil), hdr[:nRead]...),
				IncompleteHeader: true,
			}
			return blocks, torn, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("node: read block header in %s at offset %d: %w", path, offset, err)
		}

		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > MaxPersistedBlockRecordBytes {
			return nil, nil, fmt.Errorf("%w: invalid block frame size %d at offset %d in %s", ErrCorruptBlocksLog, n, offset, path)
		}

		remAfterHdr := fileSize - (offset + 4)
		if remAfterHdr < int64(n) {
			// Case (b) candidate: valid length 1..MaxPersistedBlockRecordBytes with
			// fewer remaining bytes than declared. Read the exact remaining bytes and
			// require p2p.DecodeBlock to fail specifically with io.EOF / io.ErrUnexpectedEOF.
			// If remaining bytes decode a complete block, the length header itself is corrupted.
			body := make([]byte, remAfterHdr)
			if _, rerr := io.ReadFull(r, body); rerr != nil {
				return nil, nil, fmt.Errorf("node: read truncated block tail in %s at offset %d: %w", path, offset, rerr)
			}
			if _, decErr := p2p.DecodeBlock(body); decErr == nil {
				return nil, nil, fmt.Errorf("%w: length field %d at offset %d exceeds EOF (%d remaining bytes) but remaining bytes decode a complete block",
					ErrCorruptBlocksLog, n, offset, len(body))
			} else if !errors.Is(decErr, io.EOF) && !errors.Is(decErr, io.ErrUnexpectedEOF) {
				return nil, nil, fmt.Errorf("%w: truncated tail at offset %d failed decode with non-EOF error: %v",
					ErrCorruptBlocksLog, offset, decErr)
			}
			rawTail := make([]byte, 4+len(body))
			copy(rawTail[:4], hdr[:])
			copy(rawTail[4:], body)
			torn := &TornBlocksTail{
				Height:       expectedHeight,
				Offset:       offset,
				RawBytes:     rawTail,
				DeclaredSize: n,
			}
			return blocks, torn, nil
		}

		// Full record bytes are present: decode strictly (rejecting any decode error,
		// including io.EOF / io.ErrUnexpectedEOF, and rejecting trailing extra bytes).
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, nil, fmt.Errorf("node: read block frame in %s at offset %d: %w", path, offset, err)
		}
		blk, err := p2p.DecodeBlockStrict(buf)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: decode persisted block at offset %d (len=%d): %v", ErrCorruptBlocksLog, offset, n, err)
		}
		if blk == nil || blk.Header.Height != expectedHeight {
			gotH := uint64(0)
			if blk != nil {
				gotH = blk.Header.Height
			}
			return nil, nil, fmt.Errorf("%w: height discontinuity at offset %d (got %d, want %d)",
				ErrCorruptBlocksLog, offset, gotH, expectedHeight)
		}
		blocks = append(blocks, blk)
		offset += 4 + int64(n)
		expectedHeight++
	}
	return blocks, nil, nil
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

// ReadRealityCorpusReadOnly returns the persisted reality corpus if present on
// disk (>= 512 bytes), otherwise returns initial without writing to disk.
func (ds *DiskStore) ReadRealityCorpusReadOnly(initial []byte) []byte {
	if ds == nil {
		return initial
	}
	path := filepath.Join(ds.Dir, realityCorpusFile)
	if existing, err := os.ReadFile(path); err == nil && len(existing) >= 512 {
		return existing
	}
	return initial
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
