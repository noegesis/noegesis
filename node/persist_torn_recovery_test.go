package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

func snapshotDirFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		// LOCK is the OS advisory data-dir lock file created/held by AcquireDataDirLock.
		if rel == dataDirLockFile {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = raw
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotDirFiles(%s): %v", dir, err)
	}
	return out
}

func assertDirFilesUnchanged(t *testing.T, dir string, before map[string][]byte, context string) {
	t.Helper()
	after := snapshotDirFiles(t, dir)
	if len(after) != len(before) {
		t.Fatalf("%s: directory file count changed: before=%d after=%d", context, len(before), len(after))
	}
	for name, want := range before {
		got, ok := after[name]
		if !ok {
			t.Fatalf("%s: file %s disappeared", context, name)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: file %s was modified (before=%d bytes, after=%d bytes)", context, name, len(want), len(got))
		}
	}
	for name := range after {
		if strings.HasPrefix(filepath.Base(name), blocksLogFile+".torn-") {
			if _, existed := before[name]; !existed {
				t.Fatalf("%s: unexpected torn backup file created: %s", context, name)
			}
		}
	}
}

// buildPersistedBFTBlocksDir creates a real 4-validator BFT data directory with
// nBlocks persisted blocks in blocks.log and returns the directory, blocks,
// committee, and validator keypairs.
func buildPersistedBFTBlocksDir(t *testing.T, label string, nBlocks int) (string, []*ledger.Block, []ValidatorPubEntry, []*ledger.Block, string) {
	t.Helper()
	kps, committee := makeCommitteeKeysAndEntries(t, label, 4)
	dir := t.TempDir()
	n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		DataDir:          dir,
		GenesisCommittee: committee,
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}
	blocks := make([]*ledger.Block, 0, nBlocks)
	for i := 0; i < nBlocks; i++ {
		blk := commitSignedBFTBlock(t, n, kps, kps, 0)
		blocks = append(blocks, blk)
	}
	genHex := n.Chain.GenesisHash().Hex()
	if err := n.Close(); err != nil {
		t.Fatalf("close builder node: %v", err)
	}
	return dir, blocks, committee, blocks, genHex
}

func TestT9_TornBlocksLog_EveryTruncationOffsetRecovered(t *testing.T) {
	// Build a real 4-validator BFT record (ML-DSA-65 signatures make each record ~17 KB).
	dir, blocks, committee, _, _ := buildPersistedBFTBlocksDir(t, "t9-every-cut", 2)
	logPath := filepath.Join(dir, blocksLogFile)
	fullLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read blocks.log: %v", err)
	}
	raw1, err := p2p.EncodeBlock(blocks[0])
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := p2p.EncodeBlock(blocks[1])
	if err != nil {
		t.Fatal(err)
	}
	rec1Len := 4 + len(raw1)
	rec2Len := 4 + len(raw2)
	if len(fullLog) != rec1Len+rec2Len {
		t.Fatalf("unexpected blocks.log size: got %d want %d", len(fullLog), rec1Len+rec2Len)
	}
	// Verify EVERY SINGLE truncation position of record #1 (1..rec1Len-1) classifies
	// strictly as a torn tail via the exact production scanner scanBlocksLogReader,
	// parallelized across workers so all ~20,000 byte cuts finish in ~1-2s under -race.
	t.Logf("verifying all %d truncation offsets of real %d-byte record #1 (block height 1)", rec1Len-1, rec1Len)
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	var errMu sync.Mutex
	var firstErr error
	var wg sync.WaitGroup
	rec1Bytes := fullLog[:rec1Len]
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for cut := 1 + workerID; cut < rec1Len; cut += workers {
				errMu.Lock()
				stop := firstErr != nil
				errMu.Unlock()
				if stop {
					return
				}
				gotBlocks, torn, serr := scanBlocksLogReader(bytes.NewReader(rec1Bytes[:cut]), int64(cut), "blocks.log")
				if serr != nil {
					errMu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("cut=%d/%d: scanBlocksLogReader unexpected err=%v (want torn tail)", cut, rec1Len, serr)
					}
					errMu.Unlock()
					return
				}
				if len(gotBlocks) != 0 || torn == nil || torn.Height != 1 || torn.Offset != 0 || !bytes.Equal(torn.RawBytes, rec1Bytes[:cut]) {
					errMu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("cut=%d/%d: unexpected scan result blocks=%d torn=%+v", cut, rec1Len, len(gotBlocks), torn)
					}
					errMu.Unlock()
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if firstErr != nil {
		t.Fatal(firstErr)
	}

	// End-to-end startup recovery check across representative cut positions:
	// header cuts (1, 2, 3), right after header (4), mid-body, and 1 byte short.
	repCuts := []int{1, 2, 3, 4, 5, rec2Len / 2, rec2Len - 2, rec2Len - 1}
	for _, cut := range repCuts {
		t.Run(fmt.Sprintf("StartupRecover_cut_%d", cut), func(t *testing.T) {
			caseDir := t.TempDir()
			tornPrefix := fullLog[:rec1Len+cut]
			tornSlice := fullLog[rec1Len : rec1Len+cut]
			if err := os.WriteFile(filepath.Join(caseDir, blocksLogFile), tornPrefix, 0o644); err != nil {
				t.Fatal(err)
			}
			var stderrBuf bytes.Buffer
			n, err := NewDevnetNodeWithConfig(Config{
				Network:          NetworkDevnet,
				DataDir:          caseDir,
				GenesisCommittee: committee,
				Stderr:           &stderrBuf,
			})
			if err != nil {
				t.Fatalf("NewDevnetNodeWithConfig(cut=%d) failed: %v", cut, err)
			}
			defer n.Close()
			if n.Chain.Height() != 1 {
				t.Fatalf("cut=%d: recovered height=%d, want 1", cut, n.Chain.Height())
			}
			if n.TornLogRecovery == nil {
				t.Fatalf("cut=%d: expected TornLogRecovery report", cut)
			}
			sum := sha256.Sum256(tornSlice)
			wantBackupName := fmt.Sprintf("blocks.log.torn-%d-%s", rec1Len, hex.EncodeToString(sum[:])[:8])
			if filepath.Base(n.TornLogRecovery.BackupPath) != wantBackupName {
				t.Fatalf("cut=%d: backup name=%s, want %s", cut, filepath.Base(n.TornLogRecovery.BackupPath), wantBackupName)
			}
			gotBackup, err := os.ReadFile(n.TornLogRecovery.BackupPath)
			if err != nil {
				t.Fatalf("cut=%d: read backup: %v", cut, err)
			}
			if !bytes.Equal(gotBackup, tornSlice) {
				t.Fatalf("cut=%d: backup bytes mismatch", cut)
			}
			if runtime.GOOS != "windows" {
				st, err := os.Stat(n.TornLogRecovery.BackupPath)
				if err != nil {
					t.Fatal(err)
				}
				if st.Mode().Perm() != 0o600 {
					t.Fatalf("cut=%d: backup mode=%04o, want 0600", cut, st.Mode().Perm())
				}
			}
			gotTrunc, err := os.ReadFile(filepath.Join(caseDir, blocksLogFile))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotTrunc, fullLog[:rec1Len]) {
				t.Fatalf("cut=%d: truncated blocks.log len=%d, want %d", cut, len(gotTrunc), rec1Len)
			}
			msg := stderrBuf.String()
			if !strings.Contains(msg, fmt.Sprintf("height=2 offset=%d bytes=%d backup=%s", rec1Len, cut, n.TornLogRecovery.BackupPath)) {
				t.Fatalf("cut=%d: stderr missing recovery details: %q", cut, msg)
			}
		})
	}
}

func TestT9_TornBlocksLog_CorruptedLengthFieldsAllRejectedWithoutFileChanges(t *testing.T) {
	dir, blocks, committee, _, _ := buildPersistedBFTBlocksDir(t, "t9-len-corrupt", 3)
	fullLog, err := os.ReadFile(filepath.Join(dir, blocksLogFile))
	if err != nil {
		t.Fatal(err)
	}

	// Compute byte offsets of all 3 records.
	offsets := make([]int, len(blocks))
	origLens := make([]uint32, len(blocks))
	pos := 0
	for i := range blocks {
		offsets[i] = pos
		n := binary.BigEndian.Uint32(fullLog[pos : pos+4])
		origLens[i] = n
		pos += 4 + int(n)
	}
	if pos != len(fullLog) {
		t.Fatalf("parsed %d != len(fullLog) %d", pos, len(fullLog))
	}

	deltas := []uint32{1, 2, 3, 7, 100, 5000}
	totalCases := 0
	for recIdx := range blocks {
		mutatedLens := make([]uint32, 0, 32+len(deltas)+2)
		for bit := uint(0); bit < 32; bit++ {
			mutatedLens = append(mutatedLens, origLens[recIdx]^(1<<bit))
		}
		for _, d := range deltas {
			mutatedLens = append(mutatedLens, origLens[recIdx]+d)
		}
		mutatedLens = append(mutatedLens, 0, MaxPersistedBlockRecordBytes+1)

		for _, badLen := range mutatedLens {
			totalCases++
			caseDir := t.TempDir()
			corrupt := append([]byte(nil), fullLog...)
			binary.BigEndian.PutUint32(corrupt[offsets[recIdx]:offsets[recIdx]+4], badLen)
			if err := os.WriteFile(filepath.Join(caseDir, blocksLogFile), corrupt, 0o644); err != nil {
				t.Fatal(err)
			}
			before := snapshotDirFiles(t, caseDir)

			n, err := NewDevnetNodeWithConfig(Config{
				Network:          NetworkDevnet,
				DataDir:          caseDir,
				GenesisCommittee: committee,
			})
			if err == nil {
				n.Close()
				t.Fatalf("rec=%d origLen=%d badLen=%d: unexpectedly accepted corrupted length field", recIdx, origLens[recIdx], badLen)
			}
			assertDirFilesUnchanged(t, caseDir, before, fmt.Sprintf("rec=%d badLen=%d", recIdx, badLen))
		}
	}
	t.Logf("rejected all %d length-field corruptions across %d records with zero file modifications", totalCases, len(blocks))
}

func TestT9_TornBlocksLog_NonRecoverableCorruptionsRejectedAndUnchanged(t *testing.T) {
	dir, blocks, committee, _, _ := buildPersistedBFTBlocksDir(t, "t9-corrupt-cases", 3)
	raw1, _ := p2p.EncodeBlock(blocks[0])
	raw2, _ := p2p.EncodeBlock(blocks[1])
	raw3, _ := p2p.EncodeBlock(blocks[2])

	frame := func(payload []byte) []byte {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
		out := make([]byte, 4+len(payload))
		copy(out[:4], hdr[:])
		copy(out[4:], payload)
		return out
	}

	// Build a tampered block #1 (valid gob decode, fails ApplyBlock/VerifyHeaders).
	tamperedBlk1 := blocks[0].Clone()
	tamperedBlk1.Header.StateRoot[0] ^= 0xFF
	rawTampered1, err := p2p.EncodeBlock(tamperedBlk1)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		content []byte
	}{
		{
			name:    "ZeroLengthRecord",
			content: append(frame(raw1), 0, 0, 0, 0),
		},
		{
			name: "OverMaxLengthRecord",
			content: func() []byte {
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], MaxPersistedBlockRecordBytes+1)
				return append(frame(raw1), hdr[:]...)
			}(),
		},
		{
			// Full declared length is present in file, but payload is a truncated gob stream
			// so DecodeBlockStrict returns io.ErrUnexpectedEOF — MUST NOT be treated as torn!
			name:    "CompleteRecordWithTruncatedGobUnexpectedEOF",
			content: append(frame(raw1), frame(raw2[:len(raw2)/2])...),
		},
		{
			name:    "CompleteRecordWithCorruptedGobBytes",
			content: append(frame(raw1), frame(bytes.Repeat([]byte{0xFF}, 64))...),
		},
		{
			name:    "CompleteRecordWithTrailingExtraByte",
			content: append(frame(raw1), frame(append(append([]byte(nil), raw2...), 0x00))...),
		},
		{
			name:    "HeightDiscontinuity_1_Then_3",
			content: append(frame(raw1), frame(raw3)...),
		},
		{
			name:    "HeightDiscontinuity_1_Then_1",
			content: append(frame(raw1), frame(raw1)...),
		},
		{
			// Preceding complete block fails replay/VerifyHeaders while trailing block is torn:
			// MUST reject BEFORE backup or truncation!
			name:    "CorruptPrecedingBlockWithTornTailMustNotTruncate",
			content: append(frame(rawTampered1), frame(raw2)[:len(frame(raw2))/2]...),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caseDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(caseDir, blocksLogFile), tc.content, 0o644); err != nil {
				t.Fatal(err)
			}
			before := snapshotDirFiles(t, caseDir)

			n, err := NewDevnetNodeWithConfig(Config{
				Network:          NetworkDevnet,
				DataDir:          caseDir,
				GenesisCommittee: committee,
			})
			if err == nil {
				n.Close()
				t.Fatalf("%s: unexpectedly accepted corrupt blocks.log", tc.name)
			}
			assertDirFilesUnchanged(t, caseDir, before, tc.name)
		})
	}
	_ = dir
}

func TestT9_TornBlocksLog_InterruptedAfterBackupReusesBackupOnRestart(t *testing.T) {
	dir, blocks, committee, _, _ := buildPersistedBFTBlocksDir(t, "t9-interrupt", 2)
	fullLog, err := os.ReadFile(filepath.Join(dir, blocksLogFile))
	if err != nil {
		t.Fatal(err)
	}
	raw1, _ := p2p.EncodeBlock(blocks[0])
	rec1Len := 4 + len(raw1)
	tornCut := rec1Len + 100
	tornBytes := fullLog[rec1Len:tornCut]

	caseDir := t.TempDir()
	logPath := filepath.Join(caseDir, blocksLogFile)
	if err := os.WriteFile(logPath, fullLog[:tornCut], 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate crash/power-loss right after backup+dir-fsync and BEFORE truncate.
	simCrashErr := errors.New("simulated power loss after torn backup")
	var createdBackup string
	testPersistHooksMu.Lock()
	testAfterTornBackupHook = func(bp string) error {
		createdBackup = bp
		return simCrashErr
	}
	testPersistHooksMu.Unlock()
	t.Cleanup(func() {
		testPersistHooksMu.Lock()
		testAfterTornBackupHook = nil
		testPersistHooksMu.Unlock()
	})

	if n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		DataDir:          caseDir,
		GenesisCommittee: committee,
	}); !errors.Is(err, simCrashErr) {
		if n != nil {
			n.Close()
		}
		t.Fatalf("expected simulated crash error after backup, got err=%v", err)
	}
	if createdBackup == "" {
		t.Fatal("expected backup file to be created before simulated crash")
	}
	// Verify blocks.log was NOT yet truncated and backup already holds exact torn bytes.
	stillTorn, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(stillTorn) != tornCut {
		t.Fatalf("expected blocks.log still torn (%d bytes), got %d", tornCut, len(stillTorn))
	}
	backupRaw, err := os.ReadFile(createdBackup)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backupRaw, tornBytes) {
		t.Fatal("backup content mismatch after simulated crash")
	}

	// Clear crash hook and restart: MUST reuse identical existing backup and complete truncation.
	testPersistHooksMu.Lock()
	testAfterTornBackupHook = nil
	testPersistHooksMu.Unlock()

	n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		DataDir:          caseDir,
		GenesisCommittee: committee,
	})
	if err != nil {
		t.Fatalf("restart after interrupted backup failed: %v", err)
	}
	defer n.Close()
	if n.Chain.Height() != 1 || n.TornLogRecovery == nil || n.TornLogRecovery.BackupPath != createdBackup {
		t.Fatalf("unexpected recovery state after restart: height=%d report=%+v", n.Chain.Height(), n.TornLogRecovery)
	}
	finalLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(finalLog, fullLog[:rec1Len]) {
		t.Fatalf("blocks.log after retry recovery len=%d, want %d", len(finalLog), rec1Len)
	}

	// Also verify: if an existing backup at the exact same filename has DIFFERENT bytes,
	// startup MUST refuse without modifying blocks.log or the existing backup.
	conflictDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(conflictDir, blocksLogFile), fullLog[:tornCut], 0o644); err != nil {
		t.Fatal(err)
	}
	conflictBackup := filepath.Join(conflictDir, filepath.Base(createdBackup))
	if err := os.WriteFile(conflictBackup, []byte("different-backup-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeConflict := snapshotDirFiles(t, conflictDir)
	if n2, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		DataDir:          conflictDir,
		GenesisCommittee: committee,
	}); err == nil {
		n2.Close()
		t.Fatal("expected refusal when existing torn backup has different content")
	}
	assertDirFilesUnchanged(t, conflictDir, beforeConflict, "conflicting-backup")
}

func TestT9_TornBlocksLog_SignStateAheadWarnsWithoutModifyingWAL(t *testing.T) {
	kps, committee := makeCommitteeKeysAndEntries(t, "t9-wal-ahead", 4)
	dir := t.TempDir()
	n0, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		DataDir:          dir,
		GenesisCommittee: committee,
	})
	if err != nil {
		t.Fatal(err)
	}
	var blocks []*ledger.Block
	for i := 0; i < 3; i++ {
		blk := commitSignedBFTBlock(t, n0, kps, kps, 0)
		blocks = append(blocks, blk)
	}
	genHash := n0.Chain.GenesisHash()
	if err := n0.Close(); err != nil {
		t.Fatal(err)
	}

	// Truncate block 3 mid-body (torn.Height = 3), while priv_validator_state.json
	// is already at LastHeight = 4 (> 3).
	raw1, _ := p2p.EncodeBlock(blocks[0])
	raw2, _ := p2p.EncodeBlock(blocks[1])
	prefixLen := (4 + len(raw1)) + (4 + len(raw2))
	logPath := filepath.Join(dir, blocksLogFile)
	fullLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, fullLog[:prefixLen+64], 0o644); err != nil {
		t.Fatal(err)
	}

	walPath := filepath.Join(dir, "priv_validator_state.json")
	if _, err := p2p.InitSignStateStore(walPath, genHash, 4); err != nil {
		t.Fatal(err)
	}
	walBefore, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}

	var stderrBuf bytes.Buffer
	n1, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		DataDir:          dir,
		GenesisCommittee: committee,
		ValidatorSeed:    "t9-wal-ahead-val-0",
		P2PAddr:          "127.0.0.1:0",
		Stderr:           &stderrBuf,
	})
	if err != nil {
		t.Fatalf("expected validator to recover torn log and start with warning, got err=%v", err)
	}
	defer n1.Close()

	if n1.Chain.Height() != 2 {
		t.Fatalf("recovered height=%d, want 2", n1.Chain.Height())
	}
	walAfter, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(walAfter, walBefore) {
		t.Fatal("priv_validator_state.json was modified during torn blocks.log recovery")
	}
	msg := stderrBuf.String()
	if !strings.Contains(msg, "last_height=4 > recovered blocks.log torn height=3") {
		t.Fatalf("expected explicit WAL-ahead warning on stderr, got:\n%s", msg)
	}
	if !strings.Contains(msg, "will NOT sign until it catches up") || !strings.Contains(msg, "restore blocks.log") {
		t.Fatalf("stderr warning missing operator guidance:\n%s", msg)
	}
}

func TestT9_TornBlocksLog_InitDisallowAndAppendBlockLazyAndPoisoned(t *testing.T) {
	dir, blocks, committee, _, _ := buildPersistedBFTBlocksDir(t, "t9-append-guards", 3)
	raw1, _ := p2p.EncodeBlock(blocks[0])
	raw2, _ := p2p.EncodeBlock(blocks[1])
	rec1Len := 4 + len(raw1)
	fullLog, err := os.ReadFile(filepath.Join(dir, blocksLogFile))
	if err != nil {
		t.Fatal(err)
	}

	// 1. DisallowTornBlocksLogRecovery (used by init-validator-state) refuses without modifying files.
	t.Run("DisallowTornBlocksLogRecoveryRefusesUnchanged", func(t *testing.T) {
		caseDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(caseDir, blocksLogFile), fullLog[:rec1Len+20], 0o644); err != nil {
			t.Fatal(err)
		}
		before := snapshotDirFiles(t, caseDir)
		n, err := NewDevnetNodeWithConfig(Config{
			Network:                       NetworkDevnet,
			DataDir:                       caseDir,
			GenesisCommittee:              committee,
			DisallowTornBlocksLogRecovery: true,
		})
		if !errors.Is(err, ErrTornBlocksLog) {
			if n != nil {
				n.Close()
			}
			t.Fatalf("expected ErrTornBlocksLog, got err=%v", err)
		}
		assertDirFilesUnchanged(t, caseDir, before, "disallow-torn-recovery")
	})

	// 2. AppendBlock lazy first-call load against torn blocks.log returns ErrTornBlocksLog and does NOT repair.
	t.Run("AppendBlockLazyLoadRefusesTornLogWithoutRepair", func(t *testing.T) {
		caseDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(caseDir, blocksLogFile), fullLog[:rec1Len+20], 0o644); err != nil {
			t.Fatal(err)
		}
		before := snapshotDirFiles(t, caseDir)
		ds := &DiskStore{Dir: caseDir}
		err := ds.AppendBlock(blocks[1])
		if !errors.Is(err, ErrTornBlocksLog) {
			t.Fatalf("AppendBlock on torn log err=%v, want ErrTornBlocksLog", err)
		}
		assertDirFilesUnchanged(t, caseDir, before, "append-lazy-torn")
	})

	// 3. AppendBlock write/fsync failure poisons DiskStore so subsequent AppendBlock calls are refused.
	t.Run("AppendBlockFailurePoisonsDiskStoreAgainstSubsequentAppends", func(t *testing.T) {
		caseDir := t.TempDir()
		ds, err := OpenDiskStore(caseDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := ds.AppendBlock(blocks[0]); err != nil {
			t.Fatalf("AppendBlock(1): %v", err)
		}

		injectErr := io.ErrShortWrite
		testPersistHooksMu.Lock()
		testAppendBlockWriteHook = func(target *DiskStore, height uint64, f *os.File, hdr, raw []byte) (bool, error) {
			if target == ds && height == 2 {
				// Simulate writing partial bytes to blocks.log and then failing mid-write/fsync.
				_, _ = f.Write(hdr)
				_, _ = f.Write(raw[:len(raw)/2])
				return true, injectErr
			}
			return false, nil
		}
		testPersistHooksMu.Unlock()
		t.Cleanup(func() {
			testPersistHooksMu.Lock()
			testAppendBlockWriteHook = nil
			testPersistHooksMu.Unlock()
		})

		if err := ds.AppendBlock(blocks[1]); !errors.Is(err, injectErr) {
			t.Fatalf("expected injected write error, got %v", err)
		}
		afterFailLog, err := os.ReadFile(filepath.Join(caseDir, blocksLogFile))
		if err != nil {
			t.Fatal(err)
		}

		// Clear hook: subsequent AppendBlock calls on the SAME DiskStore MUST still be refused
		// and MUST NOT append anything behind the partial bytes.
		testPersistHooksMu.Lock()
		testAppendBlockWriteHook = nil
		testPersistHooksMu.Unlock()

		if err := ds.AppendBlock(blocks[1]); !errors.Is(err, ErrDiskStoreAppendPoisoned) {
			t.Fatalf("subsequent AppendBlock(2) after failure err=%v, want ErrDiskStoreAppendPoisoned", err)
		}
		if err := ds.AppendBlock(blocks[2]); !errors.Is(err, ErrDiskStoreAppendPoisoned) {
			t.Fatalf("subsequent AppendBlock(3) after failure err=%v, want ErrDiskStoreAppendPoisoned", err)
		}
		afterRetryLog, err := os.ReadFile(filepath.Join(caseDir, blocksLogFile))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterRetryLog, afterFailLog) {
			t.Fatalf("poisoned DiskStore unexpectedly wrote more bytes to blocks.log (before=%d, after=%d)",
				len(afterFailLog), len(afterRetryLog))
		}
	})
	_ = raw2
}

// TestT9_TornBlocksLog_AtomicBackupInterruptAtEveryStage verifies that crashing
// or losing power at every intermediate step of atomic backup creation
// (.tmp created 0 bytes, .tmp half-written, .tmp fully written before rename,
// renamed before truncate, and after truncate) never leaves the node permanently
// unbootable: the next startup always recovers cleanly with exact backup bytes
// and zero .tmp residue.
func TestT9_TornBlocksLog_AtomicBackupInterruptAtEveryStage(t *testing.T) {
	dir, blocks, committee, _, _ := buildPersistedBFTBlocksDir(t, "t9-atomic-stages", 2)
	raw1, err := p2p.EncodeBlock(blocks[0])
	if err != nil {
		t.Fatal(err)
	}
	rec1Len := 4 + len(raw1)
	fullLog, err := os.ReadFile(filepath.Join(dir, blocksLogFile))
	if err != nil {
		t.Fatal(err)
	}
	tornLog := append([]byte(nil), fullLog[:rec1Len+128]...)
	expectedTail := append([]byte(nil), tornLog[rec1Len:]...)
	tailSum := sha256.Sum256(expectedTail)
	expectedBackupName := fmt.Sprintf("blocks.log.torn-%d-%s", rec1Len, hex.EncodeToString(tailSum[:])[:8])

	stages := []struct {
		name             string
		hookStage        string
		useAfterBackup   bool
		expectTmpOnCrash bool
		expectFinOnCrash bool
		expectTruncated  bool
	}{
		{name: "TmpCreated0Bytes", hookStage: "after_tmp_create", expectTmpOnCrash: true, expectFinOnCrash: false, expectTruncated: false},
		{name: "TmpHalfWritten", hookStage: "after_tmp_partial", expectTmpOnCrash: true, expectFinOnCrash: false, expectTruncated: false},
		{name: "TmpFullUnrenamed", hookStage: "after_tmp_sync", expectTmpOnCrash: true, expectFinOnCrash: false, expectTruncated: false},
		{name: "RenamedBeforeTruncate", useAfterBackup: true, expectTmpOnCrash: false, expectFinOnCrash: true, expectTruncated: false},
		{name: "AfterTruncate", hookStage: "after_truncate", expectTmpOnCrash: false, expectFinOnCrash: true, expectTruncated: true},
	}

	for _, sc := range stages {
		t.Run(sc.name, func(t *testing.T) {
			caseDir := t.TempDir()
			logPath := filepath.Join(caseDir, blocksLogFile)
			if err := os.WriteFile(logPath, tornLog, 0o644); err != nil {
				t.Fatal(err)
			}

			crashErr := errors.New("simulated crash at " + sc.name)
			testPersistHooksMu.Lock()
			testTornBackupStageHook = nil
			testAfterTornBackupHook = nil
			if sc.useAfterBackup {
				testAfterTornBackupHook = func(backupPath string) error {
					return crashErr
				}
			} else {
				targetStage := sc.hookStage
				testTornBackupStageHook = func(stage, tmpPath, backupPath string) error {
					if stage == targetStage {
						return crashErr
					}
					return nil
				}
			}
			testPersistHooksMu.Unlock()
			t.Cleanup(func() {
				testPersistHooksMu.Lock()
				testTornBackupStageHook = nil
				testAfterTornBackupHook = nil
				testPersistHooksMu.Unlock()
			})

			n1, err := NewDevnetNodeWithConfig(Config{
				Network:          NetworkDevnet,
				DataDir:          caseDir,
				GenesisCommittee: committee,
			})
			if !errors.Is(err, crashErr) {
				if n1 != nil {
					n1.Close()
				}
				t.Fatalf("stage %s: expected injected crash error, got %v", sc.name, err)
			}

			// Verify intermediate on-disk state matches the exact crash point.
			backupPath := filepath.Join(caseDir, expectedBackupName)
			tmpPath := backupPath + ".tmp"

			_, tmpStatErr := os.Stat(tmpPath)
			if sc.expectTmpOnCrash && tmpStatErr != nil {
				t.Fatalf("stage %s: expected .tmp file %s on crash, got stat err=%v", sc.name, tmpPath, tmpStatErr)
			}
			if !sc.expectTmpOnCrash && !errors.Is(tmpStatErr, os.ErrNotExist) {
				t.Fatalf("stage %s: expected no .tmp file on crash, got err=%v", sc.name, tmpStatErr)
			}
			_, finStatErr := os.Stat(backupPath)
			if sc.expectFinOnCrash && finStatErr != nil {
				t.Fatalf("stage %s: expected final backup %s on crash, got stat err=%v", sc.name, backupPath, finStatErr)
			}
			if !sc.expectFinOnCrash && !errors.Is(finStatErr, os.ErrNotExist) {
				t.Fatalf("stage %s: final backup must not exist before atomic rename, got stat err=%v", sc.name, finStatErr)
			}

			curLog, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if sc.expectTruncated {
				if len(curLog) != rec1Len {
					t.Fatalf("stage %s: expected blocks.log truncated to %d, got %d", sc.name, rec1Len, len(curLog))
				}
			} else if !bytes.Equal(curLog, tornLog) {
				t.Fatalf("stage %s: blocks.log mutated before truncate (len=%d, want %d)", sc.name, len(curLog), len(tornLog))
			}

			// Clear hooks and restart: recovery MUST succeed cleanly at every stage.
			testPersistHooksMu.Lock()
			testTornBackupStageHook = nil
			testAfterTornBackupHook = nil
			testPersistHooksMu.Unlock()

			n2, err := NewDevnetNodeWithConfig(Config{
				Network:          NetworkDevnet,
				DataDir:          caseDir,
				GenesisCommittee: committee,
			})
			if err != nil {
				t.Fatalf("stage %s: restart after crash failed: %v", sc.name, err)
			}
			defer n2.Close()

			if n2.Chain.Height() != 1 {
				t.Fatalf("stage %s: recovered height=%d, want 1", sc.name, n2.Chain.Height())
			}
			gotBackup, err := os.ReadFile(backupPath)
			if err != nil {
				t.Fatalf("stage %s: read final backup: %v", sc.name, err)
			}
			if !bytes.Equal(gotBackup, expectedTail) {
				t.Fatalf("stage %s: final backup bytes mismatch (got %d, want %d)", sc.name, len(gotBackup), len(expectedTail))
			}
			if runtime.GOOS != "windows" {
				if fi, err := os.Stat(backupPath); err != nil || fi.Mode().Perm() != 0o600 {
					t.Fatalf("stage %s: backup perms=%o err=%v, want 0600", sc.name, fi.Mode().Perm(), err)
				}
			}
			tmps, _ := filepath.Glob(filepath.Join(caseDir, "*.tmp"))
			if len(tmps) != 0 {
				t.Fatalf("stage %s: unexpected leftover .tmp files after recovery: %v", sc.name, tmps)
			}
			finalLog, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(finalLog, fullLog[:rec1Len]) {
				t.Fatalf("stage %s: final blocks.log mismatch (got %d, want %d)", sc.name, len(finalLog), rec1Len)
			}
		})
	}

	// Stale .tmp with arbitrary garbage content must be cleaned and rewritten, never rejecting startup.
	t.Run("StaleCorruptTmpFileIsReplacedAndCleaned", func(t *testing.T) {
		caseDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(caseDir, blocksLogFile), tornLog, 0o644); err != nil {
			t.Fatal(err)
		}
		tmpPath := filepath.Join(caseDir, expectedBackupName+".tmp")
		if err := os.WriteFile(tmpPath, []byte("corrupt-leftover-tmp-garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
		n, err := NewDevnetNodeWithConfig(Config{
			Network:          NetworkDevnet,
			DataDir:          caseDir,
			GenesisCommittee: committee,
		})
		if err != nil {
			t.Fatalf("expected recovery to replace stale .tmp, got err=%v", err)
		}
		defer n.Close()
		if _, err := os.Stat(tmpPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale .tmp file still exists after recovery: err=%v", err)
		}
		gotBackup, err := os.ReadFile(filepath.Join(caseDir, expectedBackupName))
		if err != nil || !bytes.Equal(gotBackup, expectedTail) {
			t.Fatalf("final backup mismatch after replacing stale .tmp: err=%v len=%d", err, len(gotBackup))
		}
	})
}

// TestT9_TornBlocksLog_CaseBNonEOFDecodeErrorRejectedUnchanged guards the rule
// that in Case (b) (declared length > remaining bytes), if p2p.DecodeBlock
// returns a non-EOF corruption error, startup MUST fail closed with
// ErrCorruptBlocksLog and leave every file in the directory unchanged.
func TestT9_TornBlocksLog_CaseBNonEOFDecodeErrorRejectedUnchanged(t *testing.T) {
	dir, blocks, committee, _, _ := buildPersistedBFTBlocksDir(t, "t9-caseb-noneof", 1)
	raw1, err := p2p.EncodeBlock(blocks[0])
	if err != nil {
		t.Fatal(err)
	}
	rec1Len := 4 + len(raw1)
	fullLog, err := os.ReadFile(filepath.Join(dir, blocksLogFile))
	if err != nil {
		t.Fatal(err)
	}

	// Construct corrupt gob bytes that deterministically trigger a non-EOF error
	// from gob.Decoder (invalid negative message length / type definition error).
	corruptBody := []byte{0x04, 0xff, 0x81, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, decErr := p2p.DecodeBlock(corruptBody); decErr == nil || errors.Is(decErr, io.EOF) || errors.Is(decErr, io.ErrUnexpectedEOF) {
		t.Fatalf("test fixture bug: expected non-EOF DecodeBlock error, got %v", decErr)
	}

	caseDir := t.TempDir()
	var buf bytes.Buffer
	buf.Write(fullLog[:rec1Len])
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(corruptBody)+500)) // declares length > remaining bytes
	buf.Write(hdr[:])
	buf.Write(corruptBody)
	if err := os.WriteFile(filepath.Join(caseDir, blocksLogFile), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	before := snapshotDirFiles(t, caseDir)
	n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		DataDir:          caseDir,
		GenesisCommittee: committee,
	})
	if !errors.Is(err, ErrCorruptBlocksLog) {
		if n != nil {
			n.Close()
		}
		t.Fatalf("expected ErrCorruptBlocksLog for Case (b) non-EOF decode error, got err=%v", err)
	}
	assertDirFilesUnchanged(t, caseDir, before, "case-b-non-eof-decode")
}

// TestT9_TornBlocksLog_BackupDirFsyncStrictlyBeforeTruncate verifies via
// DiskStore.dirSyncer that the directory fsync persisting the atomically renamed
// backup occurs strictly BEFORE blocks.log is truncated, and that a failure of
// that directory fsync aborts recovery leaving blocks.log unchanged.
func TestT9_TornBlocksLog_BackupDirFsyncStrictlyBeforeTruncate(t *testing.T) {
	dir, blocks, _, _, _ := buildPersistedBFTBlocksDir(t, "t9-dirsync-order", 2)
	raw1, err := p2p.EncodeBlock(blocks[0])
	if err != nil {
		t.Fatal(err)
	}
	rec1Len := 4 + len(raw1)
	fullLog, err := os.ReadFile(filepath.Join(dir, blocksLogFile))
	if err != nil {
		t.Fatal(err)
	}
	tornLog := append([]byte(nil), fullLog[:rec1Len+128]...)
	expectedTail := append([]byte(nil), tornLog[rec1Len:]...)
	tailSum := sha256.Sum256(expectedTail)
	expectedBackupName := fmt.Sprintf("blocks.log.torn-%d-%s", rec1Len, hex.EncodeToString(tailSum[:])[:8])

	t.Run("BackupDirFsyncOccursBeforeTruncate", func(t *testing.T) {
		caseDir := t.TempDir()
		logPath := filepath.Join(caseDir, blocksLogFile)
		if err := os.WriteFile(logPath, tornLog, 0o644); err != nil {
			t.Fatal(err)
		}
		backupPath := filepath.Join(caseDir, expectedBackupName)
		tmpPath := backupPath + ".tmp"

		type syncEvent struct {
			logSize    int64
			backupOK   bool
			tmpMissing bool
		}
		var events []syncEvent
		ds := &DiskStore{
			Dir: caseDir,
			dirSyncer: func(syncPath string) error {
				fi, serr := os.Stat(logPath)
				if serr != nil {
					return serr
				}
				gotB, berr := os.ReadFile(backupPath)
				_, tmpErr := os.Stat(tmpPath)
				events = append(events, syncEvent{
					logSize:    fi.Size(),
					backupOK:   berr == nil && bytes.Equal(gotB, expectedTail),
					tmpMissing: errors.Is(tmpErr, os.ErrNotExist),
				})
				return nil
			},
		}

		persisted, torn, err := ds.ScanBlocksReadOnly()
		if err != nil || torn == nil || len(persisted) != 1 {
			t.Fatalf("ScanBlocksReadOnly: len=%d torn=%v err=%v", len(persisted), torn, err)
		}
		if _, err := ds.CommitTornBlocksRecovery(torn, 1); err != nil {
			t.Fatalf("CommitTornBlocksRecovery: %v", err)
		}
		if len(events) != 2 {
			t.Fatalf("expected exactly 2 dirSyncer calls (after backup rename, then after truncate), got %d: %+v", len(events), events)
		}
		if !events[0].backupOK || !events[0].tmpMissing || events[0].logSize != int64(len(tornLog)) {
			t.Fatalf("1st dirSyncer MUST see complete renamed backup, no .tmp, and pre-truncate blocks.log (%d B); got %+v", len(tornLog), events[0])
		}
		if events[1].logSize != int64(rec1Len) {
			t.Fatalf("2nd dirSyncer MUST see truncated blocks.log (%d B); got %+v", rec1Len, events[1])
		}
	})

	t.Run("BackupDirFsyncFailureAbortsWithoutTruncating", func(t *testing.T) {
		caseDir := t.TempDir()
		logPath := filepath.Join(caseDir, blocksLogFile)
		if err := os.WriteFile(logPath, tornLog, 0o644); err != nil {
			t.Fatal(err)
		}
		syncErr := errors.New("simulated backup dir fsync failure")
		ds := &DiskStore{
			Dir: caseDir,
			dirSyncer: func(syncPath string) error {
				return syncErr
			},
		}
		_, torn, err := ds.ScanBlocksReadOnly()
		if err != nil || torn == nil {
			t.Fatalf("ScanBlocksReadOnly: torn=%v err=%v", torn, err)
		}
		if _, err := ds.CommitTornBlocksRecovery(torn, 1); !errors.Is(err, syncErr) {
			t.Fatalf("expected backup dir fsync error, got %v", err)
		}
		afterLog, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterLog, tornLog) {
			t.Fatalf("blocks.log was modified despite backup dir fsync failure (got %d B, want %d B)", len(afterLog), len(tornLog))
		}
	})
}

// TestT9_TornBlocksLog_RunbookLogStringsMatchCode verifies that the exact fixed
// recovery and WAL-ahead warning strings documented in docs/OPERATOR-RUNBOOK.md
// match the format templates emitted by node/node.go verbatim, and that the
// warning uses the accurate >= 1/3 voting-power threshold (never "majority").
func TestT9_TornBlocksLog_RunbookLogStringsMatchCode(t *testing.T) {
	runbookRaw, err := os.ReadFile(filepath.Join("..", "docs", "OPERATOR-RUNBOOK.md"))
	if err != nil {
		t.Fatalf("read docs/OPERATOR-RUNBOOK.md: %v", err)
	}
	runbook := string(runbookRaw)

	// Derive the exact expected runbook placeholder lines directly from the code's
	// format constants so any drift between code and docs fails immediately.
	expectedRecoveryLine := strings.TrimSuffix(
		strings.NewReplacer(
			"height=%d", "height=<H>",
			"offset=%d", "offset=<OFF>",
			"bytes=%d", "bytes=<N>",
			"backup=%s", "backup=<PATH>",
		).Replace(tornRecoveryLogFmt),
		"\n",
	)
	expectedWarningLine := strings.TrimSuffix(
		strings.NewReplacer(
			"last_height=%d", "last_height=<W>",
			"torn height=%d", "torn height=<H>",
			"past height %d", "past height <W>",
		).Replace(tornSignStateAheadWarnFmt),
		"\n",
	)

	if !strings.Contains(runbook, expectedRecoveryLine) {
		t.Fatalf("docs/OPERATOR-RUNBOOK.md missing verbatim recovery log string:\nwant: %s", expectedRecoveryLine)
	}
	if !strings.Contains(runbook, expectedWarningLine) {
		t.Fatalf("docs/OPERATOR-RUNBOOK.md missing verbatim WAL-ahead warning string:\nwant: %s", expectedWarningLine)
	}
	if strings.Contains(tornSignStateAheadWarnFmt, "majority of validators") {
		t.Fatalf("tornSignStateAheadWarnFmt must state >= 1/3 voting power, not majority: %s", tornSignStateAheadWarnFmt)
	}
	if !strings.Contains(tornSignStateAheadWarnFmt, "one-third or more of voting power") {
		t.Fatalf("tornSignStateAheadWarnFmt missing 'one-third or more of voting power': %s", tornSignStateAheadWarnFmt)
	}
	if strings.Contains(runbook, "majority of validators") {
		t.Fatal("docs/OPERATOR-RUNBOOK.md still mentions 'majority of validators' instead of one-third or more of voting power")
	}
	if !strings.Contains(runbook, ".tmp") {
		t.Fatal("docs/OPERATOR-RUNBOOK.md must document <backup>.tmp cleanup behavior")
	}
}
