package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
)

func TestT9_InitValidatorStateRefusesTornBlocksLogUnchanged(t *testing.T) {
	dir := t.TempDir()
	// Create a valid 2-block devnet data dir first (remove WAL afterwards so
	// runInitValidatorState would otherwise succeed if blocks.log were clean).
	n, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:                node.NetworkDevnet,
		DataDir:                dir,
		BFTCommitteeSeeds:      []string{defaultDevSoloValidatorSeed},
		ValidatorSeed:          defaultDevSoloValidatorSeed,
		InitValidatorSignState: true,
	})
	if err != nil {
		t.Fatalf("init devnet node: %v", err)
	}
	if _, err := n.ProduceBlocks(2); err != nil {
		n.Close()
		t.Fatalf("ProduceBlocks(2): %v", err)
	}
	if err := n.Close(); err != nil {
		t.Fatalf("close node: %v", err)
	}
	_ = os.Remove(filepath.Join(dir, "priv_validator_state.json"))

	// Truncate the last record of blocks.log by 10 bytes.
	logPath := filepath.Join(dir, "blocks.log")
	raw, err := os.ReadFile(logPath)
	if err != nil || len(raw) < 20 {
		t.Fatalf("read blocks.log: err=%v len=%d", err, len(raw))
	}
	torn := raw[:len(raw)-10]
	if err := os.WriteFile(logPath, torn, 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runInitValidatorState([]string{
		"-network", "devnet",
		"-dev-solo-validator",
		"-data-dir", dir,
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatalf("expected init-validator-state to refuse torn blocks.log, got exit 0\nstdout:\n%s\nstderr:\n%s",
			stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "plain full node") {
		t.Fatalf("expected clear full-node recovery hint on stderr, got:\n%s", stderr.String())
	}
	// Verify blocks.log unchanged, no backup created, and no priv_validator_state.json created.
	afterLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterLog, torn) {
		t.Fatal("init-validator-state modified torn blocks.log")
	}
	if _, err := os.Stat(filepath.Join(dir, "priv_validator_state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("init-validator-state unexpectedly created priv_validator_state.json (err=%v)", err)
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "blocks.log.torn-*"))
	if len(backups) != 0 {
		t.Fatalf("init-validator-state unexpectedly created torn backup(s): %v", backups)
	}
}

// TestT9_RealProcess_KillDuringTornRecoveryAlwaysRecovers runs in the standard
// test suite (not gated by NOEGESIS_RUN_FAULT_TESTS) and repeatedly kills a
// real `noegesis-node` OS process the instant a torn backup file appears in
// <data-dir>, verifying that atomic .tmp -> fsync -> rename prevents permanent
// content-mismatch lockouts across 25 consecutive kill-during-recovery cycles.
func TestT9_RealProcess_KillDuringTornRecoveryAlwaysRecovers(t *testing.T) {
	binPath := t5BuildNodeBinary(t)

	// Build a real 2-block devnet blocks.log fixture (~20 KiB per record) and
	// truncate record #2 mid-body so every iteration starts from an authentic torn log.
	fixtureDir := t.TempDir()
	fn, err := node.NewDevnetNodeWithConfig(node.Config{
		Network:                node.NetworkDevnet,
		DataDir:                fixtureDir,
		BFTCommitteeSeeds:      []string{defaultDevSoloValidatorSeed},
		ValidatorSeed:          defaultDevSoloValidatorSeed,
		InitValidatorSignState: true,
	})
	if err != nil {
		t.Fatalf("init fixture node: %v", err)
	}
	if _, err := fn.ProduceBlocks(2); err != nil {
		fn.Close()
		t.Fatalf("ProduceBlocks(2): %v", err)
	}
	if err := fn.Close(); err != nil {
		t.Fatalf("close fixture node: %v", err)
	}

	fixtureLogPath := filepath.Join(fixtureDir, "blocks.log")
	offset, tornLen := truncateLastRecordMidBody(t, fixtureLogPath)
	tornLogBytes, err := os.ReadFile(fixtureLogPath)
	if err != nil {
		t.Fatal(err)
	}
	expectedTail := append([]byte(nil), tornLogBytes[offset:]...)
	if len(expectedTail) != tornLen {
		t.Fatalf("unexpected torn tail length: got %d want %d", len(expectedTail), tornLen)
	}

	const iterations = 25
	tmpObserved := 0
	finalObserved := 0

	for iter := 0; iter < iterations; iter++ {
		iterDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(iterDir, "blocks.log"), tornLogBytes, 0o644); err != nil {
			t.Fatal(err)
		}

		// Launch real noegesis-node and kill immediately upon observing ANY
		// blocks.log.torn-* entry (either .tmp or final backup).
		var killOut bytes.Buffer
		cmd1 := exec.Command(binPath,
			"run",
			"-network", "devnet",
			"-bft-committee-seeds", defaultDevSoloValidatorSeed,
			"-addr", "127.0.0.1:0",
			"-data-dir", iterDir,
		)
		cmd1.Stdout = &killOut
		cmd1.Stderr = &killOut
		if err := cmd1.Start(); err != nil {
			t.Fatalf("iter %d: start kill-target node: %v", iter, err)
		}

		exitCh := make(chan error, 1)
		go func() {
			exitCh <- cmd1.Wait()
		}()

		watchDeadline := time.Now().Add(5 * time.Second)
		killed := false
		for !killed && time.Now().Before(watchDeadline) {
			entries, _ := os.ReadDir(iterDir)
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, "blocks.log.torn-") {
					_ = cmd1.Process.Kill()
					killed = true
					if strings.HasSuffix(name, ".tmp") {
						tmpObserved++
					} else {
						finalObserved++
					}
					break
				}
			}
			if !killed {
				select {
				case werr := <-exitCh:
					t.Fatalf("iter %d: node exited unexpectedly before recovery file appeared: err=%v\noutput:\n%s",
						iter, werr, killOut.String())
				default:
				}
				time.Sleep(100 * time.Microsecond)
			}
		}
		if !killed {
			_ = cmd1.Process.Kill()
		}
		<-exitCh

		// Restart cleanly with real noegesis-node on the exact same directory:
		// MUST NEVER fail with "existing torn backup ... content mismatch".
		portRes := reserveTCPPorts(t, 1)
		httpAddr := portRes.Addr(0)
		portRes.ReleaseRange(0, 1)

		var bootOut bytes.Buffer
		cmd2 := exec.Command(binPath,
			"run",
			"-network", "devnet",
			"-bft-committee-seeds", defaultDevSoloValidatorSeed,
			"-addr", httpAddr,
			"-data-dir", iterDir,
		)
		cmd2.Stdout = &bootOut
		cmd2.Stderr = &bootOut
		if err := cmd2.Start(); err != nil {
			t.Fatalf("iter %d: start recovery node: %v", iter, err)
		}
		exit2Ch := make(chan error, 1)
		go func() {
			exit2Ch <- cmd2.Wait()
		}()

		httpClient := &http.Client{Timeout: 500 * time.Millisecond}
		ready := false
		bootDeadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(bootDeadline) {
			select {
			case werr := <-exit2Ch:
				t.Fatalf("iter %d: node failed to start after mid-recovery kill: err=%v\noutput:\n%s",
					iter, werr, bootOut.String())
			default:
			}
			resp, rerr := httpClient.Get("http://" + httpAddr + "/api/status")
			if rerr == nil {
				var st node.StatusResponse
				derr := json.NewDecoder(resp.Body).Decode(&st)
				_ = resp.Body.Close()
				if derr == nil && st.Height == 1 {
					ready = true
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = cmd2.Process.Kill()
		<-exit2Ch
		if !ready {
			t.Fatalf("iter %d: restarted node never became ready at height 1\noutput:\n%s", iter, bootOut.String())
		}

		// Verify exact final backup exists and zero .tmp files remain.
		tmps, _ := filepath.Glob(filepath.Join(iterDir, "blocks.log.torn-*.tmp"))
		if len(tmps) != 0 {
			t.Fatalf("iter %d: leftover .tmp files after clean recovery: %v", iter, tmps)
		}
		backups, _ := filepath.Glob(filepath.Join(iterDir, "blocks.log.torn-*"))
		if len(backups) != 1 {
			t.Fatalf("iter %d: expected exactly 1 final torn backup, got %v", iter, backups)
		}
		gotBackup, err := os.ReadFile(backups[0])
		if err != nil {
			t.Fatalf("iter %d: read backup %s: %v", iter, backups[0], err)
		}
		if !bytes.Equal(gotBackup, expectedTail) {
			t.Fatalf("iter %d: final backup bytes mismatch (got %d, want %d)", iter, len(gotBackup), len(expectedTail))
		}
	}

	t.Logf("Real-process kill-during-recovery %d/%d PASS (observed .tmp=%d, final=%d)",
		iterations, iterations, tmpObserved, finalObserved)
}

// truncateLastRecordMidBody truncates the final length-prefixed record of
// blocks.log halfway through its payload and returns the truncated byte length.
func truncateLastRecordMidBody(t *testing.T, logPath string) (offset int64, tornLen int) {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read %s: %v", logPath, err)
	}
	pos := 0
	lastOff := 0
	lastSize := 0
	for pos < len(raw) {
		if pos+4 > len(raw) {
			t.Fatalf("unexpected short header at %d in %s", pos, logPath)
		}
		n := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		if n <= 0 || pos+4+n > len(raw) {
			t.Fatalf("invalid frame size %d at %d in %s (file len %d)", n, pos, logPath, len(raw))
		}
		lastOff = pos
		lastSize = 4 + n
		pos += lastSize
	}
	if lastSize < 16 {
		t.Fatalf("expected non-empty final block record in %s, got %d bytes", logPath, lastSize)
	}
	cut := lastSize / 2
	if err := os.WriteFile(logPath, raw[:lastOff+cut], 0o644); err != nil {
		t.Fatalf("write truncated %s: %v", logPath, err)
	}
	return int64(lastOff), cut
}

func assertTornBackupExists(t *testing.T, dataDir string, wantBytes int) string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dataDir, "blocks.log.torn-*"))
	if err != nil {
		t.Fatalf("glob torn backups in %s: %v", dataDir, err)
	}
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 blocks.log.torn-* backup in %s, got %d (%v)", dataDir, len(matches), matches)
	}
	st, err := os.Stat(matches[0])
	if err != nil {
		t.Fatalf("stat backup %s: %v", matches[0], err)
	}
	if wantBytes > 0 && int(st.Size()) != wantBytes {
		t.Fatalf("backup %s size=%d, want %d", matches[0], st.Size(), wantBytes)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("backup %s mode=%04o, want 0600", matches[0], st.Mode().Perm())
	}
	return matches[0]
}

// TestT9A_SingleValidatorTornLogRecoversAndCatchesUp runs 4 real validator
// processes, kills val-3, tears its final blocks.log record mid-body while
// val-0..2 keep producing blocks, restarts val-3 with the real production
// binary, and verifies val-3 recovers, creates an 0600 backup, catches up, and
// matches all 4 nodes across every height with zero double-sign evidence.
func TestT9A_SingleValidatorTornLogRecoversAndCatchesUp(t *testing.T) {
	requireExtendedFaultTests(t)
	binPath := t5BuildNodeBinary(t)
	const bftInterval = 1 * time.Second

	cl := newT5Cluster(t, binPath, "t9a-single-torn", bftInterval)
	cl.StartAllValidators()
	cl.waitForMinHeightAndPeers(cl.vals, 3, 3, 40*time.Second)

	victim := cl.vals[3]
	others := cl.vals[:3]
	cl.KillProc(victim)

	off, cutBytes := truncateLastRecordMidBody(t, filepath.Join(victim.dataDir, "blocks.log"))
	t.Logf("T9A truncated %s blocks.log at offset=%d (tornBytes=%d)", victim.name, off, cutBytes)

	// Remaining 3 validators keep advancing while victim is down with a torn log.
	stOther := cl.waitForMinHeightAndPeers(others, 6, 2, 30*time.Second)
	targetH := uint64(0)
	for _, h := range stOther {
		if h > targetH {
			targetH = h
		}
	}

	// Restart victim with real production noegesis-node binary.
	cl.startProc(victim)
	cl.waitForMinHeightAndPeers(cl.vals, targetH+3, 3, 45*time.Second)

	backupPath := assertTornBackupExists(t, victim.dataDir, cutBytes)
	t.Logf("T9A verified torn backup %s (%d bytes)", filepath.Base(backupPath), cutBytes)

	commonH := cl.assertFullClusterHealthyAndIdentical(cl.vals, targetH+3)
	cl.assertNoDoubleSignEvidence(cl.vals)
	t.Logf("T9A PASS: recovered %s caught up and matched all 4 nodes across heights 1..%d", victim.name, commonH)
}

func buildNodeT9HelperBinary(t *testing.T) string {
	t.Helper()
	name := "node-t9-helper.test"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	outPath := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "test", "-c", "-o", outPath, "../../node")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile ./node T9 helper test binary: %v\n%s", err, string(out))
	}
	return outPath
}

// The recovered validators are still appending. LoadBlocks expects a
// stable file size, so take exactly the committed prefix already compared
// over HTTP. A short or invalid record anywhere in that prefix must fail.
func snapshotT9Prefix(t *testing.T, dir string, height uint64) *node.DiskStore {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "blocks.log"))
	if err != nil {
		t.Fatal(err)
	}
	end := 0
	for h := uint64(1); h <= height; h++ {
		if len(raw)-end < 4 {
			t.Fatalf("%s: missing header at %d", dir, h)
		}
		n := binary.BigEndian.Uint32(raw[end : end+4])
		end += 4
		if n == 0 || n > node.MaxPersistedBlockRecordBytes || int(n) > len(raw)-end {
			t.Fatalf("%s: invalid persisted frame at %d (size %d)", dir, h, n)
		}
		end += int(n)
	}
	snapshot := t.TempDir()
	if err := os.WriteFile(filepath.Join(snapshot, "blocks.log"), raw[:end], 0600); err != nil {
		t.Fatal(err)
	}
	return &node.DiskStore{Dir: snapshot}
}

// TestT9B_AllFourValidatorsMidWriteCrashSameHeightRecoversLockedHash launches
// all 4 validators via the ./node test-binary helper (zero production hooks) so
// all 4 genuinely crash mid-AppendBlock at the exact same height H=4 AFTER
// fsyncing their height-4 lock/precommit in priv_validator_state.json and
// writing half of block 4 to blocks.log. All 4 then restart with the real
// production noegesis-node binary; height H's committed hash MUST equal the
// pre-crash locked hash in priv_validator_state.json, heights 1..H-1 MUST be
// unchanged, the chain MUST advance past H+3, and zero validator may sign
// conflicting hashes at height H.
func TestT9B_AllFourValidatorsMidWriteCrashSameHeightRecoversLockedHash(t *testing.T) {
	requireExtendedFaultTests(t)
	prodBin := t5BuildNodeBinary(t)
	helperBin := buildNodeT9HelperBinary(t)
	const (
		bftInterval = 1 * time.Second
		crashHeight = uint64(4)
	)

	cl := newT5Cluster(t, prodBin, "t9b-all4-midwrite", bftInterval)
	barrierDir := filepath.Join(cl.rootDir, "midwrite-barrier")
	if err := os.MkdirAll(barrierDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Parse cl.realityFeeds ("arxiv=url,github=url") into a map for the helper spec.
	feedsMap := make(map[string]string)
	for _, kv := range strings.Split(cl.realityFeeds, ",") {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) == 2 {
			feedsMap[parts[0]] = parts[1]
		}
	}

	// Launch all 4 validators via the ./node test helper binary configured to
	// tear-write blocks.log at crashHeight=4 and exit 99 at the shared barrier.
	helperCmds := make([]*exec.Cmd, len(cl.vals))
	helperDone := make([]chan error, len(cl.vals))
	helperLogs := make([]*os.File, len(cl.vals))
	for i, np := range cl.vals {
		spec := map[string]any{
			"genesis_file":    cl.genesisFile,
			"node_id":         np.name,
			"addr":            np.httpAddr,
			"p2p_addr":        np.p2pAddr,
			"data_dir":        np.dataDir,
			"peers":           np.peers,
			"validator_key":   np.keyFile,
			"bft_interval_ms": bftInterval.Milliseconds(),
			"reality_feeds":   feedsMap,
			"crash_height":    crashHeight,
			"barrier_dir":     barrierDir,
			"barrier_total":   len(cl.vals),
		}
		rawSpec, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		specPath := filepath.Join(cl.rootDir, fmt.Sprintf("%s-helper-spec.json", np.name))
		if err := os.WriteFile(specPath, rawSpec, 0o600); err != nil {
			t.Fatal(err)
		}
		lf, err := os.OpenFile(np.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		helperLogs[i] = lf
		cmd := exec.Command(helperBin, "-test.run", "^TestT9_HelperMidWriteCrashValidator$", "-test.count=1")
		cmd.Env = append(os.Environ(), "NOEGESIS_T9_TEST_HELPER_SPEC="+specPath)
		cmd.Stdout = lf
		cmd.Stderr = lf
		if np.releasePorts != nil {
			np.releasePorts()
			np.releasePorts = nil
		}
		if err := cmd.Start(); err != nil {
			_ = lf.Close()
			t.Fatalf("start helper %s: %v", np.name, err)
		}
		helperCmds[i] = cmd
		doneCh := make(chan error, 1)
		helperDone[i] = doneCh
		go func(c *exec.Cmd, ch chan error) {
			ch <- c.Wait()
		}(cmd, doneCh)
	}
	t.Cleanup(func() {
		for i, c := range helperCmds {
			if c != nil && c.Process != nil {
				_ = c.Process.Kill()
			}
			if helperLogs[i] != nil {
				_ = helperLogs[i].Close()
			}
		}
	})

	// Wait for all 4 validators to crash mid-write at crashHeight (exit code 99).
	deadline := time.Now().Add(45 * time.Second)
	for i, ch := range helperDone {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out waiting for %s mid-write crash at height %d\n%s",
				cl.vals[i].name, crashHeight, cl.dumpLogsOnFailure())
		}
		select {
		case err := <-ch:
			_ = helperLogs[i].Close()
			helperLogs[i] = nil
			helperCmds[i] = nil
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 99 {
				t.Fatalf("%s exited with %v (want exit code 99 mid-write crash)\n%s",
					cl.vals[i].name, err, cl.dumpLogsOnFailure())
			}
		case <-time.After(rem):
			t.Fatalf("timed out waiting for %s mid-write crash at height %d\n%s",
				cl.vals[i].name, crashHeight, cl.dumpLogsOnFailure())
		}
	}

	// Inspect pre-restart persisted state across all 4 validators:
	// 1. Every validator's blocks.log MUST have exactly crashHeight-1 complete
	//    blocks plus a torn tail at crashHeight.
	// 2. Every validator's priv_validator_state.json MUST be at LastHeight==crashHeight
	//    with the EXACT SAME non-zero locked/signed block hash for height H.
	preCommitments := make(map[uint64]t5BlockCommitment)
	var lockedHashH string
	for i, np := range cl.vals {
		ds := &node.DiskStore{Dir: np.dataDir}
		complete, torn, err := ds.ScanBlocksReadOnly()
		if err != nil {
			t.Fatalf("pre-restart ScanBlocksReadOnly(%s): %v", np.name, err)
		}
		if uint64(len(complete)) != crashHeight-1 || torn == nil || torn.Height != crashHeight {
			t.Fatalf("pre-restart %s expected %d complete blocks + torn height %d, got complete=%d torn=%+v",
				np.name, crashHeight-1, crashHeight, len(complete), torn)
		}
		if i == 0 {
			for _, b := range complete {
				preCommitments[b.Header.Height] = t5BlockCommitment{
					hash:      strings.ToLower(b.Hash().Hex()),
					stateRoot: strings.ToLower(b.Header.StateRoot.Hex()),
				}
			}
		}

		walRaw, err := os.ReadFile(filepath.Join(np.dataDir, "priv_validator_state.json"))
		if err != nil {
			t.Fatalf("read %s priv_validator_state.json: %v", np.name, err)
		}
		var wal p2p.ValidatorSignState
		if err := json.Unmarshal(walRaw, &wal); err != nil {
			t.Fatalf("parse %s priv_validator_state.json: %v", np.name, err)
		}
		if wal.LastHeight != crashHeight {
			t.Fatalf("pre-restart %s WAL LastHeight=%d, want %d (must have crashed mid-write at H, not H+1)",
				np.name, wal.LastHeight, crashHeight)
		}
		hHex := strings.ToLower(wal.LockedBlockHash)
		if wal.LockedHeight != crashHeight || hHex == "" || hHex == strings.Repeat("0", 64) {
			hHex = strings.ToLower(wal.LastBlockHash)
		}
		if hHex == "" || hHex == strings.Repeat("0", 64) {
			t.Fatalf("pre-restart %s WAL missing non-zero locked/signed block hash at height %d: %+v",
				np.name, crashHeight, wal)
		}
		if lockedHashH == "" {
			lockedHashH = hHex
		} else if lockedHashH != hHex {
			t.Fatalf("pre-restart locked hash mismatch at height %d: %s has %s vs %s",
				crashHeight, np.name, hHex, lockedHashH)
		}
		t.Logf("T9B pre-restart %s OK: complete=1..%d tornH=%d (%d B) wal_last_h=%d locked_hash=%s",
			np.name, len(complete), torn.Height, len(torn.RawBytes), wal.LastHeight, hHex[:16])
	}

	// Restart ALL 4 validators using the REAL production noegesis-node binary!
	cl.StartAllValidators()
	cl.waitForMinHeightAndPeers(cl.vals, crashHeight+3, 3, 50*time.Second)

	// Verify all 4 created 0600 torn backups.
	for _, np := range cl.vals {
		bp := assertTornBackupExists(t, np.dataDir, 0)
		t.Logf("T9B %s recovered backup: %s", np.name, filepath.Base(bp))
	}

	// Verify heights 1..H-1 are unchanged across all 4 nodes.
	if err := verifyRecordedCommitmentsUnchanged(cl.httpClient, cl.ValidatorURLs(), preCommitments); err != nil {
		t.Fatalf("T9B pre-crash heights 1..%d changed after recovery: %v", crashHeight-1, err)
	}

	// Verify height H's committed hash equals pre-crash lockedHashH on ALL 4 nodes.
	for _, np := range cl.vals {
		resp, err := cl.httpClient.Get(fmt.Sprintf("%s/api/block?height=%d", np.URL(), crashHeight))
		if err != nil {
			t.Fatalf("query %s height %d: %v", np.name, crashHeight, err)
		}
		var blkResp node.BlockCommitmentResponse
		decErr := json.NewDecoder(resp.Body).Decode(&blkResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil {
			t.Fatalf("query %s height %d HTTP %d err=%v", np.name, crashHeight, resp.StatusCode, decErr)
		}
		gotH := strings.ToLower(blkResp.Hash)
		if gotH != lockedHashH {
			t.Fatalf("T9B %s committed height %d hash=%s != pre-crash WAL locked hash=%s",
				np.name, crashHeight, gotH, lockedHashH)
		}
	}

	// Verify full cluster agreement across all heights and zero double-sign evidence.
	commonH := cl.assertFullClusterHealthyAndIdentical(cl.vals, crashHeight+3)
	cl.assertNoDoubleSignEvidence(cl.vals)

	// Verify every validator's persisted QC at height H has only votes for lockedHashH
	// and no duplicate/conflicting vote for the same validator at (H, round, type).
	for _, np := range cl.vals {
		ds := snapshotT9Prefix(t, np.dataDir, commonH)
		blks, err := ds.LoadBlocks()
		if err != nil {
			t.Fatalf("post-recovery LoadBlocks(%s): %v", np.name, err)
		}
		if uint64(len(blks)) < crashHeight {
			t.Fatalf("post-recovery %s has %d blocks < %d", np.name, len(blks), crashHeight)
		}
		bH := blks[crashHeight-1]
		if bH.Header.Height != crashHeight || strings.ToLower(bH.Hash().Hex()) != lockedHashH {
			t.Fatalf("post-recovery %s persisted block %d hash=%s != %s", np.name, bH.Header.Height, bH.Hash().Hex(), lockedHashH)
		}
		if bH.QC == nil {
			t.Fatalf("post-recovery %s block %d missing QC", np.name, crashHeight)
		}
		seenSigner := make(map[string]string)
		for _, v := range bH.QC.Votes {
			addr := v.ValidatorAddr.String()
			bh := strings.ToLower(bH.QC.BlockHash.Hex())
			if bh != lockedHashH {
				t.Fatalf("post-recovery %s block %d QC block hash=%s != locked %s", np.name, crashHeight, bh, lockedHashH)
			}
			if prev, dup := seenSigner[addr]; dup && prev != bh {
				t.Fatalf("post-recovery %s validator %s signed conflicting hashes at height %d", np.name, addr, crashHeight)
			}
			seenSigner[addr] = bh
		}
	}

	t.Logf("T9B PASS: all 4 validators crashed mid-write at height %d, recovered locked hash %s, preserved 1..%d, and advanced identically to height %d",
		crashHeight, lockedHashH[:16], crashHeight-1, commonH)
}
