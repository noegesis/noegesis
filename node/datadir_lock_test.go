package node

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	envDataDirLockHelperMode = "NOEGESIS_TEST_DATADIR_LOCK_HELPER_MODE"
	envDataDirLockHelperDir  = "NOEGESIS_TEST_DATADIR_LOCK_HELPER_DIR"
)

// TestHelperDataDirLockProcess is a cross-platform subprocess entry point invoked
// by TestT9_DataDirLock_* tests via os.Executable() so cross-process OS file lock
// enforcement works identically on Linux, macOS, and Windows.
func TestHelperDataDirLockProcess(t *testing.T) {
	mode := os.Getenv(envDataDirLockHelperMode)
	if mode == "" {
		return
	}
	dir := os.Getenv(envDataDirLockHelperDir)
	switch mode {
	case "hold-node":
		n, err := NewDevnetNodeWithConfig(Config{
			Network: NetworkDevnet,
			DataDir: dir,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "LOCK_ERR:%v\n", err)
			os.Exit(2)
		}
		defer n.Close()
		// Produce 1 block so blocks.log & node-identity.json exist while held.
		if _, err := n.ProduceBlocks(1); err != nil {
			fmt.Fprintf(os.Stderr, "PRODUCE_ERR:%v\n", err)
			os.Exit(3)
		}
		fmt.Println("READY")
		// Wait until killed by parent (SIGKILL / TerminateProcess) or stdin EOF.
		_, _ = bufio.NewReader(os.Stdin).ReadByte()
		os.Exit(0)
	case "try-node":
		n, err := NewDevnetNodeWithConfig(Config{
			Network: NetworkDevnet,
			DataDir: dir,
		})
		if err != nil {
			if errors.Is(err, ErrDataDirLocked) {
				fmt.Fprintf(os.Stderr, "ERR_DATADIR_LOCKED:%v\n", err)
				os.Exit(42)
			}
			fmt.Fprintf(os.Stderr, "OTHER_ERR:%v\n", err)
			os.Exit(43)
		}
		h := n.Chain.Height()
		_ = n.Close()
		fmt.Printf("OPENED_OK:%d\n", h)
		os.Exit(0)
	case "sleep-child":
		fmt.Println("CHILD_READY")
		_, _ = bufio.NewReader(os.Stdin).ReadByte()
		os.Exit(0)
	default:
		os.Exit(99)
	}
}

func spawnLockHelper(t *testing.T, mode, dir string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHelperDataDirLockProcess$")
	cmd.Env = append(os.Environ(),
		envDataDirLockHelperMode+"="+mode,
		envDataDirLockHelperDir+"="+dir,
	)
	return cmd
}

func TestT9_DataDirLock_SameProcessExclusionAndCleanRelease(t *testing.T) {
	dir := t.TempDir()

	n1, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dir,
	})
	if err != nil {
		t.Fatalf("first NewDevnetNodeWithConfig: %v", err)
	}
	defer n1.Close()

	lockPath := filepath.Join(dir, dataDirLockFile)
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("expected %s to exist while node holds lock: %v", lockPath, err)
	}

	// Second node on the exact same DataDir MUST fail with ErrDataDirLocked.
	if n2, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, DataDir: dir}); err == nil {
		_ = n2.Close()
		t.Fatalf("second NewDevnetNodeWithConfig on locked dir unexpectedly succeeded")
	} else if !errors.Is(err, ErrDataDirLocked) {
		t.Fatalf("second NewDevnetNodeWithConfig err=%v, want ErrDataDirLocked", err)
	}

	// Direct AcquireDataDirLock on the same dir MUST also fail with ErrDataDirLocked.
	if lk, err := AcquireDataDirLock(dir); err == nil {
		_ = lk.Close()
		t.Fatalf("AcquireDataDirLock on locked dir unexpectedly succeeded")
	} else if !errors.Is(err, ErrDataDirLocked) {
		t.Fatalf("AcquireDataDirLock err=%v, want ErrDataDirLocked", err)
	}

	// Equivalent normalized path (dir/./../<base>) MUST also fail with ErrDataDirLocked.
	equivDir := filepath.Join(dir, ".", "..", filepath.Base(dir))
	if lk, err := AcquireDataDirLock(equivDir); err == nil {
		_ = lk.Close()
		t.Fatalf("AcquireDataDirLock on equivalent relative path unexpectedly succeeded")
	} else if !errors.Is(err, ErrDataDirLocked) {
		t.Fatalf("AcquireDataDirLock(%s) err=%v, want ErrDataDirLocked", equivDir, err)
	}

	// Concurrent Close() calls must be race-free and idempotent.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = n1.Close()
		}()
	}
	wg.Wait()

	// Lock file MUST remain on disk (never unlinked on Close to avoid unlink-vs-open races).
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("expected %s to remain on disk after Close: %v", lockPath, err)
	}

	// Re-opening after Close() MUST succeed immediately.
	n3, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dir,
	})
	if err != nil {
		t.Fatalf("re-open after Close failed: %v", err)
	}
	defer n3.Close()
}

func TestT9_DataDirLock_StartupFailureReleasesLock(t *testing.T) {
	dir := t.TempDir()

	// Trigger a startup failure AFTER AcquireDataDirLock (missing priv_validator_state.json).
	if n, err := NewDevnetNodeWithConfig(Config{
		Network:           NetworkDevnet,
		DataDir:           dir,
		ValidatorSeed:     "t9-startup-fail-v1",
		BFTCommitteeSeeds: []string{"t9-startup-fail-v1"},
		P2PAddr:           "127.0.0.1:0",
	}); err == nil {
		_ = n.Close()
		t.Fatalf("expected validator startup without WAL to fail")
	}

	// Lock MUST have been released on startup error so a subsequent valid boot succeeds.
	n2, err := NewDevnetNodeWithConfig(Config{
		Network:                NetworkDevnet,
		DataDir:                dir,
		ValidatorSeed:          "t9-startup-fail-v1",
		BFTCommitteeSeeds:      []string{"t9-startup-fail-v1"},
		InitValidatorSignState: true,
		P2PAddr:                "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("valid boot after failed startup failed (lock leaked?): %v", err)
	}
	defer n2.Close()
}

func TestT9_DataDirLock_SymlinkAndDirectoryAdversarial(t *testing.T) {
	t.Run("DirectoryAtLockPathRejected", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, dataDirLockFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if lk, err := AcquireDataDirLock(dir); err == nil {
			_ = lk.Close()
			t.Fatalf("AcquireDataDirLock unexpectedly succeeded when LOCK is a directory")
		}
	})

	t.Run("SymlinkLockFileRefusedWithoutTouchingTarget", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "precious.txt")
		wantContent := []byte("do-not-clobber-secret-data\n")
		if err := os.WriteFile(target, wantContent, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, dataDirLockFile)); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("os.Symlink unavailable on unprivileged Windows runner: %v", err)
			}
			t.Fatal(err)
		}
		if lk, err := AcquireDataDirLock(dir); err == nil {
			_ = lk.Close()
			t.Fatalf("AcquireDataDirLock unexpectedly followed symlink LOCK file")
		}
		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, wantContent) {
			t.Fatalf("symlink target was modified: got %q, want %q", got, wantContent)
		}
	})

	t.Run("SymlinkedDataDirBlockedBySameLock", func(t *testing.T) {
		realDir := filepath.Join(t.TempDir(), "real")
		aliasDir := filepath.Join(t.TempDir(), "alias")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, aliasDir); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("os.Symlink unavailable on unprivileged Windows runner: %v", err)
			}
			t.Fatal(err)
		}
		lk1, err := AcquireDataDirLock(realDir)
		if err != nil {
			t.Fatalf("AcquireDataDirLock(realDir): %v", err)
		}
		defer lk1.Close()

		if lk2, err := AcquireDataDirLock(aliasDir); err == nil {
			_ = lk2.Close()
			t.Fatalf("AcquireDataDirLock(aliasDir) unexpectedly succeeded while realDir was locked")
		} else if !errors.Is(err, ErrDataDirLocked) {
			t.Fatalf("AcquireDataDirLock(aliasDir) err=%v, want ErrDataDirLocked", err)
		}
	})
}

func TestT9_DataDirLock_ChildProcessDoesNotInheritLock(t *testing.T) {
	dir := t.TempDir()
	lk1, err := AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("AcquireDataDirLock: %v", err)
	}

	child := spawnLockHelper(t, "sleep-child", dir)
	stdin, err := child.StdinPipe()
	if err != nil {
		_ = lk1.Close()
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		_ = lk1.Close()
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		_ = lk1.Close()
		t.Fatalf("start child: %v", err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		if child.Process != nil {
			_ = child.Process.Kill()
		}
		_ = child.Wait()
	})

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || !strings.Contains(line, "CHILD_READY") {
		_ = lk1.Close()
		t.Fatalf("child did not report CHILD_READY: line=%q err=%v", line, err)
	}

	// Release parent's lock while child is still alive. If child inherited the
	// lock fd/handle, the next AcquireDataDirLock would fail with ErrDataDirLocked.
	if err := lk1.Close(); err != nil {
		t.Fatalf("lk1.Close: %v", err)
	}
	lk2, err := AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("re-acquire while child still alive failed (lock fd/handle leaked to child!): %v", err)
	}
	_ = lk2.Close()
}

func TestT9_DataDirLock_CrossProcessExclusionAndSIGKILLImmediateRestart(t *testing.T) {
	dir := t.TempDir()

	// 1. Start subprocess A holding DataDir lock and producing block 1.
	cmdA := spawnLockHelper(t, "hold-node", dir)
	stdinA, err := cmdA.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutA, err := cmdA.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrA bytes.Buffer
	cmdA.Stderr = &stderrA
	if err := cmdA.Start(); err != nil {
		t.Fatalf("start subprocess A: %v", err)
	}
	t.Cleanup(func() {
		_ = stdinA.Close()
		if cmdA.Process != nil {
			_ = cmdA.Process.Kill()
		}
		_ = cmdA.Wait()
	})

	readyCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdoutA).ReadString('\n')
		readyCh <- line
	}()
	select {
	case line := <-readyCh:
		if !strings.Contains(line, "READY") {
			t.Fatalf("subprocess A failed to become ready: line=%q stderr=%s", line, stderrA.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("timeout waiting for subprocess A READY; stderr=%s", stderrA.String())
	}

	// Record blocks.log snapshot before concurrent rival attempts.
	blocksLogPath := filepath.Join(dir, blocksLogFile)
	beforeLog, err := os.ReadFile(blocksLogPath)
	if err != nil || len(beforeLog) == 0 {
		t.Fatalf("expected non-empty blocks.log from subprocess A: err=%v len=%d", err, len(beforeLog))
	}

	// 2. While subprocess A is alive, parent MUST fail with ErrDataDirLocked.
	if n, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, DataDir: dir}); err == nil {
		_ = n.Close()
		t.Fatalf("parent NewDevnetNodeWithConfig unexpectedly succeeded while subprocess A holds lock")
	} else if !errors.Is(err, ErrDataDirLocked) {
		t.Fatalf("parent NewDevnetNodeWithConfig err=%v, want ErrDataDirLocked", err)
	}

	// 3. While subprocess A is alive, subprocess B MUST also fail with ErrDataDirLocked (exit 42).
	cmdB := spawnLockHelper(t, "try-node", dir)
	outB, errB := cmdB.CombinedOutput()
	if errB == nil {
		t.Fatalf("subprocess B unexpectedly succeeded while subprocess A holds lock: %s", string(outB))
	}
	var exitErr *exec.ExitError
	if !errors.As(errB, &exitErr) || exitErr.ExitCode() != 42 {
		t.Fatalf("subprocess B exit=%v (want 42 / ErrDataDirLocked), output:\n%s", errB, string(outB))
	}

	// blocks.log MUST be untouched by rival attempts.
	afterLog, err := os.ReadFile(blocksLogPath)
	if err != nil || !bytes.Equal(beforeLog, afterLog) {
		t.Fatalf("blocks.log changed after rejected rival attempts: err=%v before=%d after=%d", err, len(beforeLog), len(afterLog))
	}

	// 4. Hard-kill subprocess A (SIGKILL on Unix, TerminateProcess on Windows).
	if err := cmdA.Process.Kill(); err != nil {
		t.Fatalf("kill subprocess A: %v", err)
	}
	_ = cmdA.Wait()

	// 5. Immediately after hard-kill, subprocess C MUST acquire lock and replay height 1.
	cmdC := spawnLockHelper(t, "try-node", dir)
	outC, errC := cmdC.CombinedOutput()
	if errC != nil {
		t.Fatalf("subprocess C failed immediately after SIGKILL of A: err=%v output:\n%s", errC, string(outC))
	}
	if !strings.Contains(string(outC), "OPENED_OK:1") {
		t.Fatalf("subprocess C output=%q, want OPENED_OK:1", string(outC))
	}
}

// TestT9_DataDirLock_AcquiresLockBeforeTouchingDataDir guards against opening
// or creating any data-dir files/subdirectories (e.g. OpenDiskStore, brains/,
// exams/, node-identity.json) before AcquireDataDirLock succeeds.
func TestT9_DataDirLock_AcquiresLockBeforeTouchingDataDir(t *testing.T) {
	dir := t.TempDir()
	lk, err := AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("AcquireDataDirLock: %v", err)
	}
	defer lk.Close()

	if n, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dir,
	}); err == nil {
		_ = n.Close()
		t.Fatalf("NewDevnetNodeWithConfig unexpectedly succeeded on locked empty dir")
	} else if !errors.Is(err, ErrDataDirLocked) {
		t.Fatalf("NewDevnetNodeWithConfig err=%v, want ErrDataDirLocked", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("os.ReadDir(%s): %v", dir, err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 1 || names[0] != dataDirLockFile {
		t.Fatalf("locked dir was modified before lock check: entries=%v, want only [%s]", names, dataDirLockFile)
	}
}

// TestT9_DataDirLock_HeldDuringClosePeersSave guards against releasing dirLock
// before Peer.Close() finishes persisting peers.dat on shutdown.
func TestT9_DataDirLock_HeldDuringClosePeersSave(t *testing.T) {
	dir := t.TempDir()
	n, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dir,
		P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig: %v", err)
	}

	// Replace peers.dat with a non-empty directory so shutdown save fails and
	// invokes Peer.OnPeersSaveError synchronously inside Peer.Close().
	peersPath := filepath.Join(dir, "peers.dat")
	_ = os.Remove(peersPath)
	blockerDir := filepath.Join(peersPath, "nonempty")
	if err := os.MkdirAll(blockerDir, 0o755); err != nil {
		_ = n.Close()
		t.Fatalf("mkdir blocker %s: %v", blockerDir, err)
	}
	if err := os.WriteFile(filepath.Join(blockerDir, "keep"), []byte("x"), 0o600); err != nil {
		_ = n.Close()
		t.Fatalf("write blocker file: %v", err)
	}

	var cbCalled atomic.Int32
	var cbErrMu sync.Mutex
	var cbCheckErr error
	n.Peer.OnPeersSaveError = func(saveErr error) {
		cbCalled.Add(1)
		lk, lerr := AcquireDataDirLock(dir)
		if lerr == nil {
			_ = lk.Close()
			cbErrMu.Lock()
			cbCheckErr = fmt.Errorf("dirLock was already released during Peer.Close() OnPeersSaveError (saveErr=%v)", saveErr)
			cbErrMu.Unlock()
			return
		}
		if !errors.Is(lerr, ErrDataDirLocked) {
			cbErrMu.Lock()
			cbCheckErr = fmt.Errorf("AcquireDataDirLock inside OnPeersSaveError returned %v, want ErrDataDirLocked", lerr)
			cbErrMu.Unlock()
		}
	}

	_ = n.Close()

	if cbCalled.Load() == 0 {
		t.Fatalf("expected Peer.OnPeersSaveError to be invoked during Close when peers.dat is a non-empty directory")
	}
	cbErrMu.Lock()
	errCheck := cbCheckErr
	cbErrMu.Unlock()
	if errCheck != nil {
		t.Fatal(errCheck)
	}

	// After Close() returns, the lock MUST be released cleanly.
	lk, err := AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("AcquireDataDirLock after Close failed: %v", err)
	}
	_ = lk.Close()
}
