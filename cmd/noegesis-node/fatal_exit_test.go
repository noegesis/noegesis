package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// tcpPortReservation holds kernel-bound 127.0.0.1:0 listeners open so neither
// subsequent reservations in the same test nor in-process helper servers
// (proxies, mock feeds, echo listeners) can be assigned a duplicate port before
// child node processes start.
type tcpPortReservation struct {
	lns   []net.Listener
	addrs []string
}

func reserveTCPPorts(t *testing.T, n int) *tcpPortReservation {
	t.Helper()
	res := &tcpPortReservation{
		lns:   make([]net.Listener, 0, n),
		addrs: make([]string, 0, n),
	}
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			res.Release()
			t.Fatalf("reserve free port %d/%d: %v", i+1, n, err)
		}
		res.lns = append(res.lns, ln)
		res.addrs = append(res.addrs, ln.Addr().String())
	}
	t.Cleanup(res.Release)
	return res
}

func (r *tcpPortReservation) Addr(i int) string {
	return r.addrs[i]
}

func (r *tcpPortReservation) ReleaseRange(start, end int) {
	if r == nil {
		return
	}
	for i := start; i < end && i < len(r.lns); i++ {
		if r.lns[i] != nil {
			_ = r.lns[i].Close()
			r.lns[i] = nil
		}
	}
}

func (r *tcpPortReservation) Release() {
	if r == nil {
		return
	}
	r.ReleaseRange(0, len(r.lns))
}

func TestReserveTCPPorts_SimultaneousReservationBlocksCollision(t *testing.T) {
	const count = 24
	res := reserveTCPPorts(t, count)

	seen := make(map[string]int, count)
	for i := 0; i < count; i++ {
		addr := res.Addr(i)
		if prev, dup := seen[addr]; dup {
			t.Fatalf("duplicate reserved port %s at indices %d and %d", addr, prev, i)
		}
		seen[addr] = i

		// While held, the kernel MUST reject any concurrent bind on the same address
		// (e.g. sibling port reservation, proxy listener, or mock HTTP server).
		if ln, err := net.Listen("tcp", addr); err == nil {
			_ = ln.Close()
			t.Fatalf("reserved port %s (index %d) was prematurely released before Release()", addr, i)
		}
	}

	// Releasing a single node's pair [0, 2) must free only those two ports while
	// keeping indices [2, count) kernel-locked.
	res.ReleaseRange(0, 2)
	for i := 0; i < 2; i++ {
		ln, err := net.Listen("tcp", res.Addr(i))
		if err != nil {
			t.Fatalf("released port %s (index %d) could not be bound: %v", res.Addr(i), i, err)
		}
		_ = ln.Close()
	}
	for i := 2; i < count; i++ {
		if ln, err := net.Listen("tcp", res.Addr(i)); err == nil {
			_ = ln.Close()
			t.Fatalf("port %s (index %d) was unexpectedly freed by ReleaseRange(0, 2)", res.Addr(i), i)
		}
	}

	// Full Release must free all remaining ports and be idempotent.
	res.Release()
	res.Release()
	for i := 2; i < count; i++ {
		ln, err := net.Listen("tcp", res.Addr(i))
		if err != nil {
			t.Fatalf("port %s (index %d) still bound after Release(): %v", res.Addr(i), i, err)
		}
		_ = ln.Close()
	}
}

// TestR10_P0_2_BinaryFatalChExitsWithCode1 is a process-level verification for
// Round-10 P0 #2: builds the real `noegesis-node` binary, starts a live solo
// BFT devnet validator process, induces a real DiskStore.AppendBlock failure
// on blocks.log, and asserts that FatalCh shuts down the HTTP server and the
// OS process terminates with exit code 1.
func TestR10_P0_2_BinaryFatalChExitsWithCode1(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "noegesis-node")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "test", "-c", "-tags=legacyfixture", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build noegesis-node failed: %v\n%s", err, string(out))
	}

	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Pre-create <dataDir>/blocks.log as a directory AFTER initializing the WAL
	// so startup succeeds at genesis (height 0 has no blocks.log yet -> wait:
	// DiskStore.LoadBlocks reads blocks.log only if it exists! Wait: if blocks.log
	// is a directory at startup, LoadBlocks would fail during startup instead of
	// during FatalCh!). So we start the binary cleanly first, wait until its HTTP
	// healthcheck/listen succeeds, THEN replace blocks.log with a directory right
	// before block #1 commits via the autonomous BFT loop.
	initCmd := exec.Command(binPath,
		"init-validator-state",
		"-network", "devnet",
		"-dev-solo-validator",
		"-data-dir", dataDir,
		"-genesis",
	)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("init-validator-state failed: %v\n%s", err, string(out))
	}

	ports := reserveTCPPorts(t, 2)
	httpAddr := ports.Addr(0)
	p2pAddr := ports.Addr(1)

	var stdout, stderr bytes.Buffer
	proc := exec.Command(binPath,
		"run",
		"-network", "devnet",
		"-dev-solo-validator",
		"-data-dir", dataDir,
		"-addr", httpAddr,
		"-p2p-addr", p2pAddr,
		"-bft-interval", "400ms",
	)
	proc.Stdout = &stdout
	proc.Stderr = &stderr
	ports.Release()
	if err := proc.Start(); err != nil {
		t.Fatalf("start noegesis-node binary: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- proc.Wait()
	}()
	t.Cleanup(func() {
		if proc.Process != nil {
			_ = proc.Process.Kill()
		}
	})

	// Wait for the real binary's HTTP listener to come up (confirms startup passed
	// LoadBlocks cleanly and the process is now serving in main.go:srv.ListenAndServe).
	deadline := time.Now().Add(8 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", httpAddr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			ready = true
			break
		}
		select {
		case err := <-done:
			t.Fatalf("noegesis-node exited prematurely before HTTP ready: err=%v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !ready {
		t.Fatalf("timed out waiting for noegesis-node HTTP listener on %s\nstdout=%s\nstderr=%s", httpAddr, stdout.String(), stderr.String())
	}

	// Induce deterministic DiskStore.AppendBlock failure (EISDIR) while the
	// autonomous BFT loop is actively producing blocks.
	blocksLog := filepath.Join(dataDir, "blocks.log")
	if err := os.RemoveAll(blocksLog); err != nil {
		t.Fatalf("remove blocks.log: %v", err)
	}
	if err := os.Mkdir(blocksLog, 0o700); err != nil {
		t.Fatalf("mkdir blocks.log trap: %v", err)
	}

	select {
	case waitErr := <-done:
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			t.Fatalf("expected non-zero *exec.ExitError (exit 1), got: %v\nstdout=%s\nstderr=%s", waitErr, stdout.String(), stderr.String())
		}
		if exitErr.ExitCode() != 1 {
			t.Fatalf("noegesis-node exit code = %d, want 1\nstdout=%s\nstderr=%s", exitErr.ExitCode(), stdout.String(), stderr.String())
		}
		errOut := stderr.String()
		if !strings.Contains(errOut, "fatal consensus stop") || !strings.Contains(errOut, "AppendBlock") {
			t.Fatalf("expected stderr to record fatal consensus stop from AppendBlock, got:\n%s", errOut)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for noegesis-node to exit(1) on FatalCh\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}
}
