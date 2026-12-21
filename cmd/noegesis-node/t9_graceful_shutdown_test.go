package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/noegesis/noegesis/node"
)

func snapshotAllFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return out
}

func TestT9_GracefulShutdown_DefaultTimeoutIs8Seconds(t *testing.T) {
	if defaultGracefulShutdownTimeout != 8*time.Second {
		t.Fatalf("defaultGracefulShutdownTimeout=%s, want 8s (matches docker stop 10s budget with 2s margin)", defaultGracefulShutdownTimeout)
	}
}

func TestT9_GracefulShutdown_InterruptCleanExitAndNoLateWrites(t *testing.T) {
	dir := t.TempDir()
	sigCh := make(chan os.Signal, 2)
	readyCh := make(chan *node.DevnetNode, 1)
	var stdout, stderr syncBuffer

	done := make(chan int, 1)
	go func() {
		done <- runNodeServerWithOptions(
			[]string{"-network", "devnet", "-addr", "127.0.0.1:0", "-p2p-addr", "127.0.0.1:0", "-data-dir", dir},
			&stdout, &stderr,
			&nodeServerRunOptions{
				sigCh: sigCh,
				onReady: func(dn *node.DevnetNode, _ string) {
					readyCh <- dn
				},
			},
		)
	}()

	var dn *node.DevnetNode
	select {
	case dn = <-readyCh:
	case code := <-done:
		t.Fatalf("server exited prematurely with code %d:\nstderr=%s", code, stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for node ready")
	}

	sigCh <- os.Interrupt

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit code=%d, want 0\nstderr=%s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown on os.Interrupt")
	}

	if ferr := dn.FatalError(); ferr != nil {
		t.Fatalf("normal graceful shutdown must not record FatalError, got: %v", ferr)
	}
	errOut := stderr.String()
	if !strings.Contains(errOut, "starting graceful shutdown") {
		t.Fatalf("expected shutdown start log on stderr, got:\n%s", errOut)
	}
	if !strings.Contains(errOut, "graceful shutdown complete") {
		t.Fatalf("expected shutdown complete log on stderr, got:\n%s", errOut)
	}

	// LOCK must be released and peers.dat saved.
	lk, err := node.AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("LOCK still held after graceful shutdown: %v", err)
	}
	_ = lk.Close()

	before := snapshotAllFiles(t, dir)
	if _, ok := before["peers.dat"]; !ok {
		t.Fatalf("expected peers.dat persisted on graceful shutdown; files=%v", before)
	}
	time.Sleep(100 * time.Millisecond)
	after := snapshotAllFiles(t, dir)
	if len(before) != len(after) {
		t.Fatalf("files changed after graceful shutdown: before=%v after=%v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("file %q changed after graceful shutdown: before=%s after=%s", k, v, after[k])
		}
	}
}

func TestT9_GracefulShutdown_ActiveSSEConnectionDoesNotStall(t *testing.T) {
	dir := t.TempDir()
	sigCh := make(chan os.Signal, 2)
	addrCh := make(chan string, 1)
	var stdout, stderr syncBuffer

	done := make(chan int, 1)
	go func() {
		done <- runNodeServerWithOptions(
			[]string{"-network", "devnet", "-addr", "127.0.0.1:0", "-p2p-addr", "127.0.0.1:0", "-data-dir", dir},
			&stdout, &stderr,
			&nodeServerRunOptions{
				sigCh: sigCh,
				onReady: func(_ *node.DevnetNode, addr string) {
					addrCh <- addr
				},
			},
		)
	}()

	var httpAddr string
	select {
	case httpAddr = <-addrCh:
	case code := <-done:
		t.Fatalf("server exited prematurely with code %d:\nstderr=%s", code, stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server ready")
	}

	resp, err := http.Get("http://" + httpAddr + "/synapse/stream")
	if err != nil {
		sigCh <- os.Interrupt
		t.Fatalf("GET /synapse/stream failed: %v", err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	firstLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(firstLine, "event: pulse") {
		sigCh <- os.Interrupt
		t.Fatalf("expected active SSE stream pulse event, got line=%q err=%v", firstLine, err)
	}

	sseClosed := make(chan struct{})
	go func() {
		defer close(sseClosed)
		for {
			if _, rerr := br.ReadString('\n'); rerr != nil {
				return
			}
		}
	}()

	start := time.Now()
	sigCh <- os.Interrupt

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit code=%d, want 0 with active SSE connection\nstderr=%s", code, stderr.String())
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("active SSE stalled graceful shutdown: elapsed=%s (want <=2s)", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("graceful shutdown stalled with active SSE connection")
	}

	select {
	case <-sseClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE client connection was not terminated on graceful shutdown")
	}
}

func TestT9_GracefulShutdown_SecondSignalExitsNonZeroImmediately(t *testing.T) {
	dir := t.TempDir()
	sigCh := make(chan os.Signal, 2)
	readyCh := make(chan struct{}, 1)
	closeEntered := make(chan struct{}, 1)
	releaseClose := make(chan struct{})
	var closeExited sync.WaitGroup
	closeExited.Add(1)
	t.Cleanup(func() {
		select {
		case <-releaseClose:
		default:
			close(releaseClose)
		}
		closeExited.Wait()
	})

	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- runNodeServerWithOptions(
			[]string{"-network", "devnet", "-addr", "127.0.0.1:0", "-p2p-addr", "127.0.0.1:0", "-data-dir", dir},
			&stdout, &stderr,
			&nodeServerRunOptions{
				sigCh:           sigCh,
				shutdownTimeout: 8 * time.Second,
				onReady: func(_ *node.DevnetNode, _ string) {
					readyCh <- struct{}{}
				},
				closeHook: func(dn *node.DevnetNode) error {
					defer closeExited.Done()
					closeEntered <- struct{}{}
					<-releaseClose
					return dn.Close()
				},
			},
		)
	}()

	select {
	case <-readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server ready")
	}

	sigCh <- os.Interrupt
	select {
	case <-closeEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for shutdown to enter close")
	}

	start := time.Now()
	sigCh <- os.Interrupt
	select {
	case code := <-done:
		if code == 0 {
			t.Fatalf("expected non-zero exit code on second signal, got 0\nstderr=%s", stderr.String())
		}
		if elapsed := time.Since(start); elapsed > 1*time.Second {
			t.Fatalf("second signal did not exit immediately: elapsed=%s", elapsed)
		}
		if !strings.Contains(stderr.String(), "second signal") {
			t.Fatalf("expected second-signal message on stderr, got:\n%s", stderr.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("second signal failed to force immediate non-zero exit")
	}
}

func TestT9_GracefulShutdown_TimeoutReportsStalledStepAndExits1(t *testing.T) {
	dir := t.TempDir()
	sigCh := make(chan os.Signal, 2)
	readyCh := make(chan struct{}, 1)
	releaseClose := make(chan struct{})
	var closeExited sync.WaitGroup
	closeExited.Add(1)
	t.Cleanup(func() {
		select {
		case <-releaseClose:
		default:
			close(releaseClose)
		}
		closeExited.Wait()
	})

	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- runNodeServerWithOptions(
			[]string{"-network", "devnet", "-addr", "127.0.0.1:0", "-p2p-addr", "127.0.0.1:0", "-data-dir", dir},
			&stdout, &stderr,
			&nodeServerRunOptions{
				sigCh:           sigCh,
				shutdownTimeout: 250 * time.Millisecond,
				onReady: func(_ *node.DevnetNode, _ string) {
					readyCh <- struct{}{}
				},
				closeHook: func(dn *node.DevnetNode) error {
					defer closeExited.Done()
					<-releaseClose
					return dn.Close()
				},
			},
		)
	}()

	select {
	case <-readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server ready")
	}

	start := time.Now()
	sigCh <- os.Interrupt

	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit code=%d, want 1 on shutdown timeout\nstderr=%s", code, stderr.String())
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("shutdown timeout took too long: elapsed=%s", elapsed)
		}
		errOut := stderr.String()
		if !strings.Contains(errOut, "timed out") || !strings.Contains(errOut, "closing node") {
			t.Fatalf("expected timeout diagnostic naming stalled step on stderr, got:\n%s", errOut)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("graceful shutdown did not honor timeout (stalled indefinitely)")
	}
}

func TestT9_GracefulShutdown_PreexistingFatalErrorExits1(t *testing.T) {
	dir := t.TempDir()
	sigCh := make(chan os.Signal, 2)
	readyCh := make(chan *node.DevnetNode, 1)
	var stdout, stderr syncBuffer

	done := make(chan int, 1)
	go func() {
		done <- runNodeServerWithOptions(
			[]string{"-network", "devnet", "-addr", "127.0.0.1:0", "-p2p-addr", "127.0.0.1:0", "-data-dir", dir},
			&stdout, &stderr,
			&nodeServerRunOptions{
				sigCh: sigCh,
				onReady: func(dn *node.DevnetNode, _ string) {
					readyCh <- dn
				},
			},
		)
	}()

	var dn *node.DevnetNode
	select {
	case dn = <-readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server ready")
	}

	// Trigger a real consensus fatal latch; regardless of whether fatalCh or
	// sigCh wins, exit code MUST be 1 and stderr must report fatal consensus stop.
	dn.Peer.LatchFatalStop(errors.New("simulated pre-existing fatal consensus failure"))
	sigCh <- os.Interrupt

	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit code=%d, want 1 when fatal consensus error exists\nstderr=%s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "fatal consensus stop") {
			t.Fatalf("expected fatal consensus stop on stderr, got:\n%s", stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for exit after fatal consensus error")
	}
}

func TestT9_GracefulShutdown_CloseErrorExits1(t *testing.T) {
	dir := t.TempDir()
	sigCh := make(chan os.Signal, 2)
	readyCh := make(chan struct{}, 1)
	var stdout, stderr syncBuffer

	done := make(chan int, 1)
	go func() {
		done <- runNodeServerWithOptions(
			[]string{"-network", "devnet", "-addr", "127.0.0.1:0", "-p2p-addr", "127.0.0.1:0", "-data-dir", dir},
			&stdout, &stderr,
			&nodeServerRunOptions{
				sigCh: sigCh,
				onReady: func(_ *node.DevnetNode, _ string) {
					readyCh <- struct{}{}
				},
			},
		)
	}()

	select {
	case <-readyCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server ready")
	}

	// Force a genuine Peer.Close() error on shutdown by replacing peers.dat with
	// a non-empty directory so atomic peers.dat save fails.
	peersPath := filepath.Join(dir, "peers.dat")
	if err := os.Remove(peersPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("remove peers.dat: %v", err)
	}
	if err := os.Mkdir(peersPath, 0o700); err != nil {
		t.Fatalf("mkdir peers.dat: %v", err)
	}
	if err := os.WriteFile(filepath.Join(peersPath, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}

	sigCh <- os.Interrupt

	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit code=%d, want 1 when Close() returns error\nstderr=%s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "graceful shutdown failed during close") {
			t.Fatalf("expected close failure message on stderr, got:\n%s", stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for exit on Close() error")
	}
}

func TestT9_GracefulShutdown_PortInUseStillClosesNodeAndReleasesLock(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	dir := t.TempDir()
	var stdout, stderr syncBuffer
	code := runNodeServerWithOptions(
		[]string{"-network", "devnet", "-addr", occupied.Addr().String(), "-p2p-addr", "127.0.0.1:0", "-data-dir", dir},
		&stdout, &stderr,
		&nodeServerRunOptions{sigCh: make(chan os.Signal, 1)},
	)
	if code != 1 {
		t.Fatalf("exit code=%d, want 1 when HTTP port is already in use\nstderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "server error:") {
		t.Fatalf("expected server error on stderr, got:\n%s", stderr.String())
	}

	// Verify dn.Close() ran and released <data-dir>/LOCK cleanly.
	lk, err := node.AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("data-dir LOCK was leaked on HTTP port-in-use exit path: %v", err)
	}
	_ = lk.Close()
}

func TestT9_GracefulShutdown_FatalDuringCloseExits1(t *testing.T) {
	testT9FatalShutdown(t, true)
}

func TestT9_GracefulShutdown_FatalWithoutSignalClosesNode(t *testing.T) {
	testT9FatalShutdown(t, false)
}

func testT9FatalShutdown(t *testing.T, duringClose bool) {
	t.Helper()
	dir := t.TempDir()
	sigCh := make(chan os.Signal, 1)
	ready := make(chan *node.DevnetNode, 1)
	done := make(chan int, 1)
	var calls atomic.Int32
	var stdout, stderr syncBuffer
	go func() {
		done <- runNodeServerWithOptions(
			[]string{"-network", "devnet", "-addr", "127.0.0.1:0", "-p2p-addr", "127.0.0.1:0", "-data-dir", dir},
			&stdout, &stderr, &nodeServerRunOptions{
				sigCh:   sigCh,
				onReady: func(dn *node.DevnetNode, _ string) { ready <- dn },
				closeHook: func(dn *node.DevnetNode) error {
					calls.Add(1)
					if duringClose {
						dn.Peer.LatchFatalStop(errors.New("fatal during close"))
					}
					return dn.Close()
				},
			})
	}()
	select {
	case dn := <-ready:
		defer dn.Close() // Cleanup only after the lock and restart assertions.
		if duringClose {
			sigCh <- syscall.SIGTERM
		} else {
			// Keep sigCh empty so only the fatal branch can terminate the server.
			dn.Peer.LatchFatalStop(errors.New("fatal without signal"))
		}
	case code := <-done:
		t.Fatalf("exit before ready: %d, stderr=%s", code, stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatal("server never became ready")
	}
	select {
	case code := <-done:
		if code != 1 || !strings.Contains(stderr.String(), "fatal consensus stop") {
			t.Fatalf("want fatal consensus stop and exit 1, got exit %d, stderr=%s", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not exit")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("closeHook calls=%d, want 1", got)
	}
	if duringClose {
		return
	}
	lock, err := node.AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("directory still locked: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := node.NewDevnetNodeWithConfig(node.Config{
		Network: node.NetworkDevnet, DataDir: dir, P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("restart after fatal stop: %v", err)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
}
