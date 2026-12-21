package node

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

func snapshotNodeDirHashes(t *testing.T, dir string) map[string]string {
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

// TestT9_DevnetNodeCloseReleasesDirLockStrictlyAfterDiskWrites verifies that
// DevnetNode.Close() keeps <data-dir>/LOCK held until all in-flight block disk
// writes and Peer.Close() (including peers.dat flush) finish, and that no files
// in <data-dir> change after Close() returns.
func TestT9_DevnetNodeCloseReleasesDirLockStrictlyAfterDiskWrites(t *testing.T) {
	src, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: t.TempDir(),
		P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.ProduceBlocks(1); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	dn, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: dir,
		P2PAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}

	writeStarted := make(chan struct{}, 1)
	releaseWrite := make(chan struct{})
	realPersist := dn.Peer.OnPersistBlockLocked
	dn.Peer.OnPersistBlockLocked = func(b *ledger.Block) error {
		select {
		case writeStarted <- struct{}{}:
		default:
		}
		<-releaseWrite
		return realPersist(b)
	}

	if err := dn.Peer.Connect(src.Peer.Addr()); err != nil {
		close(releaseWrite)
		_ = dn.Close()
		t.Fatal(err)
	}

	select {
	case <-writeStarted:
	case <-time.After(5 * time.Second):
		close(releaseWrite)
		_ = dn.Close()
		t.Fatal("timed out waiting for synced block write to start")
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- dn.Close()
	}()

	// While the in-flight blocks.log write is still paused, LOCK MUST remain held
	// and Close() MUST NOT return (directly guards against releasing dirLock early).
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case err := <-closeDone:
			close(releaseWrite)
			t.Fatalf("DevnetNode.Close() returned early (err=%v) while disk write was still in progress", err)
		default:
		}
		if lk, lerr := AcquireDataDirLock(dir); lerr == nil {
			_ = lk.Close()
			close(releaseWrite)
			t.Fatal("data-dir LOCK was released BEFORE in-flight disk write completed")
		} else if !errors.Is(lerr, ErrDataDirLocked) {
			close(releaseWrite)
			t.Fatalf("unexpected lock error while write in progress: %v", lerr)
		}
		time.Sleep(15 * time.Millisecond)
	}

	close(releaseWrite)
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("DevnetNode.Close() returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("DevnetNode.Close() deadlocked after releasing disk write")
	}

	if dn.FatalError() != nil {
		t.Fatalf("normal Close() recorded unexpected FatalError: %v", dn.FatalError())
	}

	// Lock MUST be released now that Close() returned.
	lk, err := AcquireDataDirLock(dir)
	if err != nil {
		t.Fatalf("expected LOCK to be released after Close(): %v", err)
	}
	_ = lk.Close()

	// Snapshot all files in data-dir and ensure zero late writes occur after Close().
	before := snapshotNodeDirHashes(t, dir)
	if _, ok := before["blocks.log"]; !ok {
		t.Fatalf("expected blocks.log to be flushed before Close() returned; files=%v", before)
	}
	if _, ok := before["peers.dat"]; !ok {
		t.Fatalf("expected peers.dat to be flushed before Close() returned; files=%v", before)
	}
	time.Sleep(100 * time.Millisecond)
	after := snapshotNodeDirHashes(t, dir)
	if len(before) != len(after) {
		t.Fatalf("data-dir file set changed after Close(): before=%v after=%v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("data-dir file %q modified after Close(): before=%s after=%s", k, v, after[k])
		}
	}
}

// TestT9_DevnetNodeCloseCancelsActiveSSEStreamImmediately verifies that an open
// /synapse/stream SSE client exits promptly when BeginShutdown/Close runs.
func TestT9_DevnetNodeCloseCancelsActiveSSEStreamImmediately(t *testing.T) {
	dn, err := NewDevnetNodeWithConfig(Config{
		Network: NetworkDevnet,
		DataDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(dn.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/synapse/stream")
	if err != nil {
		_ = dn.Close()
		t.Fatal(err)
	}
	defer resp.Body.Close()

	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "event: pulse") {
		_ = dn.Close()
		t.Fatalf("expected initial SSE pulse event, got line=%q err=%v", line, err)
	}

	streamClosed := make(chan struct{})
	go func() {
		defer close(streamClosed)
		for {
			if _, rerr := br.ReadString('\n'); rerr != nil {
				return
			}
		}
	}()

	start := time.Now()
	if err := dn.Close(); err != nil {
		t.Fatalf("dn.Close() failed: %v", err)
	}
	select {
	case <-streamClosed:
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("SSE stream took too long to exit on Close(): %s", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("open SSE stream did not exit when DevnetNode.Close() was called")
	}
}

func closeT9Within(t *testing.T, dn *DevnetNode, limit time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- dn.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(limit):
		t.Fatalf("Close exceeded %s at %s", limit, dn.CloseStep())
	}
}

func TestT9_CloseInterruptsProposalWait(t *testing.T) {
	// An isolated proposer can prevote, but cannot reach quorum by itself.
	cfg := Config{Network: NetworkDevnet, BFTCommitteeSeeds: []string{"t9-a", "t9-b"}}
	probe, err := NewDevnetNodeWithConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	leader := mustProposerForRound(t, probe.Chain.Validators(), 1, 0, probe.Chain.TipHash())
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	for _, seed := range cfg.BFTCommitteeSeeds {
		kp, err := ValidatorKeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		if kp.Address == leader.Address {
			cfg.ValidatorSeed = seed
			break
		}
	}
	cfg.DataDir, cfg.P2PAddr, cfg.InitValidatorSignState = t.TempDir(), "127.0.0.1:0", true
	dn, err := NewDevnetNodeWithConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	defer dn.Peer.SignalClose() // Release the waiter even if the shutdown assertion fails.
	// Run one real proposal under the same shutdown barrier as StartBFTLoop,
	// without waiting for a ticker or requiring another peer to be connected.
	dn.bftStop = make(chan struct{})
	dn.bftWG.Add(1)
	result := make(chan error, 1)
	go func() {
		defer dn.bftWG.Done()
		_, err := dn.Peer.ProposeBFTBlockOverP2PForRound(0, dn.BaseTime+10, 10*time.Second)
		result <- err
	}()
	// The proposer registers its commit waiter before advancing to prevote.
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for dn.Peer.CurrentStepForHeight(1) != 1 {
		select {
		case err := <-result:
			t.Fatalf("proposal exited before shutdown: %v", err)
		case <-deadline.C:
			t.Fatal("proposal did not reach prevote")
		case <-tick.C:
		}
	}
	closeT9Within(t, dn, time.Second)
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "node closed while awaiting BFT quorum") {
			t.Fatalf("expected shutdown to interrupt proposal, got %v", err)
		}
	default:
		t.Fatal("Close returned before proposal finished")
	}
}

func TestT9_CloseCancelsRelayRequest(t *testing.T) {
	dn, err := NewDevnetNode()
	if err != nil {
		t.Fatal(err)
	}
	defer dn.Close()
	arrived, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Drain the body so the server can observe the client disconnect.
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("read relay body: %v", err)
			return
		}
		close(arrived)
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-release:
		case <-time.After(10 * time.Second):
			t.Error("relay request never canceled")
		}
	}))
	defer srv.Close()
	defer close(release)
	dn.StartSynapseRelay(srv.URL, "", time.Hour)
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("relay request did not arrive")
	}
	closeT9Within(t, dn, 2*time.Second)
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("relay handler did not observe cancellation")
	}
}
