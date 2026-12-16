package p2p

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func newTimerTestValidatorPeer(t *testing.T, label string) (*PeerNode, string, *ncrypto.KeyPair) {
	t.Helper()
	dir := t.TempDir()
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis/t9/timer-close", []byte(label)))
	if err != nil {
		t.Fatal(err)
	}
	vs, err := ledger.NewValidatorSet([]ledger.Validator{{
		Address:     kp.Address,
		PubKey:      kp.PublicKeyBytes(),
		VotingPower: 100 * protocol.NoetsPerNOE,
	}})
	if err != nil {
		t.Fatal(err)
	}
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations())
	chain, err := ledger.NewChainWithCommittee(
		ledger.DefaultTestnetSchedule(),
		policy,
		kp,
		nil,
		miner.NewByteUniformBrain(),
		vs,
	)
	if err != nil {
		t.Fatal(err)
	}
	p := NewPeerNode(label, chain)
	if err := p.SetPeersFilePath(filepath.Join(dir, "peers.dat")); err != nil {
		t.Fatal(err)
	}
	p.SetValidatorKey(kp)
	walPath := filepath.Join(dir, "priv_validator_state.json")
	if err := p.InitSignStatePath(walPath, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	return p, dir, kp
}

func snapshotDirHashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		sum := sha256.Sum256(raw)
		out[e.Name()] = hex.EncodeToString(sum[:])
	}
	return out
}

func assertDirSnapshotUnchanged(t *testing.T, dir string, before map[string]string) {
	t.Helper()
	after := snapshotDirHashes(t, dir)
	if len(before) != len(after) {
		t.Fatalf("dir file set changed after Close(): before=%v after=%v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("file %q changed after Close(): before=%s after=%s", k, v, after[k])
		}
	}
}

// TestT9_BFTCloseWaitsForActiveTimerCallbackAndStopsAllWrites verifies that
// PeerNode.Close() waits for any already-executing time.AfterFunc BFT timer
// callback (propose, prevote, precommit) WITHOUT holding bftMu/chainMu and
// without racing sync.WaitGroup Add vs Wait, and that zero data-dir files are
// modified after Close() returns.
func TestT9_BFTCloseWaitsForActiveTimerCallbackAndStopsAllWrites(t *testing.T) {
	t.Run("ProposeTimerInFlightOnChainLock", func(t *testing.T) {
		p, dir, _ := newTimerTestValidatorPeer(t, "propose-inflight")
		p.SetDefaultBFTTimeouts(15*time.Millisecond, 15*time.Millisecond, 15*time.Millisecond, 10*time.Millisecond)

		// Hold chainMu so the real time.AfterFunc callback enters OnTimeoutPropose
		// and blocks on p.activeConsensusContext() -> p.chainMu.RLock() without
		// holding bftMu. This directly exercises PeerNode.Close() waiting on
		// timerCallbacksDone.
		p.chainMu.Lock()
		p.EnsureBFTHeight(1)

		deadline := time.Now().Add(3 * time.Second)
		for {
			p.bftMu.Lock()
			active := p.bft.activeTimerCallbacks
			p.bftMu.Unlock()
			if active > 0 {
				break
			}
			if time.Now().After(deadline) {
				p.chainMu.Unlock()
				_ = p.Close()
				t.Fatal("timed out waiting for propose timer callback to start")
			}
			time.Sleep(2 * time.Millisecond)
		}

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- p.Close()
		}()

		// While the timer callback is still blocked on chainMu, Close() MUST NOT return.
		select {
		case err := <-closeDone:
			p.chainMu.Unlock()
			t.Fatalf("PeerNode.Close() returned early (err=%v) while BFT timer callback was still executing", err)
		case <-time.After(150 * time.Millisecond):
		}

		// Release chainMu; callback finishes cleanly and Close() returns.
		p.chainMu.Unlock()
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("PeerNode.Close() failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("PeerNode.Close() deadlocked after releasing chainMu")
		}

		p.bftMu.Lock()
		remaining := p.bft.activeTimerCallbacks
		p.bftMu.Unlock()
		if remaining != 0 {
			t.Fatalf("activeTimerCallbacks=%d after Close() returned, want 0", remaining)
		}

		snap := snapshotDirHashes(t, dir)
		time.Sleep(80 * time.Millisecond)
		assertDirSnapshotUnchanged(t, dir, snap)
	})

	t.Run("TimerCallbackInFlightWritingBlockCommit", func(t *testing.T) {
		p, dir, kp := newTimerTestValidatorPeer(t, "timer-commit-write")
		// Build a valid block for height 1 and pre-populate a 1-of-1 prevote+precommit
		// so that when OnTimeoutPrecommit advances or OnTimeoutPropose fires, an
		// in-flight OnPersistBlockLocked runs inside the timer callback.
		p.SetDefaultBFTTimeouts(15*time.Millisecond, 15*time.Millisecond, 15*time.Millisecond, 10*time.Millisecond)

		p.chainMu.RLock()
		ts := p.Chain.Tip().Header.TimestampUnix + 1
		p.chainMu.RUnlock()
		blk, _, err := p.Chain.PrepareProducedBlockWithExam(kp, 0, ts, (*ledger.BlockExamPayload)(nil))
		if err != nil {
			t.Fatal(err)
		}
		genHash := p.Chain.GenesisHash()
		pcVote, err := ledger.SignBFTVote(kp, genHash, 1, 0, ledger.VoteTypeCommit, blk.Hash())
		if err != nil {
			t.Fatal(err)
		}

		persistStarted := make(chan struct{}, 1)
		releasePersist := make(chan struct{})
		markerPath := filepath.Join(dir, "blocks.log")
		p.OnPersistBlockLocked = func(b *ledger.Block) error {
			select {
			case persistStarted <- struct{}{}:
			default:
			}
			<-releasePersist
			return os.WriteFile(markerPath, []byte("committed-height-1"), 0o600)
		}

		// Seed the proposal and quorum precommit for round 0 while keeping the
		// node in StepPropose with no prevote yet, so OnTimeoutPropose casts its
		// prevote(nil), calls advanceBFTStateLocked -> commitWithQC ->
		// OnPersistBlockLocked directly inside the timer callback!
		p.bftMu.Lock()
		_ = p.resetHeightLocked(1)
		hr0 := hrKey{Height: 1, Round: 0}
		p.bft.blocksByHash[blk.Hash()] = blk
		p.bft.proposalsByHR[hr0] = &storedProposal{
			Block:     blk,
			BlockHash: blk.Hash(),
			Valid:     true,
			Timely:    true,
		}
		p.bft.precommits[hr0] = map[ncrypto.Address]BFTVoteMsg{
			kp.Address: {Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: blk.Hash(), Vote: pcVote},
		}
		p.scheduleProposeTimerLocked(1, 0)
		p.bftMu.Unlock()

		select {
		case <-persistStarted:
		case <-time.After(3 * time.Second):
			close(releasePersist)
			_ = p.Close()
			t.Fatal("timed out waiting for timer callback to enter OnPersistBlockLocked")
		}

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- p.Close()
		}()

		// Close() MUST wait while the timer callback is writing blocks.log.
		select {
		case err := <-closeDone:
			close(releasePersist)
			t.Fatalf("PeerNode.Close() returned early (err=%v) while timer callback was writing blocks.log", err)
		case <-time.After(150 * time.Millisecond):
		}

		close(releasePersist)
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("PeerNode.Close() failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("PeerNode.Close() deadlocked waiting for timer callback commit write")
		}

		if raw, err := os.ReadFile(markerPath); err != nil || string(raw) != "committed-height-1" {
			t.Fatalf("expected blocks.log write to finish before Close() returned: err=%v raw=%q", err, string(raw))
		}
		snap := snapshotDirHashes(t, dir)
		time.Sleep(80 * time.Millisecond)
		assertDirSnapshotUnchanged(t, dir, snap)
	})

	t.Run("AllThreeTimersConcurrentCloseRaceFree", func(t *testing.T) {
		for iter := 0; iter < 30; iter++ {
			p, dir, _ := newTimerTestValidatorPeer(t, "race-timers")
			p.SetDefaultBFTTimeouts(2*time.Millisecond, 2*time.Millisecond, 2*time.Millisecond, 1*time.Millisecond)
			p.bftMu.Lock()
			_ = p.resetHeightLocked(1)
			p.scheduleProposeTimerLocked(1, 0)
			p.schedulePrevoteTimerLocked(1, 0)
			p.schedulePrecommitTimerLocked(1, 0)
			p.bftMu.Unlock()

			time.Sleep(time.Duration(iter%4) * time.Millisecond)
			if err := p.Close(); err != nil {
				t.Fatalf("iter %d: Close failed: %v", iter, err)
			}
			snap := snapshotDirHashes(t, dir)
			time.Sleep(15 * time.Millisecond)
			assertDirSnapshotUnchanged(t, dir, snap)
		}
	})
}
