package p2p

import (
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// TestR12_P1_5_ResetHeightRecoverVoteErrorTriggersLockOutFatal verifies Round-12
// P1 #5 (#38 follow-up): if RecoverVoteFromWAL returns an error during
// resetHeightLocked (for either VoteTypePrevote or VoteTypeCommit), the node
// MUST NOT discard the error — it must immediately lock out SignStateStore via
// LockOutFatal, halt BFT, surface FatalError, fire OnFatalConsensusError, and
// refuse all subsequent signing calls.
func TestR12_P1_5_ResetHeightRecoverVoteErrorTriggersLockOutFatal(t *testing.T) {
	cases := []struct {
		name string
		step ledger.VoteType
	}{
		{name: "prevote_step", step: ledger.VoteTypePrevote},
		{name: "precommit_step", step: ledger.VoteTypeCommit},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kps, vs, chain := buildR8WALTestChain(t)
			genHash := chain.GenesisHash()
			propKP := auditR10BProposerKP(t, kps, vs, chain)
			var otherKP *ncrypto.KeyPair
			for _, kp := range kps {
				if kp.Address != propKP.Address {
					otherKP = kp
					break
				}
			}
			cand, err := chain.BuildCandidateBlock(propKP, chain.Tip().Header.TimestampUnix+1)
			if err != nil {
				t.Fatal(err)
			}

			// Persist a valid signed vote under propKP into the WAL on disk.
			walPath := filepath.Join(t.TempDir(), "pv.json")
			s1, err := InitSignStateStore(walPath, genHash, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s1.SignAndPersistVote(propKP, genHash, 1, 0, ledger.VoteTypePrevote, cand.Hash()); err != nil {
				t.Fatal(err)
			}
			if tc.step == ledger.VoteTypeCommit {
				if _, err := s1.SignAndPersistVote(propKP, genHash, 1, 0, ledger.VoteTypeCommit, cand.Hash()); err != nil {
					t.Fatal(err)
				}
			}

			// Attach the WAL to a node configured with a DIFFERENT validator key
			// (otherKP), causing RecoverVoteFromWAL inside resetHeightLocked to
			// fail cached-signature verification.
			node := NewPeerNode("r12-p1-5-"+tc.name, chain)
			node.DisableAutoTimers = true
			node.DisablePBTSClock = true
			var fatalCallbacks atomic.Int32
			node.OnFatalConsensusError = func(err error) {
				fatalCallbacks.Add(1)
			}
			node.SetValidatorKey(otherKP)

			setErr := node.SetSignStatePath(walPath)
			if !errors.Is(setErr, ErrSignStateCorrupt) {
				t.Fatalf("expected SetSignStatePath to return ErrSignStateCorrupt on RecoverVoteFromWAL failure, got %v", setErr)
			}
			if !errors.Is(node.FatalError(), ErrSignStateCorrupt) {
				t.Fatalf("expected PeerNode.FatalError() to wrap ErrSignStateCorrupt, got %v", node.FatalError())
			}
			node.bftMu.Lock()
			halted := node.bft.halted
			store := node.bft.signState
			node.bftMu.Unlock()
			if !halted {
				t.Fatalf("expected bft.halted=true after RecoverVoteFromWAL failure")
			}
			if store == nil || !errors.Is(store.FatalError(), ErrSignStateCorrupt) {
				t.Fatalf("expected SignStateStore.LockOutFatal to latch ErrSignStateCorrupt, got %v", store.FatalError())
			}
			if fatalCallbacks.Load() != 1 {
				t.Fatalf("expected OnFatalConsensusError invoked once, got %d", fatalCallbacks.Load())
			}

			// Subsequent signing on the locked-out store MUST fail closed even with propKP.
			if _, err := store.SignAndPersistVote(propKP, genHash, 2, 0, ledger.VoteTypePrevote, cand.Hash()); err == nil {
				t.Fatalf("locked-out SignStateStore must refuse subsequent signing")
			}
		})
	}
}
