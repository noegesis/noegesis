package p2p

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

type validatorStoreV11 struct {
	dir  string
	pool *ledger.EvidencePoolV11
}

func (s *validatorStoreV11) SaveCertifiedV11(height uint64, frame []byte) error {
	return os.WriteFile(filepath.Join(s.dir, fmt.Sprint(height)), frame, 0600)
}

func (s *validatorStoreV11) ReadCertifiedV11(height uint64) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.dir, fmt.Sprint(height)))
}

func (s *validatorStoreV11) Pool() *ledger.EvidencePoolV11 { return s.pool }

func (s *validatorStoreV11) Submit(c ledger.EvidenceChainV11, ev *ledger.EquivocationEvidence, src ledger.EvidenceSourceV11) (bool, error) {
	return s.pool.Submit(c, ev, src)
}

func (s *validatorStoreV11) PruneAfterBlock(c ledger.EvidenceChainV11) (ledger.EvidencePoolPruneReportV11, error) {
	return s.pool.PruneAfterBlock(c), nil
}

func validatorPeerV11(t *testing.T, state *ledger.ExecutionStateV11, key *ncrypto.KeyPair, dir string) *PeerNode {
	t.Helper()
	store := &validatorStoreV11{dir: dir, pool: ledger.NewEvidencePoolV11()}
	p, err := NewSyncPeerV11("noegesis-testnet-1", PeerConfigV11{Identity: p2pSecKey(t, "identity-"+key.Address.String())}, state, store, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	p.DisableAutoTimers, p.DisablePBTSClock = true, true
	path := filepath.Join(dir, "priv_validator_state.json")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if _, err := InitSignStateStore(path, state.GenesisHash(), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.EnableValidatorV11(path, key); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestV11_22_ValidatorRestart(t *testing.T) {
	state, key, keys := proposalStateV11(t)
	vs := state.State.Committee.Validators
	dir := t.TempDir()
	p := validatorPeerV11(t, state, key, dir)
	if err := p.ProposeV11(state.TipHeader().TimestampUnix+1, ledger.BlockBodyV11{}); err != nil {
		t.Fatal(err)
	}
	hash := p.bft.proposalsByHR[hrKey{Height: 1}].BlockHash
	send := func(typ ledger.VoteType, msg byte) {
		t.Helper()
		for _, v := range votes16(t, vs, keys, state.GenesisHash(), hash, 1, 0, typ) {
			if v.ValidatorAddr == key.Address {
				continue
			}
			if p.processBFTVote(nil, msg, BFTVoteMsg{Height: 1, VoteType: typ, BlockHash: hash, Vote: v}) {
				t.Fatal("rejected valid vote")
			}
		}
	}
	send(ledger.VoteTypePrevote, MsgPrevote)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	p = validatorPeerV11(t, state, key, dir)
	lock, locked, valid, validHash := p.BFTLockState(1)
	if lock != 0 || valid != 0 || locked != hash || validHash != hash || p.CurrentStepForHeight(1) != uint8(StepPrecommit) {
		t.Fatal("did not restore lock and precommit")
	}
	send(ledger.VoteTypeCommit, MsgPrecommit)
	if p.Height() != 1 || p.FatalError() != nil {
		t.Fatalf("height %d, fatal %v", p.Height(), p.FatalError())
	}
	frame, err := p.syncRuntimeV11().history.ReadCertifiedV11(1)
	if err != nil {
		t.Fatal(err)
	}
	next, err := ReplayCertifiedV11(state, frame)
	if err != nil || next.TipHeader().Hash() != hash {
		t.Fatalf("replay: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	p = validatorPeerV11(t, next, key, dir)
	if len(p.LastCommitPrecommits(1)) < 3 {
		t.Fatal("missing previous certificate on restart")
	}
}

func TestV11_22_ValidatorNetwork(t *testing.T) {
	state, _, keys := proposalStateV11(t)
	peers := make(map[ncrypto.Address]*PeerNode)
	applied := make(map[*PeerNode]*atomic.Uint64)
	for addr, k := range keys {
		p := validatorPeerV11(t, state, k, t.TempDir())
		// commit publishes the tip before the applied callback archives
		// LastCommit and advances the voting height. Wait for both before
		// proposing manually, even if gossip advances the round state early.
		done := new(atomic.Uint64)
		applied[p] = done
		original := p.transport.blocks.applied
		p.transport.blocks.applied = func(b *wireBlockV11) {
			original(b)
			done.Store(b.QC.Height)
		}
		if err := p.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		for _, other := range peers {
			if err := p.Connect(other.Addr()); err != nil {
				t.Fatal(err)
			}
		}
		peers[addr] = p
	}
	wait := func(height uint64) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			ready := true
			for _, p := range peers {
				if p.FatalError() != nil {
					t.Fatal(p.FatalError())
				}
				if p.PeerCount() != 3 || p.Height() != height || applied[p].Load() != height {
					ready = false
				}
			}
			if ready {
				return
			}
			if time.Now().After(deadline) {
				for _, p := range peers {
					t.Logf("height %d, applied %d, peers %d, round %d, step %d, votes rejected %d", p.Height(), applied[p].Load(), p.PeerCount(), p.CurrentRoundForHeight(height+1), p.CurrentStepForHeight(height+1), p.RejectedVotes())
				}
				t.Fatalf("waiting for height %d", height)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(0)
	for height := uint64(1); height <= 3; height++ {
		proposer, err := state.State.Committee.Validators.ProposerForRound(height, 0, state.TipHeader().Hash())
		if err != nil {
			t.Fatal(err)
		}
		leader := peers[proposer.Address]
		if err := leader.ProposeNextV11(state.TipHeader().TimestampUnix+1, nil, nil); err != nil {
			t.Fatalf("propose %d: %v", height, err)
		}
		wait(height)
		leader.chainMu.RLock()
		state = leader.syncRuntimeV11().state
		leader.chainMu.RUnlock()
		for _, p := range peers {
			p.chainMu.RLock()
			got := p.syncRuntimeV11().state.TipHeader().Hash()
			p.chainMu.RUnlock()
			if got != state.TipHeader().Hash() {
				t.Fatalf("different committed tips at %d", height)
			}
		}
	}
}
