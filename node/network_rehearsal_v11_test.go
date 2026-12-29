package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// Use actual encrypted connections, proposal and vote paths, disk records
// and a fresh observer. Only the clock and exam source are controlled.
func TestV11_22_NetworkRehearsal(t *testing.T) {
	keys := v11GenTestKeysParallel(t, "network-rehearsal", 4)
	powers := make([]uint64, len(keys))
	for i := range powers {
		powers[i] = 200 * protocol.NoetsPerNOE
	}
	params := v11DefaultTestnetParams(t, keys, powers)
	fixture, _ := v11BuildTestGenesis(t, params)
	raw, err := BuildNetworkGenesisV11(params.network, params.externalAnchor, params.genesisTimeUnix, fixture.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}
	_, state, err := LoadNetworkGenesisV11(raw, params.networkID)
	if err != nil {
		t.Fatal(err)
	}
	nodes := make(map[ncrypto.Address]*SyncNodeV11)
	dirs := make(map[ncrypto.Address]string)
	open := func(key *ncrypto.KeyPair) *SyncNodeV11 {
		t.Helper()
		dir := dirs[key.Address]
		n, err := OpenSyncNodeV11(dir, params.networkID, raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		n.peer.DisableAutoTimers, n.peer.DisablePBTSClock = true, true
		if err := n.EnableValidator(key); err != nil {
			t.Fatal(err)
		}
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		for addr, other := range nodes {
			if addr != key.Address {
				if err := n.Connect(other.Addr()); err != nil {
					t.Fatal(err)
				}
			}
		}
		nodes[key.Address] = n
		return n
	}
	for _, key := range keys {
		dir := t.TempDir()
		dirs[key.Address] = dir
		if err := InitValidatorStateV11(dir, params.networkID, raw); err != nil {
			t.Fatal(err)
		}
		open(key)
	}
	wait := func(height uint64, pending int) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			ready := true
			for _, n := range nodes {
				if err := n.FatalError(); err != nil {
					t.Fatal(err)
				}
				// A committed tip is visible before its votes are archived and
				// the next consensus height begins. TryProposeV11 can return nil
				// without proposing in that interval. We drive it just once.
				active, round, step, ok := n.peer.BFTRoundState()
				archived := height == 0 || len(n.peer.LastCommitPrecommits(height)) > 0
				if !ok || active != height+1 || round != 0 || step != uint8(p2p.StepPropose) || !archived ||
					n.Height() != height || n.peer.PeerCount() != len(nodes)-1 || n.peer.PendingTxCountV11() != pending {
					ready = false
				}
			}
			if ready {
				return
			}
			if time.Now().After(deadline) {
				for addr, n := range nodes {
					active, round, step, _ := n.peer.BFTRoundState()
					t.Logf("%s height=%d peers=%d pending=%d archived=%d active=%d round=%d step=%d rejected=%d", addr, n.Height(), n.peer.PeerCount(), n.peer.PendingTxCountV11(), len(n.peer.LastCommitPrecommits(n.Height())), active, round, step, n.peer.RejectedVotes())
				}
				t.Fatalf("waiting for height %d with %d pending", height, pending)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(0, 0)
	exam := &ledger.BlockExamPayload{Name: "sync", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)}
	commit, reveal, brain := liveTransactionsV11(t, state, exam)
	_, _, examHeight, _, final := state.Schedule().Bounds(1)
	winner := v11GenTestKey(t, "bootstrap-miner")
	stake, err := ledger.NewValidatorStakeTx(winner, ledger.MinValidatorStakeNoets, ledger.DefaultMinMempoolFeeNoets, 2)
	if err != nil {
		t.Fatal(err)
	}
	for height := uint64(1); height <= final+3; height++ {
		var tx *ledger.Tx
		switch height {
		case 1:
			tx = commit
		case examHeight + 1:
			tx = reveal
		case final + 1:
			tx = stake
		}
		if tx != nil {
			if _, err := nodes[keys[0].Address].SubmitSignedTx(tx); err != nil {
				t.Fatalf("submit height %d: %v", height, err)
			}
			wait(height-1, 1)
		}
		leader, err := state.State.Committee.Validators.ProposerForRound(height, 0, state.TipHeader().Hash())
		if err != nil {
			t.Fatal(err)
		}
		proposer := nodes[leader.Address]
		if proposer == nil {
			t.Fatalf("no active proposer at %d", height)
		}
		timestamp := state.TipHeader().TimestampUnix + 1
		if err := proposer.peer.TryProposeV11(func() int64 { return timestamp }, func(slot ledger.ExamSlotV11, cutoff int64) (*ledger.BlockExamPayload, error) {
			if height != examHeight+1 || slot != *state.NextExamSlot() || cutoff != state.CommitTimestamp() {
				t.Fatalf("unexpected exam at height %d", height)
			}
			return exam, nil
		}); err != nil {
			t.Fatalf("propose height %d: %v", height, err)
		}
		wait(height, 0)
		frame, err := proposer.history.ReadCertifiedV11(height)
		if err != nil {
			t.Fatal(err)
		}
		state, err = p2p.ReplayCertifiedV11(state, frame)
		if err != nil {
			t.Fatalf("replay height %d: %v", height, err)
		}
		for _, n := range nodes {
			tip, err := n.peer.CertifiedTipV11()
			if err != nil || tip.Hash() != state.TipHeader().Hash() {
				t.Fatalf("divergent tip at height %d: %v", height, err)
			}
		}
		if height == 5 {
			if err := nodes[keys[0].Address].Close(); err != nil {
				t.Fatal(err)
			}
			// The remote read loops release the old authenticated identity
			// asynchronously. A reconnect before that point is a duplicate.
			delete(nodes, keys[0].Address)
			wait(height, 0)
			open(keys[0])
			wait(height, 0)
		}
	}
	if len(state.State.Committee.Validators.Validators) != 5 {
		t.Fatal("stake did not change the active committee")
	}
	observer, err := OpenSyncNodeV11(t.TempDir(), params.networkID, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	if err := observer.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if err := observer.Connect(nodes[keys[0].Address].Addr()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for observer.Height() != state.Height() {
		if err := observer.FatalError(); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("late join stopped at %d/%d", observer.Height(), state.Height())
		}
		time.Sleep(10 * time.Millisecond)
	}
	tip, err := observer.peer.CertifiedTipV11()
	if err != nil || tip.Hash() != state.TipHeader().Hash() {
		t.Fatalf("late join tip: %v", err)
	}
	status := checkStatusV11(t, observer, state)
	for _, signing := range status.ValidatorSigning {
		if signing.Address == stake.Sender.String() && signing.LastSignedHeight != nil {
			t.Fatal("newly staked validator has no signed block")
		}
	}
	model, err := miner.EncodeBrainV11(brain)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	observer.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/brain/download?gen=1", nil))
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), model) {
		t.Fatalf("observer did not serve the winning model: %d", w.Code)
	}
	proof := httptest.NewRecorder()
	observer.Handler().ServeHTTP(proof, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/brain/provenance?gen=1", nil))
	var got ProvenanceV11
	if err := json.Unmarshal(proof.Body.Bytes(), &got); err != nil || proof.Code != http.StatusOK ||
		got.CheckpointHeight != tip.Height || got.CheckpointBlockHash != tip.Hash().Hex() ||
		got.FinalizedBlockHeight != final || len(got.CheckpointValidators) != 5 ||
		got.VerificationStatus != "unverified_node_response" {
		t.Fatalf("observer proof does not bind the rotated committee and winning generation: %v", err)
	}
}
