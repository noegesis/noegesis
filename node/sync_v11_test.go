package node

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func syncGenesisV11(t *testing.T, key *ncrypto.KeyPair, offset int64) ([]byte, *ledger.ExecutionStateV11) {
	t.Helper()
	params := v11DefaultTestnetParams(t, []*ncrypto.KeyPair{key}, []uint64{200 * protocol.NoetsPerNOE})
	params.genesisTimeUnix += offset
	fixture, _ := v11BuildTestGenesis(t, params)
	raw, err := BuildNetworkGenesisV11(params.network, params.externalAnchor, params.genesisTimeUnix, fixture.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}
	_, state, err := LoadNetworkGenesisV11(raw, params.networkID)
	if err != nil {
		t.Fatal(err)
	}
	return raw, state
}

func certifiedHistoryFixtureV11(t *testing.T, dir string, state *ledger.ExecutionStateV11, key *ncrypto.KeyPair, count uint64) *ledger.ExecutionStateV11 {
	t.Helper()
	store := &certifiedHistoryV11{dir: filepath.Join(dir, "blocks-v11")}
	state, err := store.restore(state)
	if err != nil {
		t.Fatal(err)
	}
	var qc *ledger.QuorumCertificate
	for height := uint64(1); height <= count; height++ {
		prev := state.TipHeader()
		body := ledger.BlockBodyV11{LastCommit: qc}
		if state.NextExamSlot() != nil {
			body.ExamPayload = &ledger.BlockExamPayload{Name: "sync", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
		}
		h, err := state.BuildProposalHeaderV11(key.Address, 0, prev.TimestampUnix+1, body)
		if err != nil {
			t.Fatalf("prepare height %d: %v", height, err)
		}
		sig, err := key.SignDeterministic(ledger.ContextBlock, h.Encode())
		if err != nil {
			t.Fatal(err)
		}
		vote, err := ledger.SignBFTVote(key, state.GenesisHash(), height, 0, ledger.VoteTypeCommit, h.Hash())
		if err != nil {
			t.Fatal(err)
		}
		qc, err = ledger.NewLastCommitV11(height, 0, h.Hash(), []ledger.CommitVote{vote})
		if err != nil {
			t.Fatal(err)
		}
		frame, err := p2p.EncodeCertifiedV11(h, body, key.PublicKeyBytes(), sig, qc)
		if err != nil {
			t.Fatal(err)
		}
		state, err = p2p.ReplayCertifiedV11(state, frame)
		if err != nil {
			t.Fatalf("replay %d: %v", height, err)
		}
		if err := store.SaveCertifiedV11(height, frame); err != nil {
			t.Fatal(err)
		}
	}
	return state
}

func TestV11_22_SyncRestartAndLateJoin(t *testing.T) {
	key := v11GenTestKey(t, "sync-validator")
	raw, state := syncGenesisV11(t, key, 0)
	const network = "noegesis-testnet-1"
	sourceDir, clientDir := t.TempDir(), t.TempDir()
	tip := certifiedHistoryFixtureV11(t, sourceDir, state, key, 12)
	open := func(dir string) *SyncNodeV11 {
		t.Helper()
		n, err := OpenSyncNodeV11(dir, network, raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		return n
	}
	source := open(sourceDir)
	if source.Height() != tip.Height() || source.peer.ProtocolVersion != 11 || source.peer.MinPeerVersion != 11 {
		t.Fatal("wrong replayed tip or protocol")
	}
	if _, err := OpenSyncNodeV11(sourceDir, network, raw); !errors.Is(err, ErrDataDirLocked) {
		t.Fatalf("same directory opened twice: %v", err)
	}
	client := open(clientDir)
	if err := source.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(source.Addr()); err != nil {
		t.Fatal(err)
	}
	wait := func(cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for !cond() {
			if err := errors.Join(client.peer.FatalError(), source.peer.FatalError()); err != nil {
				t.Fatal(err)
			}
			if time.Now().After(deadline) {
				t.Fatalf("timeout: height=%d peers=%d/%d", client.Height(), client.peer.PeerCount(), source.peer.PeerCount())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(func() bool { return client.Height() == tip.Height() && source.peer.PeerCount() == 1 })
	ev := v11PersistMakeEvidence(t, state.GenesisHash(), key, tip.Height(), 2, "remote")
	// A legacy RoundB alias must not suppress the valid v11 proof.
	invalid := ev.Clone()
	invalid.RoundB = 0
	source.peer.BroadcastEvidence(invalid, nil)
	source.peer.BroadcastEvidence(ev, nil)
	wait(func() bool {
		_, err := os.Stat(EvidencePoolPathV11(clientDir))
		return err == nil
	})
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := open(clientDir)
	if restarted.Height() != tip.Height() {
		t.Fatal("restart lost certified blocks")
	}
	pool, _, err := LoadEvidencePoolV11(clientDir, tip)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := pool.Get(key.Address)
	if !ok || entry.Source != ledger.EvidenceSourceRemote || entry.Evidence.HashV11() != ev.HashV11() {
		t.Fatal("remote evidence was not restored")
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
	other, _ := syncGenesisV11(t, key, 1)
	if _, err := OpenSyncNodeV11(clientDir, network, other); !errors.Is(err, ErrGenesisFileMismatch) {
		t.Fatalf("accepted another genesis: %v", err)
	}
	foreign, err := OpenSyncNodeV11(t.TempDir(), network, other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { foreign.Close() })
	if err := foreign.Connect(source.Addr()); err != nil {
		t.Fatal(err)
	}
	// Either endpoint may see the mismatch first and close the socket.
	wait(func() bool { return source.peer.RejectedPeers()+foreign.peer.RejectedPeers() > 0 })
	if foreign.Height() != 0 || foreign.peer.PeerCount() != 0 || source.peer.PeerCount() != 0 {
		t.Fatal("authenticated the wrong genesis")
	}
	path := filepath.Join(clientDir, "blocks-v11", blockNameV11(2))
	frame, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(frame, 0), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSyncNodeV11(clientDir, network, raw); !errors.Is(err, ErrCorruptBlocksLog) {
		t.Fatalf("accepted trailing bytes: %v", err)
	}
	// Keep the outer length consistent while appending another gob record.
	// Checking only the frame boundary would accept this corruption.
	padded := append(frame, frame[5:]...)
	binary.BigEndian.PutUint32(padded[:4], uint32(len(padded)-4))
	if err := os.WriteFile(path, padded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSyncNodeV11(clientDir, network, raw); !errors.Is(err, ErrCorruptBlocksLog) {
		t.Fatalf("accepted a second record in one frame: %v", err)
	}
	if err := os.WriteFile(path, frame, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clientDir, blocksLogFile), []byte("legacy"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSyncNodeV11(clientDir, network, raw); err == nil {
		t.Fatal("mixed v10 and v11 history")
	}
}

func TestV11_22_ValidatorProductionAndRestart(t *testing.T) {
	key := v11GenTestKey(t, "live-validator")
	raw, state := syncGenesisV11(t, key, 0)
	dir := t.TempDir()
	open := func() *SyncNodeV11 {
		t.Helper()
		n, err := OpenSyncNodeV11(dir, "noegesis-testnet-1", raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		n.peer.DisableAutoTimers, n.peer.DisablePBTSClock = true, true
		return n
	}
	n := open()
	if err := n.EnableValidator(key); !errors.Is(err, p2p.ErrSignStateMissing) {
		t.Fatalf("missing WAL: %v", err)
	}
	if _, err := p2p.InitSignStateStore(n.walPath, state.GenesisHash(), 0); err != nil {
		t.Fatal(err)
	}
	if err := n.EnableValidator(key); err != nil {
		t.Fatal(err)
	}
	exam := &ledger.BlockExamPayload{Name: "sync", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)}
	minerKey := v11GenTestKey(t, "bootstrap-miner")
	policy := state.Epoch.Policy()
	brain := miner.TrainByteUnigram("live-winner", bytes.Repeat([]byte{0}, 4096), 0.5)
	nonce := [ncrypto.NonceSize]byte{7}
	tier := policy.Tier.TierID
	commitment := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr: minerKey.Address, Tier: tier, Epoch: 1, Nonce: nonce,
		ArchHash: brain.ArchHash(), WeightRoot: brain.WeightRoot(),
	})
	signed, err := ncrypto.SignCommitment(minerKey, tier, 1, 0, commitment)
	if err != nil {
		t.Fatal(err)
	}
	ticket := protocol.MineGenesisTicket(minerKey.Address, 1, tier, commitment, policy.BootstrapDifficultyBits)
	commit, err := ledger.NewBootstrapCommitTx(minerKey, signed, &ticket, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	canary, err := evalvm.EvaluateV11(brain, exam.CanaryExam(), policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	full, err := evalvm.EvaluateV11(brain, exam.FullExam(), policy.Tier)
	if err != nil {
		t.Fatal(err)
	}
	reveal, err := protocol.SignRevealV11(minerKey, tier, 1, brain, nonce, canary.LossInt64, full.LossInt64, full.TraceRoot, full.StepCheckpoints)
	if err != nil {
		t.Fatal(err)
	}
	revealTx, err := ledger.NewRevealTx(minerKey, reveal, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, _, examHeight, _, final := state.Schedule().Bounds(1)
	if err := n.Propose(state.TipHeader().TimestampUnix+1, exam, nil); err == nil || n.Height() != 0 {
		t.Fatal("accepted a premature exam")
	}
	history := &certifiedHistoryV11{dir: filepath.Join(dir, "blocks-v11")}
	for height := uint64(1); height <= final+2; height++ {
		var payload *ledger.BlockExamPayload
		if state.NextExamSlot() != nil {
			payload = exam
		}
		var candidates []*ledger.Tx
		switch height {
		case 1:
			candidates = []*ledger.Tx{{}, commit}
		case examHeight + 1:
			candidates = []*ledger.Tx{revealTx}
		}
		if err := n.Propose(state.TipHeader().TimestampUnix+1, payload, candidates); err != nil {
			t.Fatalf("propose height %d: %v", height, err)
		}
		if n.Height() != height {
			t.Fatalf("committed %d, want %d", n.Height(), height)
		}
		frame, err := history.ReadCertifiedV11(height)
		if err != nil {
			t.Fatal(err)
		}
		record, err := p2p.ReplayCertifiedRecordV11(state, frame)
		if err != nil {
			t.Fatal(err)
		}
		if height == 1 && (len(record.Body.Txs) != 1 || record.Body.Txs[0].Type != ledger.TxBootstrapCommit) {
			t.Fatal("did not retain the valid bootstrap commitment after rejecting the malformed transaction")
		}
		state = record.State
		if height == 5 {
			if err := n.Close(); err != nil {
				t.Fatal(err)
			}
			n = open()
			if n.Height() != height {
				t.Fatal("lost certified history")
			}
			if err := n.EnableValidator(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := LoadProvenanceSnapshotV11(dir, "noegesis-testnet-1", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Generations) != 2 || snapshot.Generations[1].Winner != minerKey.Address.String() || snapshot.Generations[1].FinalizedHeight != final {
		t.Fatal("the real proposal path did not produce an exportable winner")
	}
	model, err := snapshot.EncodeGenerationV11(1)
	if err != nil {
		t.Fatal(err)
	}
	want, err := miner.EncodeBrainV11(brain)
	if err != nil || !bytes.Equal(model, want) {
		t.Fatal("exported model does not match the reveal")
	}
}
