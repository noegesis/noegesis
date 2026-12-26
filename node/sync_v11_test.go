package node

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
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
	n.peer.EnsureBFTHeight(1)
	status := checkStatusV11(t, n, state)
	if status.CurrentRound == nil || *status.CurrentRound != 0 || status.CurrentStep == nil {
		t.Fatal("missing active first round")
	}
	exam := &ledger.BlockExamPayload{Name: "sync", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)}
	genesisTime := state.TipHeader().TimestampUnix
	commit, revealTx, brain := liveTransactionsV11(t, state, exam)
	_, _, examHeight, _, final := state.Schedule().Bounds(1)
	if err := n.Propose(state.TipHeader().TimestampUnix+1, exam, nil); err == nil || n.Height() != 0 {
		t.Fatal("accepted a premature exam")
	}
	history := &certifiedHistoryV11{dir: filepath.Join(dir, "blocks-v11")}
	for height := uint64(1); height <= final+2; height++ {
		var candidates []*ledger.Tx
		switch height {
		case 1:
			candidates = []*ledger.Tx{{}, commit}
		case examHeight + 1:
			if _, err := n.SubmitSignedTx(revealTx); err != nil {
				t.Fatal(err)
			}
		}
		timestamp := state.TipHeader().TimestampUnix + 1
		var err error
		if height == 1 {
			err = n.Propose(timestamp, nil, candidates)
		} else {
			err = n.peer.TryProposeV11(func() int64 { return timestamp }, func(slot ledger.ExamSlotV11, cutoff int64) (*ledger.BlockExamPayload, error) {
				_, hCommit, _, _, _ := state.Schedule().Bounds(1)
				if height != examHeight+1 || slot != *state.NextExamSlot() || cutoff != genesisTime+int64(hCommit) {
					t.Fatalf("wrong exam slot or cutoff at %d: %+v %d", height, slot, cutoff)
				}
				return exam, nil
			})
		}
		if err != nil {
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
		if height == 1 {
			if _, err := n.SubmitSignedTx(revealTx); !errors.Is(err, ledger.ErrTxWindowClosed) {
				t.Fatalf("premature reveal: %v", err)
			}
		}
		state = record.State
		if n.peer.PendingTxCountV11() != 0 {
			t.Fatal("committed transaction remained in the pool")
		}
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
	want, err := miner.EncodeBrainV11(brain)
	if err != nil {
		t.Fatal(err)
	}
	checkLiveExportV11(t, n, want, state.TipHeader())
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := LoadProvenanceSnapshotV11(dir, "noegesis-testnet-1", raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Generations) != 2 || snapshot.Generations[1].Winner != commit.Sender.String() || snapshot.Generations[1].FinalizedHeight != final {
		t.Fatal("the real proposal path did not produce an exportable winner")
	}
	model, proof, err := snapshot.ExportWinnerV11(1)
	if err != nil {
		t.Fatal(err)
	}
	if proof.CheckpointHeight != final+2 || proof.CheckpointBlockHash != state.TipHeader().Hash().Hex() ||
		proof.FinalizedBlockHeight != final || proof.VerificationStatus != "unverified_node_response" {
		t.Fatal("exported proof does not bind the winning generation to the certified tip")
	}
	for _, index := range []int{-1, 0, 2} {
		if _, _, err := snapshot.ExportWinnerV11(index); err == nil {
			t.Fatalf("exported non-winning generation %d", index)
		}
	}
	if !bytes.Equal(model, want) {
		t.Fatal("exported model does not match the reveal")
	}
}

func liveTransactionsV11(t *testing.T, state *ledger.ExecutionStateV11, exam *ledger.BlockExamPayload) (*ledger.Tx, *ledger.Tx, *evalvm.Brain) {
	t.Helper()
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
	difficulty, _, err := state.Epoch.RequiredFreeEntryDifficulty()
	if err != nil {
		t.Fatal(err)
	}
	ticket := protocol.MineGenesisTicket(minerKey.Address, 1, tier, commitment, difficulty)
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
	return commit, revealTx, brain
}

func TestV11_22_RelayAfterIsolation(t *testing.T) {
	key := v11GenTestKey(t, "isolated-validator")
	raw, state := syncGenesisV11(t, key, 0)
	open := func() *SyncNodeV11 {
		t.Helper()
		n, err := OpenSyncNodeV11(t.TempDir(), "noegesis-testnet-1", raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		return n
	}
	source, receiver := open(), open()
	exam := &ledger.BlockExamPayload{Name: "sync", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)}
	commit, _, _ := liveTransactionsV11(t, state, exam)
	bad := commit.Clone()
	bad.Signature[0] ^= 1
	if _, err := source.SubmitSignedTx(bad); err == nil {
		t.Fatal("accepted forged commitment during isolation")
	}
	id, err := source.SubmitSignedTx(commit)
	if err != nil || source.peer.PeerCount() != 0 || source.peer.PendingTxCountV11() != 1 {
		t.Fatalf("isolated admission: %v", err)
	}
	if err := receiver.Connect(source.Addr()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for receiver.peer.PendingTxCountV11() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("missing commitment %s after reconnect: peers=%d/%d pending=%d/%d", id.Hex(), source.peer.PeerCount(), receiver.peer.PeerCount(), source.peer.PendingTxCountV11(), receiver.peer.PendingTxCountV11())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if source.peer.PendingTxCountV11() != 1 || source.peer.BannedCount() != 0 || receiver.peer.BannedCount() != 0 {
		t.Fatal("relay duplicated an entry or penalized a peer")
	}
}

func TestV11_22_AutonomousGossipAndRestart(t *testing.T) {
	key := v11GenTestKey(t, "automatic-validator")
	raw, state := syncGenesisV11(t, key, 0)
	dir := t.TempDir()
	open := func(dir string) *SyncNodeV11 {
		t.Helper()
		n, err := OpenSyncNodeV11(dir, "noegesis-testnet-1", raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		return n
	}
	validator, observer := open(dir), open(t.TempDir())
	if _, err := p2p.InitSignStateStore(validator.walPath, state.GenesisHash(), 0); err != nil {
		t.Fatal(err)
	}
	start := func(n *SyncNodeV11) {
		t.Helper()
		if err := n.EnableValidator(key); err != nil {
			t.Fatal(err)
		}
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	start(validator)
	if err := observer.StartProducer(time.Millisecond, nil); !errors.Is(err, p2p.ErrSignStateRequired) {
		t.Fatalf("observer started a producer: %v", err)
	}
	if err := validator.StartProducer(time.Millisecond, nil); !errors.Is(err, ErrRealityFeedsRequired) {
		t.Fatalf("producer without feeds: %v", err)
	}
	if err := observer.Connect(validator.Addr()); err != nil {
		t.Fatal(err)
	}
	wait := func(cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for !cond() {
			if err := errors.Join(validator.peer.FatalError(), observer.peer.FatalError()); err != nil {
				t.Fatal(err)
			}
			if time.Now().After(deadline) {
				t.Fatalf("timeout: validator=%d observer=%d pending=%d", validator.Height(), observer.Height(), validator.peer.PendingTxCountV11())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(func() bool { return validator.peer.PeerCount() == 1 && observer.peer.PeerCount() == 1 })
	exam := &ledger.BlockExamPayload{Name: "sync", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)}
	commit, _, _ := liveTransactionsV11(t, state, exam)
	bad := commit.Clone()
	bad.Signature[0] ^= 1
	observer.peer.BroadcastTx(bad, nil)
	id, err := observer.SubmitSignedTx(commit)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := observer.SubmitSignedTx(commit); err != nil || again != id || observer.peer.PendingTxCountV11() != 1 {
		t.Fatalf("duplicate admission: %v", err)
	}
	commit.Signature[0] ^= 1
	wait(func() bool { return validator.peer.PendingTxCountV11() == 1 })
	feeds := map[string]string{"unused": "http://127.0.0.1:1"}
	if err := validator.StartProducer(100*time.Millisecond, feeds); err != nil {
		t.Fatal(err)
	}
	if err := validator.StartProducer(100*time.Millisecond, feeds); err == nil {
		t.Fatal("started two producers")
	}
	wait(func() bool { return observer.Height() >= 1 })
	if err := validator.Close(); err != nil {
		t.Fatal(err)
	}
	history := &certifiedHistoryV11{dir: filepath.Join(dir, "blocks-v11")}
	frame, err := history.ReadCertifiedV11(1)
	if err != nil {
		t.Fatal(err)
	}
	record, err := p2p.ReplayCertifiedRecordV11(state, frame)
	if err != nil || len(record.Body.Txs) != 1 {
		t.Fatalf("first certified body: %v", err)
	}
	if got, err := record.Body.Txs[0].WTxID(); err != nil || got != id {
		t.Fatalf("wrong commitment after gossip: %v", err)
	}
	validator = open(dir)
	tip := validator.Height()
	start(validator)
	if err := validator.StartProducer(100*time.Millisecond, feeds); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return validator.Height() > tip })
}

func TestV11_22_DevnetExamAfterRestart(t *testing.T) {
	const network = "noegesis-devnet-1"
	const anchor = "devnet:local-exam"
	key := v11GenTestKey(t, "devnet-validator")
	when := time.Now().Unix() - 60
	entry, err := MakeGenesisValidatorTxV11(NetworkDevnet, anchor, when, 200*protocol.NoetsPerNOE, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := BuildNetworkGenesisV11(NetworkDevnet, anchor, when, []GenesisValidatorTx{entry})
	if err != nil {
		t.Fatal(err)
	}
	_, state, err := LoadNetworkGenesisV11(raw, network)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := InitValidatorStateV11(dir, network, raw); err != nil {
		t.Fatal(err)
	}
	start := func() *SyncNodeV11 {
		t.Helper()
		n, err := OpenSyncNodeV11(dir, network, raw)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		if err := n.EnableValidator(key); err != nil {
			t.Fatal(err)
		}
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if err := n.StartProducer(50*time.Millisecond, nil); err != nil {
			t.Fatal(err)
		}
		return n
	}
	wait := func(n *SyncNodeV11, height uint64) {
		t.Helper()
		deadline := time.Now().Add(12 * time.Second)
		for n.Height() < height {
			if err := n.FatalError(); err != nil {
				t.Fatal(err)
			}
			if time.Now().After(deadline) {
				t.Fatalf("devnet stopped at height %d, want %d", n.Height(), height)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	n := start()
	wait(n, 1)
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, realityCorpusFile)
	corpus, err := os.ReadFile(path)
	if err != nil || len(corpus) < 512 {
		t.Fatalf("missing devnet corpus snapshot: %d bytes, %v", len(corpus), err)
	}
	n = start()
	_, _, examHeight, _, _ := state.Schedule().Bounds(1)
	wait(n, examHeight+1)
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	history := &certifiedHistoryV11{dir: filepath.Join(dir, "blocks-v11")}
	for height := uint64(1); height <= examHeight+1; height++ {
		frame, err := history.ReadCertifiedV11(height)
		if err != nil {
			t.Fatal(err)
		}
		slot := state.NextExamSlot()
		record, err := p2p.ReplayCertifiedRecordV11(state, frame)
		if err != nil {
			t.Fatal(err)
		}
		if slot != nil {
			want, _, err := assembleExamPayload(context.Background(), NetworkDevnet, nil, corpus, slot.Epoch, state.CommitTimestamp(), slot.FutureBlockHash)
			if err != nil || !reflect.DeepEqual(record.Body.ExamPayload, want) {
				t.Fatalf("height %d did not use the pinned corpus: %v", height, err)
			}
		}
		state = record.State
	}
}

func TestV11_22_DevnetCorpusRefusesDamage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, realityCorpusFile)
	truncated := []byte("incomplete")
	if err := os.WriteFile(path, truncated, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := devnetCorpusV11(dir); err == nil {
		t.Fatal("accepted a truncated snapshot")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, truncated) {
		t.Fatalf("replaced damaged snapshot: %v", err)
	}
}
