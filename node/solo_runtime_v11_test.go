package node

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

const soloNetworkV11 = "noegesis-devnet-1"

func soloRuntimeFixtureV11(t *testing.T) (*ncrypto.KeyPair, []byte, string) {
	t.Helper()
	key := v11GenTestKey(t, "solo-runtime")
	raw, err := BuildNetworkGenesisV11(NetworkDevnet, "devnet:solo:"+key.Address.Hex(), 1700000000, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := InitValidatorStateV11(dir, soloNetworkV11, raw); err != nil {
		t.Fatal(err)
	}
	return key, raw, dir
}

func openSoloV11(t *testing.T, raw []byte, dir string) *SyncNodeV11 {
	t.Helper()
	n, err := OpenSyncNodeV11(dir, soloNetworkV11, raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func TestV11_22_SoloLiveSyncAndRestart(t *testing.T) {
	key, raw, dir := soloRuntimeFixtureV11(t)
	n := openSoloV11(t, raw, dir)
	if err := n.EnableValidator(v11GenTestKey(t, "wrong-signer")); !errors.Is(err, ledger.ErrUnexpectedProposer) {
		t.Fatalf("wrong key: %v", err)
	}
	if err := n.EnableValidator(key); err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewValidatorStakeTx(key, protocol.MinValidatorStakeNoets, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.SubmitSignedTx(tx); err == nil || n.peer.PendingTxCountV11() != 0 {
		t.Fatal("accepted staking in solo mode")
	}
	if err := n.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	propose := func(height int64) {
		t.Helper()
		if err := n.Propose(1700000000+height, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	propose(1)
	propose(2)
	observerDir := t.TempDir()
	observer := openSoloV11(t, raw, observerDir)
	if err := observer.EnableValidator(key); !errors.Is(err, p2p.ErrSignStateRequired) {
		t.Fatalf("promoted observer: %v", err)
	}
	if err := observer.Connect(n.Addr()); err != nil {
		t.Fatal(err)
	}
	wait := func(height uint64) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for observer.Height() != height {
			if err := errors.Join(n.FatalError(), observer.FatalError()); err != nil {
				t.Fatal(err)
			}
			if time.Now().After(deadline) {
				t.Fatalf("height %d/%d, peers %d/%d", observer.Height(), height, observer.peer.PeerCount(), n.peer.PeerCount())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait(2)
	propose(3)
	wait(3)
	state := observer.genesis
	for height := uint64(1); height <= 3; height++ {
		a, err := n.history.ReadCertifiedV11(height)
		if err != nil {
			t.Fatal(err)
		}
		b, err := observer.history.ReadCertifiedV11(height)
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("different frame at %d: %v", height, err)
		}
		record, err := p2p.ReplayCertifiedRecordV11(state, b)
		if err != nil || record.QC != nil || record.Body.LastCommit != nil {
			t.Fatalf("replay %d: %v", height, err)
		}
		state = record.State
	}
	for path, status := range map[string]int{"/api/brain/provenance": http.StatusConflict, "/api/brain/download?gen=0": http.StatusOK} {
		w := httptest.NewRecorder()
		observer.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil))
		if w.Code != status || w.Body.Len() == 0 || (status == http.StatusConflict && !bytes.Contains(w.Body.Bytes(), []byte("bft_proof_unavailable"))) {
			t.Fatalf("%s: %d, %d bytes", path, w.Code, w.Body.Len())
		}
	}
	if err := errors.Join(observer.Close(), n.Close()); err != nil {
		t.Fatal(err)
	}
	observer = openSoloV11(t, raw, observerDir)
	if err := observer.EnableValidator(key); !errors.Is(err, p2p.ErrSignStateRequired) {
		t.Fatalf("promoted synced observer: %v", err)
	}
	n = openSoloV11(t, raw, dir)
	for _, peer := range []*SyncNodeV11{n, observer} {
		tip, err := peer.peer.CertifiedTipV11()
		if err != nil || tip.Hash() != state.TipHeader().Hash() {
			t.Fatalf("wrong replayed tip: %v", err)
		}
	}
	if err := n.EnableValidator(key); err != nil {
		t.Fatal(err)
	}
	propose(4)
}

func TestV11_22_SoloJournalRecovery(t *testing.T) {
	key, raw, dir := soloRuntimeFixtureV11(t)
	n := openSoloV11(t, raw, dir)
	if err := n.EnableValidator(key); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("injected block publication failure")
	secretPublishHookForTest = func(stage string) error {
		if stage == "link" {
			return failure
		}
		return nil
	}
	defer func() { secretPublishHookForTest = nil }()
	err := n.Propose(1700000001, nil, nil)
	secretPublishHookForTest = nil
	if !errors.Is(err, failure) || n.FatalError() == nil || n.Height() != 0 {
		t.Fatalf("published on failed write: %v, height %d", err, n.Height())
	}
	if err := n.Propose(1700000002, nil, nil); err == nil {
		t.Fatal("signed again after journal-only commit")
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err := os.ReadFile(filepath.Join(dir, soloJournalNameV11))
	if err != nil {
		t.Fatal(err)
	}
	n = openSoloV11(t, raw, dir)
	frame, err := n.history.ReadCertifiedV11(1)
	if err != nil || n.Height() != 1 || !bytes.Equal(frame, journal[soloJournalPrefixV11:len(journal)-32]) {
		t.Fatalf("did not finish exact signed successor: %v", err)
	}
	if err := n.EnableValidator(key); err != nil {
		t.Fatal(err)
	}
	if err := n.Propose(1700000002, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, soloJournalNameV11)
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	j := newSoloJournalV11(dir, n.genesis)
	other := *j
	other.proposer = v11GenTestKey(t, "other").Address
	damaged := bytes.Clone(current)
	damaged[len(damaged)-1] ^= 1
	for name, data := range map[string][]byte{
		"behind": journal, "damaged": damaged, "wrong-signer": other.encode(2, j.hash, frame),
		"gap": j.encode(4, j.hash, frame), "wrong-successor": j.encode(3, j.hash, frame),
		"mismatch": j.encode(2, j.hash, frame), "truncated": current[:20],
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if reopened, err := OpenSyncNodeV11(dir, soloNetworkV11, raw); err == nil {
			_ = reopened.Close()
			t.Fatalf("accepted %s journal", name)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := InitValidatorStateV11(dir, soloNetworkV11, raw); err == nil {
		t.Fatal("reinitialized signing directory")
	}
	n = openSoloV11(t, raw, dir)
	if err := n.EnableValidator(key); !errors.Is(err, p2p.ErrSignStateRequired) {
		t.Fatalf("enabled missing journal: %v", err)
	}
}

func TestV11_22_SoloWinnerDownload(t *testing.T) {
	key, raw, dir := soloRuntimeFixtureV11(t)
	n := openSoloV11(t, raw, dir)
	if err := n.EnableValidator(key); err != nil {
		t.Fatal(err)
	}
	exam := &ledger.BlockExamPayload{Name: "sync", CanaryTokens: make([]uint32, 32), FullTokens: make([]uint32, 1536)}
	commit, reveal, brain := liveTransactionsV11(t, n.genesis, exam)
	_, _, examHeight, _, final := n.genesis.Schedule().Bounds(1)
	for height := uint64(1); height <= final; height++ {
		var payload *ledger.BlockExamPayload
		var txs []*ledger.Tx
		switch height {
		case 1:
			txs = []*ledger.Tx{commit}
		case examHeight + 1:
			payload = exam
		case examHeight + 2:
			txs = []*ledger.Tx{reveal}
		}
		if err := n.Propose(1700000000+int64(height), payload, txs); err != nil {
			t.Fatalf("height %d: %v", height, err)
		}
		if len(txs) != 0 {
			tip, err := n.peer.CertifiedTipV11()
			if err != nil || int(tip.TxCount) != len(txs) {
				t.Fatalf("transaction dropped at %d: %v", height, err)
			}
		}
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	n = openSoloV11(t, raw, dir)
	want, err := miner.EncodeBrainV11(brain)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	n.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/brain/download?gen=1", nil))
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatalf("winner download: status=%d, got %d bytes, want %d", w.Code, w.Body.Len(), len(want))
	}
	tip, err := n.peer.CertifiedTipV11()
	if err != nil || tip.BaselineWeightRoot != brain.WeightRoot() || tip.BaselineArchHash != brain.ArchHash() {
		t.Fatalf("download did not match replayed commitments: %v", err)
	}
}
