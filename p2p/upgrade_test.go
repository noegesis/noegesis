package p2p

import (
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func newUpgradeTestChain(t *testing.T) *ledger.Chain {
	t.Helper()
	proposer := p2pKey(t, "upgrade-proposer")
	policy := protocol.InterimDevnetDesktopPolicy()
	policy.SignificanceMinBatches = 8
	ch, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		policy,
		proposer,
		map[ncrypto.Address]uint64{},
		miner.NewByteUniformBrain(),
	)
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	return ch
}

func TestNetworkIDIsolationRejectsCrossNetworkPeer(t *testing.T) {
	chainA := newUpgradeTestChain(t)
	chainB := newUpgradeTestChain(t)

	mainnetPeer := NewPeerNode("mainnet-seed", chainA)
	mainnetPeer.SetProtocolIdentity("noegesis-mainnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, CurrentClientVersion)
	if err := mainnetPeer.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start mainnetPeer: %v", err)
	}
	defer mainnetPeer.Close()

	testnetPeer := NewPeerNode("testnet-node", chainB)
	testnetPeer.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, CurrentClientVersion)
	if err := testnetPeer.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start testnetPeer: %v", err)
	}
	defer testnetPeer.Close()

	if err := testnetPeer.Connect(mainnetPeer.Addr()); err != nil {
		t.Fatalf("connect: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mainnetPeer.RejectedPeers() >= 1 && mainnetPeer.PeerCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected cross-network peer rejection: rejected=%d peers=%d",
		mainnetPeer.RejectedPeers(), mainnetPeer.PeerCount())
}

func TestDecentralizedUpgradeSignalThreshold(t *testing.T) {
	chainOld := newUpgradeTestChain(t)
	chainNew := newUpgradeTestChain(t)

	nextProto := CurrentProtocolVersion + 1

	oldNode := NewPeerNode("current-v9", chainOld)
	oldNode.SetProtocolIdentity("noegesis-testnet-1", CurrentProtocolVersion, DefaultMinPeerVersion, "noegesis-node/0.9.1")
	var signaled atomic.Int32
	oldNode.OnUpgradeSignal = func(st UpgradeStatus) {
		if st.UpgradeRecommended && st.HighestPeerProtocol == nextProto {
			signaled.Add(1)
		}
	}
	if err := oldNode.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start oldNode: %v", err)
	}
	defer oldNode.Close()

	newNode := NewPeerNode("upgraded-next", chainNew)
	newNode.SetProtocolIdentity("noegesis-testnet-1", nextProto, DefaultMinPeerVersion, "noegesis-node/0.9.2")
	if err := newNode.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("start newNode: %v", err)
	}
	defer newNode.Close()

	if err := oldNode.Connect(newNode.Addr()); err != nil {
		t.Fatalf("connect: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := oldNode.UpgradeStatus()
		if st.UpgradeRecommended && st.HighestPeerProtocol == nextProto && signaled.Load() >= 1 {
			if st.HighestPeerClient != "noegesis-node/0.9.2" {
				t.Fatalf("unexpected highest client: %q", st.HighestPeerClient)
			}
			if st.Notice == "" {
				t.Fatalf("expected non-empty upgrade notice")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected decentralized upgrade advisory, got %+v (signaled=%d)",
		oldNode.UpgradeStatus(), signaled.Load())
}
