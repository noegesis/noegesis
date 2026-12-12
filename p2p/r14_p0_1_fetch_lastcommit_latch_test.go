package p2p

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// TestR14_P0_1_FetchTimeoutLRUAndGroupKeys verifies Round-14 P0 #1 (B1-2):
//   - fetchRemoteGroupKey uses exact IPv4 / IPv6 /64 prefix and ignores
//     self-reported PeerID and ephemeral ports.
//   - fetchBadPeerKey survives reconnects on non-loopback IPv4/IPv6 /64.
//   - fetchTimeoutLRU evicts strictly the least-recently-used single entry at
//     capacity (1024) rather than wiping the entire demotion table.
func TestR14_P0_1_FetchTimeoutLRUAndGroupKeys(t *testing.T) {
	p1 := &peerConn{connID: 1, remoteIP: "203.0.113.7", remoteID: "attacker-a"}
	p2 := &peerConn{connID: 2, remoteIP: "203.0.113.7", remoteID: "attacker-zzzz"}
	if fetchRemoteGroupKey(p1) != "203.0.113.7" || fetchRemoteGroupKey(p1) != fetchRemoteGroupKey(p2) {
		t.Fatalf("IPv4 group key must ignore PeerID/connID: %q vs %q", fetchRemoteGroupKey(p1), fetchRemoteGroupKey(p2))
	}
	if fetchBadPeerKey(p1) != "203.0.113.7" || fetchBadPeerKey(p1) != fetchBadPeerKey(p2) {
		t.Fatalf("non-loopback IPv4 bad-peer key must survive reconnect: %q vs %q", fetchBadPeerKey(p1), fetchBadPeerKey(p2))
	}

	v6a := &peerConn{connID: 3, remoteIP: "2001:db8:cafe:1234::1", remoteID: "id-1"}
	v6aSame64 := &peerConn{connID: 6, remoteIP: "2001:db8:cafe:1234:abcd:ef01:2345:6789", remoteID: "id-3"}
	v6b := &peerConn{connID: 4, remoteIP: "2001:db8:cafe:1235:abcd:ef01:2345:6789", remoteID: "id-2"}
	v6c := &peerConn{connID: 5, remoteIP: "2001:db9:cafe:1234::1", remoteID: "id-1"}
	if fetchRemoteGroupKey(v6a) != "2001:db8::/32" {
		t.Fatalf("IPv6 group key = %q, want 2001:db8::/32", fetchRemoteGroupKey(v6a))
	}
	if fetchRemoteGroupKey(v6a) != fetchRemoteGroupKey(v6b) {
		t.Fatalf("same IPv6 /32 must share group key: %q vs %q", fetchRemoteGroupKey(v6a), fetchRemoteGroupKey(v6b))
	}
	if fetchRemoteGroupKey(v6a) == fetchRemoteGroupKey(v6c) {
		t.Fatalf("distinct IPv6 /32 must differ: %q", fetchRemoteGroupKey(v6a))
	}
	if fetchBadPeerKey(v6a) != "2001:db8:cafe:1234::/64" || fetchBadPeerKey(v6a) != fetchBadPeerKey(v6aSame64) {
		t.Fatalf("non-loopback IPv6 /64 bad-peer key must survive reconnect: %q vs %q", fetchBadPeerKey(v6a), fetchBadPeerKey(v6aSame64))
	}
	if fetchBadPeerKey(v6a) == fetchBadPeerKey(v6b) {
		t.Fatalf("distinct IPv6 /64s in same /32 must have distinct bad-peer keys: %q vs %q", fetchBadPeerKey(v6a), fetchBadPeerKey(v6b))
	}

	// Secret-keyed rank depends on local secret key and ignores PeerID.
	k1 := ncrypto.DomainHash("r14-key", []byte{1})
	k2 := ncrypto.DomainHash("r14-key", []byte{2})
	if fetchPeerRank(k1, "203.0.113.7", 42) == fetchPeerRank(k2, "203.0.113.7", 42) {
		t.Fatal("distinct local secret keys produced identical fetch ranks")
	}

	// Bounded LRU: filling 1024 entries + 1 evicts ONLY the oldest entry, NOT the whole map.
	lru := newFetchTimeoutLRU(1024)
	lru.Record("hot-attacker")
	lru.Record("hot-attacker")
	for i := 0; i < 1023; i++ {
		lru.Record(fmt.Sprintf("198.51.100.%d-%d", i/256, i%256))
	}
	// Refresh hot-attacker so it moves to front, then add 10 more sybil IPs.
	lru.Record("hot-attacker")
	for i := 0; i < 10; i++ {
		lru.Record(fmt.Sprintf("192.0.2.%d", i))
	}
	if got := lru.Get("hot-attacker"); got != 3 {
		t.Fatalf("LRU wiped hot-attacker count: got %d, want 3", got)
	}
	if got := lru.Get("198.51.100.0-0"); got != 0 {
		t.Fatalf("oldest LRU entry should have been evicted, got count=%d", got)
	}
	if lru.order.Len() != 1024 || len(lru.items) != 1024 {
		t.Fatalf("LRU size mismatch: list=%d map=%d, want 1024", lru.order.Len(), len(lru.items))
	}
}

// TestR14_P0_1_LastCommitBitArrayUnboundedAndPeerRoundStateGated verifies Round-14 P0 #1:
//   - Per-peer LastCommit sent tracking uses a validator-index bit array with no
//     4096-entry overflow (tested at numVals=5000, index=4999).
//   - LastCommit sends are strictly gated to peers at prsHeight == H or
//     (prsHeight == H+1 && prsStep == StepPropose); peers at (H+1, StepPrevote)
//     or other heights are refused.
func TestR14_P0_1_LastCommitBitArrayUnboundedAndPeerRoundStateGated(t *testing.T) {
	pc := &peerConn{}
	pc.updatePeerRoundState(NewRoundStepMsg{Height: 5, Round: 0, Step: uint8(StepPrevote)})

	// Peer at height H=5 (still deciding 5) may receive LastCommit for height 5,
	// once per validator index even beyond 4096 validators.
	const numVals = 5000
	for _, idx := range []int{0, 63, 64, 4095, 4096, 4999} {
		if !pc.tryClaimLastCommitVoteSend(5, idx, numVals) {
			t.Fatalf("first claim at H=5 idx=%d failed", idx)
		}
		if pc.tryClaimLastCommitVoteSend(5, idx, numVals) {
			t.Fatalf("duplicate claim at H=5 idx=%d succeeded (bit array failed)", idx)
		}
	}

	// Unclaim allows retry on transient send error.
	pc.unclaimLastCommitVoteSend(5, 4999)
	if !pc.tryClaimLastCommitVoteSend(5, 4999, numVals) {
		t.Fatal("re-claim after unclaim failed")
	}

	// Peer advancing to (H+1=6, StepPrevote=1) MUST NOT receive LastCommit for H=5.
	pc.updatePeerRoundState(NewRoundStepMsg{Height: 6, Round: 0, Step: uint8(StepPrevote)})
	if pc.tryClaimLastCommitVoteSend(5, 10, numVals) {
		t.Fatal("LastCommit sent to peer already in StepPrevote at H+1")
	}

	// Fresh peer at (H+1=6, StepPropose=0) may receive each validator's LastCommit once.
	pc2 := &peerConn{}
	pc2.updatePeerRoundState(NewRoundStepMsg{Height: 6, Round: 0, Step: uint8(StepPropose)})
	if !pc2.tryClaimLastCommitVoteSend(5, 42, numVals) {
		t.Fatal("expected first LastCommit claim at (H+1, StepPropose) to succeed")
	}
	if pc2.tryClaimLastCommitVoteSend(5, 42, numVals) {
		t.Fatal("expected duplicate LastCommit claim at (H+1, StepPropose) to fail")
	}
}

// TestR14_P0_1_SingleAuthoritativeFatalLatch verifies that SignStateStore and
// PeerNode share literally ONE FatalLatch instance (first-error-wins, zero drift).
func TestR14_P0_1_SingleAuthoritativeFatalLatch(t *testing.T) {
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	kp := p2pSecKey(t, "r14-single-latch")
	vs, err := ledger.NewValidatorSet([]ledger.Validator{
		{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ledger.NewChainWithCommittee(sched, policy, kp, map[ncrypto.Address]uint64{
		kp.Address: 500 * protocol.NoetsPerNOE,
	}, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	pn := NewPeerNode("r14-latch", ch)
	t.Cleanup(func() { _ = pn.Close() })
	pn.SetValidatorKey(kp)
	if err := pn.InitSignStatePath(filepath.Join(t.TempDir(), "priv_validator_state.json"), 0); err != nil {
		t.Fatal(err)
	}

	firstErr := fmt.Errorf("%w: disk EIO first", ErrFatalWALPersist)
	secondErr := fmt.Errorf("%w: commit mismatch second", ErrFatalConsensusCommit)
	pn.bftMu.Lock()
	ss := pn.bft.signState
	pn.bftMu.Unlock()

	// Latch via SignStateStore first, then attempt different error on PeerNode.
	fired := make(chan struct{}, 1)
	pn.FatalLatch().SetOnFirstFatal(func() {
		select {
		case fired <- struct{}{}:
		default:
		}
	})
	ss.LockOutFatal(firstErr)
	gotPeer := pn.LatchFatalStop(secondErr)

	if !errors.Is(gotPeer, ErrFatalWALPersist) || !errors.Is(gotPeer, ErrFatalConsensusStop) {
		t.Fatalf("PeerNode drifted from SignStateStore first error: got %v", gotPeer)
	}
	if pn.FatalError() != ss.FatalError() {
		t.Fatalf("PeerNode.FatalError (%v) != SignStateStore.FatalError (%v)", pn.FatalError(), ss.FatalError())
	}
	select {
	case <-fired:
	case <-time.After(time.Second):
		t.Fatal("shared FatalLatch OnFirstFatal callback not invoked after LockOutFatal")
	}
}
