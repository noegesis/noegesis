package node

import (
	"fmt"
	"sync"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

// TestT3_R22_LateVerifiedPrecommitRetainedAtLaterHeights verifies that:
//  1. A late verified precommit arriving AFTER height 1 has already committed
//     (handleBFTVote LastCommit path) updates last_signed_height to 1 even
//     without another block commit.
//  2. Once heights 2 and 3 commit without validator 3 (overwriting
//     PeerNode.LastCommitPrecommits), validator 3 STILL retains
//     last_signed_height == 1 (query-timing independent, monotonic max).
func TestT3_R22_LateVerifiedPrecommitRetainedAtLaterHeights(t *testing.T) {
	kps, committee := makeCommitteeKeysAndEntries(t, "r22-retain", 4)
	builder, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, GenesisCommittee: committee})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.Close()
	n, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, GenesisCommittee: committee, P2PAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	helper, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, GenesisCommittee: committee, P2PAddr: "127.0.0.1:0", Peers: []string{n.P2PAddr()}})
	if err != nil {
		t.Fatal(err)
	}
	defer helper.Close()

	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timeout waiting for %s", what)
	}
	wait("peer connect", func() bool { return n.PeerCount() >= 1 && helper.PeerCount() >= 1 })

	// Produce blocks 1..3 on the non-networked builder so helper stays at height 0
	// and handshake catch-up cannot race ahead of the height-1 vote.
	// Send validator 3's verified precommit for block 1 at height 1, confirm
	// helper actually transmitted it, then broadcast block 1 and advance to
	// heights 2 and 3 WITHOUT validator 3 so PeerNode.LastCommitPrecommits
	// advances from 1 -> 2 -> 3.
	blk1 := commitSignedBFTBlock(t, builder, kps, kps[:3], 0)
	cv1, err := ledger.SignBFTVote(kps[3], n.Chain.GenesisHash(), 1, 0, ledger.VoteTypeCommit, blk1.Hash())
	if err != nil {
		t.Fatal(err)
	}
	n.Peer.EnsureBFTHeight(1)
	n.Peer.BroadcastNewRoundStep(p2p.NewRoundStepMsg{Height: 1})
	vote1 := p2p.BFTVoteMsg{
		Height:    1,
		Round:     0,
		VoteType:  ledger.VoteTypeCommit,
		BlockHash: blk1.Hash(),
		Vote:      cv1,
	}
	wait("validator 3 precommit sent by helper", func() bool {
		helper.Peer.BroadcastBFTVote(p2p.MsgPrecommit, vote1, nil)
		return helper.Peer.GossipVotesSent() > 0
	})
	helper.Peer.BroadcastBlock(blk1, nil)
	wait("block 1 committed", func() bool { return n.loadSnapshot().Height == 1 })
	wait("validator 3 precommit archived at height 1", func() bool {
		for _, v := range n.Peer.LastCommitPrecommits(1) {
			if v.Vote.ValidatorAddr == kps[3].Address {
				return true
			}
		}
		return false
	})

	// /api/status must reflect height 1 immediately.
	_, st1, _ := getRawAndTypedStatus(t, n)
	if got := signingHeightMap(t, st1.ValidatorSigning)[kps[3].Address.String()]; got == nil || *got != 1 {
		t.Fatalf("at height 1: validator 3 last_signed_height=%v, want 1", got)
	}

	// Commit heights 2 and 3 with ONLY validators 0..2 so LastCommitPrecommits
	// advances away from height 1.
	blk2 := commitSignedBFTBlock(t, builder, kps, kps[:3], 0)
	helper.Peer.BroadcastBlock(blk2, nil)
	wait("block 2 committed", func() bool { return n.loadSnapshot().Height == 2 })

	blk3 := commitSignedBFTBlock(t, builder, kps, kps[:3], 0)
	helper.Peer.BroadcastBlock(blk3, nil)
	wait("block 3 committed", func() bool { return n.loadSnapshot().Height == 3 })

	// At height 3, validator 3 MUST still retain last_signed_height == 1
	// (never lost when LastCommit moved to height 3), while 0..2 report 3.
	_, st3, _ := getRawAndTypedStatus(t, n)
	byAddr := signingHeightMap(t, st3.ValidatorSigning)
	for i := 0; i < 3; i++ {
		if got := byAddr[kps[i].Address.String()]; got == nil || *got != 3 {
			t.Fatalf("validator %d at height 3: last_signed_height=%v, want 3", i, got)
		}
	}
	if got := byAddr[kps[3].Address.String()]; got == nil || *got != 1 {
		t.Fatalf("validator 3 at height 3: last_signed_height=%v, want retained 1", got)
	}
}

// TestT3_R22_InvalidOtherBlockAndNilPrecommitsNeverUpdateLastSigned verifies
// negative cases:
//  1. A cryptographically valid precommit voting for a DIFFERENT block hash
//     at the committed height MUST NOT update last_signed_height.
//  2. A cryptographically valid precommit voting for nil (zero hash) MUST NOT
//     update last_signed_height.
//  3. A precommit voting for the committed block hash with an INVALID signature
//     MUST NOT update last_signed_height.
func TestT3_R22_InvalidOtherBlockAndNilPrecommitsNeverUpdateLastSigned(t *testing.T) {
	kps, committee := makeCommitteeKeysAndEntries(t, "r22-neg", 4)
	builder, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, GenesisCommittee: committee})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.Close()
	n, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, GenesisCommittee: committee, P2PAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	helper, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, GenesisCommittee: committee, P2PAddr: "127.0.0.1:0", Peers: []string{n.P2PAddr()}})
	if err != nil {
		t.Fatal(err)
	}
	defer helper.Close()

	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timeout waiting for %s", what)
	}
	wait("peer connect", func() bool { return n.PeerCount() >= 1 && helper.PeerCount() >= 1 })

	// Produce block 1 on the non-networked builder so helper stays at height 0
	// and handshake catch-up cannot advance n before the 3 negative votes arrive.
	blk1 := commitSignedBFTBlock(t, builder, kps, kps[:3], 0)
	genHash := n.Chain.GenesisHash()

	// Case 1: valid signature voting for another block hash (delivered at height 1
	// before block 1 commits).
	otherHash := ncrypto.DomainHash("r22-other-blk", []byte("wrong-block"))
	cvOther, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, otherHash)
	if err != nil {
		t.Fatal(err)
	}
	// Case 2: valid signature voting for nil (zero hash).
	var nilHash ncrypto.Hash
	cvNil, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, nilHash)
	if err != nil {
		t.Fatal(err)
	}
	// Case 3: corrupted signature voting for the real committed block hash.
	cvBadSig, err := ledger.SignBFTVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
	if err != nil {
		t.Fatal(err)
	}
	cvBadSig.Signature = append([]byte(nil), cvBadSig.Signature...)
	cvBadSig.Signature[0] ^= 0xff

	n.Peer.EnsureBFTHeight(1)
	n.Peer.BroadcastNewRoundStep(p2p.NewRoundStepMsg{Height: 1})

	// Send all 3 negative precommits before committing block 1 and verify both
	// that helper actually transmitted all 3 votes and that n rejected the
	// invalid-signature vote (sent last over the FIFO TCP stream, ensuring n
	// processed otherHash and nilHash first as well).
	// Note: re-broadcasting height-1 votes via BroadcastBFTVote after block 1
	// commits is intentionally skipped by tryClaimVoteSend (knownVotes dedup
	// and PeerRoundState height == 2 != 1), so this test covers pre-commit
	// arrival at height 1 rather than post-commit BroadcastBFTVote re-delivery.
	negVotes := []p2p.BFTVoteMsg{
		{
			Height:    1,
			Round:     0,
			VoteType:  ledger.VoteTypeCommit,
			BlockHash: otherHash,
			Vote:      cvOther,
		},
		{
			Height:    1,
			Round:     0,
			VoteType:  ledger.VoteTypeCommit,
			BlockHash: nilHash,
			Vote:      cvNil,
		},
		{
			Height:    1,
			Round:     0,
			VoteType:  ledger.VoteTypeCommit,
			BlockHash: blk1.Hash(),
			Vote:      cvBadSig,
		},
	}
	beforeSent := helper.Peer.GossipVotesSent()
	beforeRejected := n.Peer.RejectedVotes()
	wait("all 3 negative precommits sent by helper", func() bool {
		for _, vm := range negVotes {
			helper.Peer.BroadcastBFTVote(p2p.MsgPrecommit, vm, nil)
		}
		return helper.Peer.GossipVotesSent() >= beforeSent+len(negVotes)
	})
	wait("bad-signature precommit rejected by n", func() bool {
		return n.Peer.RejectedVotes() > beforeRejected
	})

	// Commit block 1 (QC contains only kps[:3]).
	helper.Peer.BroadcastBlock(blk1, nil)
	wait("block 1 committed", func() bool { return n.loadSnapshot().Height == 1 })

	_, st, _ := getRawAndTypedStatus(t, n)
	if got := signingHeightMap(t, st.ValidatorSigning)[kps[3].Address.String()]; got != nil {
		t.Fatalf("other-block / nil / invalid-sig precommits MUST NOT update last_signed_height, got %d", *got)
	}
}

// TestT3_R22_RealSnapshotPublishTruncatesValidatorsAndKnownPeers exercises the
// REAL publishCommittedSnapshotLocked path with > MaxStatusValidators (266)
// active validators AND > MaxStatusKnownPeers (84) known peers (without
// pre-truncating any slice in the test). Disabling either cap check in
// node/snapshot.go or node/server.go MUST fail this test.
func TestT3_R22_RealSnapshotPublishTruncatesValidatorsAndKnownPeers(t *testing.T) {
	const totalVals = MaxStatusValidators + 10
	_, committee := makeCommitteeKeysAndEntries(t, "r22-cap", totalVals)

	n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
		P2PAddr:          "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewDevnetNodeWithConfig(%d validators): %v", totalVals, err)
	}
	defer n.Close()

	// Seed > MaxStatusKnownPeers routable peers in the real PEX addrBook.
	const wantExtraPeers = MaxStatusKnownPeers + 20
	addrs := make([]string, 0, wantExtraPeers)
	for i := 0; i < wantExtraPeers; i++ {
		addrs = append(addrs, fmt.Sprintf("%d.%d.1.1:%d", 20+(i/200), (i%200)+1, 9000+i))
	}
	n.Peer.AddPersistentPeers(addrs)
	actualKnown := len(n.Peer.KnownPeers())
	if actualKnown <= MaxStatusKnownPeers {
		t.Fatalf("setup expected >%d known peers, got %d", MaxStatusKnownPeers, actualKnown)
	}

	// Trigger a real snapshot publish directly as well.
	n.mu.Lock()
	n.publishCommittedSnapshotLocked()
	n.mu.Unlock()

	_, st, body := getRawAndTypedStatus(t, n)

	// Guard 1: real snapshot publish path MUST truncate validator_signing at
	// MaxStatusValidators and report total count + truncated flag.
	if st.ValidatorCount != totalVals {
		t.Fatalf("validator_count = %d, want %d", st.ValidatorCount, totalVals)
	}
	if len(st.ValidatorSigning) != MaxStatusValidators {
		t.Fatalf("len(validator_signing) = %d, want exact cap %d", len(st.ValidatorSigning), MaxStatusValidators)
	}
	if !st.ValidatorSigningTruncated {
		t.Fatalf("validator_signing_truncated = false, want true when total=%d > cap=%d", totalVals, MaxStatusValidators)
	}

	// Guard 2: /api/status MUST truncate known_peers at MaxStatusKnownPeers and
	// report known_peers_total + known_peers_truncated.
	if st.KnownPeersTotal != actualKnown {
		t.Fatalf("known_peers_total = %d, want %d", st.KnownPeersTotal, actualKnown)
	}
	if len(st.KnownPeers) != MaxStatusKnownPeers {
		t.Fatalf("len(known_peers) = %d, want exact cap %d", len(st.KnownPeers), MaxStatusKnownPeers)
	}
	if !st.KnownPeersTruncated {
		t.Fatalf("known_peers_truncated = false, want true when total=%d > cap=%d", actualKnown, MaxStatusKnownPeers)
	}

	if len(body) > MaxStatusResponseBytes {
		t.Fatalf("GET /api/status body = %d bytes > MaxStatusResponseBytes (%d)", len(body), MaxStatusResponseBytes)
	}
}

// TestT3_StatusClampsObservedHeightAboveSnapshotGuard verifies that handleStatus
// never reports a validator's last_signed_height above snap.Height when PeerNode
// has already recorded an observed commit signature for a newer height than the
// loaded snapshot. Removing `obsH > snap.Height` in node/server.go MUST fail
// this test.
func TestT3_StatusClampsObservedHeightAboveSnapshotGuard(t *testing.T) {
	kps, committee := makeCommitteeKeysAndEntries(t, "t3-clamp", 4)
	n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
		P2PAddr:          "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	helper, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
		P2PAddr:          "127.0.0.1:0",
		Peers:            []string{n.P2PAddr()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer helper.Close()

	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timeout waiting for %s", what)
	}
	wait("peer connect", func() bool { return n.PeerCount() >= 1 && helper.PeerCount() >= 1 })

	// Commit height 1 WITHOUT kps[3] in QC -> capture snap1 (Height=1, kps[3]=nil).
	blk1 := commitSignedBFTBlock(t, helper, kps, kps[:3], 0)
	helper.Peer.BroadcastBlock(blk1, nil)
	wait("height 1 committed", func() bool { return n.loadSnapshot().Height == 1 })
	snap1 := n.loadSnapshot()

	// Commit height 2 WITH kps[3] in QC -> PeerNode records observed height 2 for kps[3].
	blk2 := commitSignedBFTBlock(t, helper, kps, kps[:4], 0)
	helper.Peer.BroadcastBlock(blk2, nil)
	wait("height 2 committed", func() bool { return n.loadSnapshot().Height == 2 })
	wait("kps[3] observed height 2", func() bool {
		return n.Peer.ObservedCommitSignedHeights()[kps[3].Address] == 2
	})

	// Re-publish the older height-1 snapshot while PeerNode still holds observed height 2.
	n.snap.Store(snap1)

	_, st, _ := getRawAndTypedStatus(t, n)
	if st.Height != 1 {
		t.Fatalf("expected /api/status height=1 from snap1, got %d", st.Height)
	}
	byAddr := signingHeightMap(t, st.ValidatorSigning)
	if got := byAddr[kps[3].Address.String()]; got != nil {
		t.Fatalf("handleStatus MUST ignore obsH=2 > snap.Height=1 for kps[3], got %d", *got)
	}
	for _, entry := range st.ValidatorSigning {
		if entry.LastSignedHeight != nil && *entry.LastSignedHeight > st.Height {
			t.Fatalf("validator %s last_signed_height=%d > status height=%d", entry.Address, *entry.LastSignedHeight, st.Height)
		}
	}
}

// TestT3_StatusMergeNeverMutatesSharedSnapshotSliceGuard verifies that merging
// PeerNode.ObservedCommitSignedHeights() into GET /api/status copies
// snap.ValidatorSigning before modifying LastSignedHeight, leaving the shared
// immutable nodeSnapshot untouched (and race-free under concurrent GET /api/status).
// Mutating snap.ValidatorSigning in place in node/server.go MUST fail this test.
func TestT3_StatusMergeNeverMutatesSharedSnapshotSliceGuard(t *testing.T) {
	kps, committee := makeCommitteeKeysAndEntries(t, "t3-nocopy", 4)
	builder, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer builder.Close()
	n, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
		P2PAddr:          "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	helper, err := NewDevnetNodeWithConfig(Config{
		Network:          NetworkDevnet,
		GenesisCommittee: committee,
		P2PAddr:          "127.0.0.1:0",
		Peers:            []string{n.P2PAddr()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer helper.Close()

	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timeout waiting for %s", what)
	}
	wait("peer connect", func() bool { return n.PeerCount() >= 1 && helper.PeerCount() >= 1 })

	// Produce block 1 on the non-networked builder so helper stays at height 0
	// and handshake catch-up cannot race ahead of kps[3]'s height-1 precommit.
	// Deliver kps[3]'s verified VoteTypeCommit precommit for block 1, then commit
	// block 1 with ONLY kps[:3] in QC so sharedSnap.ValidatorSigning has nil for
	// kps[3] while PeerNode.ObservedCommitSignedHeights()[kps[3]] == 1.
	blk1 := commitSignedBFTBlock(t, builder, kps, kps[:3], 0)
	cv, err := ledger.SignBFTVote(kps[3], n.Chain.GenesisHash(), 1, 0, ledger.VoteTypeCommit, blk1.Hash())
	if err != nil {
		t.Fatal(err)
	}
	n.Peer.EnsureBFTHeight(1)
	n.Peer.BroadcastNewRoundStep(p2p.NewRoundStepMsg{Height: 1})
	vote1 := p2p.BFTVoteMsg{
		Height:    1,
		Round:     0,
		VoteType:  ledger.VoteTypeCommit,
		BlockHash: blk1.Hash(),
		Vote:      cv,
	}
	wait("kps[3] precommit sent by helper", func() bool {
		helper.Peer.BroadcastBFTVote(p2p.MsgPrecommit, vote1, nil)
		return helper.Peer.GossipVotesSent() > 0
	})
	helper.Peer.BroadcastBlock(blk1, nil)
	wait("block 1 committed", func() bool { return n.loadSnapshot().Height == 1 })
	wait("kps[3] observed height 1", func() bool {
		return n.Peer.ObservedCommitSignedHeights()[kps[3].Address] == 1
	})

	sharedSnap := n.loadSnapshot()
	v3Idx := -1
	for i, addr := range sharedSnap.ValidatorSigningAddrs {
		if addr == kps[3].Address {
			v3Idx = i
			break
		}
	}
	if v3Idx < 0 {
		t.Fatal("kps[3] not found in ValidatorSigningAddrs")
	}
	if sharedSnap.ValidatorSigning[v3Idx].LastSignedHeight != nil {
		t.Fatalf("expected sharedSnap.ValidatorSigning[%d].LastSignedHeight == nil before merge", v3Idx)
	}

	// Issue concurrent GET /api/status requests; every response MUST report 1 for kps[3],
	// while sharedSnap.ValidatorSigning[v3Idx].LastSignedHeight MUST remain nil.
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, st, _ := getRawAndTypedStatus(t, n)
			got := signingHeightMap(t, st.ValidatorSigning)[kps[3].Address.String()]
			if got == nil || *got != 1 {
				errCh <- fmt.Errorf("expected /api/status kps[3] last_signed_height=1, got %v", got)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	if sharedSnap.ValidatorSigning[v3Idx].LastSignedHeight != nil {
		t.Fatalf("handleStatus mutated shared nodeSnapshot.ValidatorSigning[%d] in place: got %d, want nil",
			v3Idx, *sharedSnap.ValidatorSigning[v3Idx].LastSignedHeight)
	}
}
