package p2p

import (
	"bytes"
	"encoding/gob"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

type repairFrames struct {
	peerSendDriver
	frames [][]byte
}

func (w *repairFrames) enqueue(_ byte, raw []byte, _ func()) error {
	w.frames = append(w.frames, raw)
	return nil
}

func repairPeer(height uint64) (*peerConn, *repairFrames) {
	w := &repairFrames{}
	pc := &peerConn{session: &peerSession{}, writer: w}
	pc.initPeerRoundState(height)
	return pc, w
}

func repairPayload(t *testing.T, typ byte, value any) []byte {
	t.Helper()
	raw, err := encodeWireFrame(typ, value)
	if err != nil {
		t.Fatal(err)
	}
	return raw[5:]
}

func repairDecode(t *testing.T, raw []byte, typ byte, value any) {
	t.Helper()
	if raw[4] != typ {
		t.Fatalf("message type = %x, want %x", raw[4], typ)
	}
	if err := gob.NewDecoder(bytes.NewReader(raw[5:])).Decode(value); err != nil {
		t.Fatal(err)
	}
}

func TestV11_20_ReplyBounds(t *testing.T) {
	f := newVoteArchiveTestFixture(t, "reply-bounds")
	pc, w := repairPeer(1)
	now := time.Unix(123, 0)
	key := VoteSetMaj23Msg{Height: 1, VoteType: ledger.VoteTypePrevote}
	for i := range 16 {
		key.Round = uint32(i)
		if f.pn.handleVoteRepair(pc, MsgVoteSetMaj23, repairPayload(t, MsgVoteSetMaj23, key), now) {
			t.Fatal("burst rejected")
		}
	}
	bits := VoteSetBitsMsg{Height: 1, VoteType: key.VoteType, BitCount: 4, BitArray: []byte{0}}
	payload := repairPayload(t, MsgVoteSetBits, bits)
	if !f.pn.handleVoteRepair(pc, MsgVoteSetBits, payload, now.Add(249*time.Millisecond)) ||
		f.pn.handleVoteRepair(pc, MsgVoteSetBits, payload, now.Add(250*time.Millisecond)) {
		t.Fatal("both directions must share the 16-token burst and 4/s refill")
	}
	if len(w.frames) != 16 {
		t.Fatalf("frames = %d", len(w.frames))
	}
	pc, w = repairPeer(1)
	for _, h := range []uint64{0, 3, ^uint64(0)} {
		key.Height = h
		if f.pn.handleVoteRepair(pc, MsgVoteSetMaj23, repairPayload(t, MsgVoteSetMaj23, key), now) {
			t.Fatal("out-of-window height penalized")
		}
	}
	if len(w.frames) != 0 || pc.repair.entries != nil {
		t.Fatal("out-of-window query retained state or got a reply")
	}
	key.Height = 2
	if f.pn.handleVoteRepair(pc, MsgVoteSetMaj23, repairPayload(t, MsgVoteSetMaj23, key), now) || len(w.frames) != 1 {
		t.Fatal("next-height committee unavailable")
	}
	pc, w = repairPeer(1)
	key.Height, key.Round = 1, ledger.MaxBFTRound+1
	if !f.pn.handleVoteRepair(pc, MsgVoteSetMaj23, repairPayload(t, MsgVoteSetMaj23, key), now) {
		t.Fatal("excessive round not penalized")
	}
	key.Round = ledger.MaxBFTRound
	if f.pn.handleVoteRepair(pc, MsgVoteSetMaj23, repairPayload(t, MsgVoteSetMaj23, key), now) || len(w.frames) != 1 {
		t.Fatal("maximum round rejected")
	}
	for i := range MaxVoteSetDedupPerPeer - 1 {
		key.Round = uint32(i)
		if !pc.claimRepair(1, key, repliedMaj23) {
			t.Fatalf("cap reached before entry %d", i)
		}
	}
	key.Round = MaxVoteSetDedupPerPeer - 1
	if f.pn.handleVoteRepair(pc, MsgVoteSetMaj23, repairPayload(t, MsgVoteSetMaj23, key), now) || len(w.frames) != 1 || len(pc.repair.entries) != MaxVoteSetDedupPerPeer {
		t.Fatal("extra tuple accepted at cap")
	}
	if !pc.claimRepair(2, key, repliedMaj23) || len(pc.repair.entries) != 1 || pc.claimRepair(1, key, repliedBits) {
		t.Fatal("height rollover failed or stale request reopened the old window")
	}
}

func TestV11_20_MissingVotesOnly(t *testing.T) {
	f := newVoteArchiveTestFixture(t, "missing-votes")
	pc, w := repairPeer(1)
	now := time.Unix(123, 0)
	hash := ncrypto.Hash{1}
	for i := range 3 {
		f.deliverVote(f.signVote(i, 1, 0, ledger.VoteTypePrevote, hash))
	}
	f.deliverVote(f.signVote(3, 1, 0, ledger.VoteTypePrevote, ncrypto.Hash{2}))
	key := VoteSetMaj23Msg{Height: 1, VoteType: ledger.VoteTypePrevote, BlockHash: hash}
	for range 2 {
		if f.pn.handleVoteRepair(pc, MsgVoteSetMaj23, repairPayload(t, MsgVoteSetMaj23, key), now) {
			t.Fatal("valid majority penalized")
		}
	}
	if len(w.frames) != 1 {
		t.Fatalf("majority responses = %d", len(w.frames))
	}
	var bits VoteSetBitsMsg
	repairDecode(t, w.frames[0], MsgVoteSetBits, &bits)
	var want byte
	for i, v := range f.vs.Validators {
		if v.Address != f.kps[3].Address {
			want |= 1 << i
		}
	}
	if bits.BitCount != 4 || !bytes.Equal(bits.BitArray, []byte{want}) {
		t.Fatalf("bitmap = %x, want %x", bits.BitArray, want)
	}
	for _, bad := range []VoteSetBitsMsg{
		{Height: 1, VoteType: key.VoteType, BlockHash: hash, BitCount: 3, BitArray: []byte{0}},
		{Height: 1, VoteType: key.VoteType, BlockHash: hash, BitCount: 4, BitArray: []byte{0, 0}},
	} {
		if !f.pn.handleVoteRepair(pc, MsgVoteSetBits, repairPayload(t, MsgVoteSetBits, bad), now) {
			t.Fatal("malformed bitmap not penalized")
		}
	}
	missing := f.signVote(1, 1, 0, key.VoteType, hash)
	pc.tryClaimVoteSend(missing)
	for i, v := range f.vs.Validators {
		if v.Address == missing.Vote.ValidatorAddr {
			bits.BitArray[0] &^= 1 << i
		}
	}
	for range 2 {
		if f.pn.handleVoteRepair(pc, MsgVoteSetBits, repairPayload(t, MsgVoteSetBits, bits), now) {
			t.Fatal("valid bitmap penalized")
		}
	}
	if len(w.frames) != 2 {
		t.Fatalf("want exactly one missing vote, got %d", len(w.frames)-1)
	}
	var vote BFTVoteMsg
	repairDecode(t, w.frames[1], MsgPrevote, &vote)
	if vote.Vote.ValidatorAddr != missing.Vote.ValidatorAddr || vote.BlockHash != hash {
		t.Fatal("wrong vote repaired")
	}
}

func TestV11_20_RoundAndLastCommit(t *testing.T) {
	f := newVoteArchiveTestFixture(t, "round-filter")
	pc, w := repairPeer(1)
	for _, r := range []uint32{0, 1, 2, 3} {
		f.deliverVote(f.signVote(0, 1, r, ledger.VoteTypePrevote, ncrypto.Hash{1}))
	}
	f.deliverVote(f.signVote(1, 1, 3, ledger.VoteTypePrevote, ncrypto.Hash{1}))
	pc.updatePeerRoundState(NewRoundStepMsg{Height: 1, Round: 1})
	f.pn.gossipActiveVotesToPeer(pc, 1)
	if len(w.frames) != 3 {
		t.Fatalf("want one matching vote and two skip votes, got %d", len(w.frames))
	}
	for i, round := range []uint32{1, 3, 3} {
		var vote BFTVoteMsg
		repairDecode(t, w.frames[i], MsgPrevote, &vote)
		if vote.Round != round {
			t.Fatalf("vote %d round = %d, want %d", i, vote.Round, round)
		}
	}
	f.pn.gossipActiveVotesToPeer(pc, 1)
	if len(w.frames) != 3 {
		t.Fatal("known votes sent twice")
	}
	blk, qc := f.buildNextBlockWith3Of4QC(3)
	if _, err := f.pn.commitWithQC(blk, qc); err != nil {
		t.Fatal(err)
	}
	pc, w = repairPeer(1)
	f.pn.gossipActiveVotesToPeer(pc, 1)
	if len(w.frames) != len(qc.Votes) {
		t.Fatalf("LastCommit votes = %d, want %d", len(w.frames), len(qc.Votes))
	}
	for _, raw := range w.frames {
		var vote BFTVoteMsg
		repairDecode(t, raw, MsgPrecommit, &vote)
		if vote.Round != qc.Round || vote.BlockHash != qc.BlockHash {
			t.Fatal("leaked a non-commit vote")
		}
	}
	step := f.pn.roundStepForV11(NewRoundStepMsg{Height: 2, Round: 1})
	if step.LastCommitRound != 3 || f.pn.handleNewRoundStep(pc, repairPayload(t, MsgNewRoundStep, step)) {
		t.Fatal("missing or rejected LastCommitRound")
	}
	stale := roundStepV11{Height: 1, LastCommitRound: -1}
	f.pn.handleNewRoundStep(pc, repairPayload(t, MsgNewRoundStep, stale))
	if pc.prsHeight != 2 || pc.prsLastCommitRound != 3 || pc.tryClaimLastCommitVoteSend(1, 0, 4) {
		t.Fatal("peer state regressed or sent a previous-height vote to a current peer")
	}
}

func TestV11_20_AuthenticatedRepair(t *testing.T) {
	f := newVoteArchiveTestFixture(t, "authenticated-repair")
	otherFixture := newVoteArchiveTestFixture(t, "authenticated-repair")
	other := otherFixture.pn
	if otherFixture.genHash != f.genHash {
		t.Fatal("fixture genesis mismatch")
	}
	other.VoteGossipInterval = time.Hour
	f.pn.VoteGossipInterval = time.Hour
	other.DisableAutoTimers = true
	other.DisablePBTSClock = true
	enable19(t, f.pn)
	enable19(t, other)
	start19(t, f.pn)
	start19(t, other)
	if err := f.pn.Connect(other.Addr()); err != nil {
		t.Fatal(err)
	}
	wait19(t, "authenticated peers", func() bool { return f.pn.PeerCount() == 1 && other.PeerCount() == 1 })
	hash := ncrypto.Hash{9}
	key := VoteSetMaj23Msg{Height: 1, Round: 0, VoteType: ledger.VoteTypePrevote, BlockHash: hash}
	// Populate the verified vote logs without immediately broadcasting the
	// third vote. Only the majority/bitmap exchange can now repair the gap.
	hr := hrKey{Height: 1}
	for i, node := range []*PeerNode{f.pn, other} {
		node.bftMu.Lock()
		if err := node.resetHeightLocked(1); err != nil {
			node.bftMu.Unlock()
			t.Fatal(err)
		}
		node.bft.prevotes[hr] = make(map[ncrypto.Address]BFTVoteMsg)
		for j := range 3 - i {
			vote := f.signVote(j, 1, 0, key.VoteType, hash)
			node.bft.prevotes[hr][vote.Vote.ValidatorAddr] = vote
		}
		node.bftMu.Unlock()
	}
	pc := f.pn.connectedPeers(nil)[0]
	pc.tryClaimVoteSend(f.signVote(2, 1, 0, key.VoteType, hash))
	f.pn.announceVoteMajority(key)
	wait19(t, "missing signed vote", func() bool {
		other.bftMu.Lock()
		defer other.bftMu.Unlock()
		return len(other.bft.prevotes[hr]) == 3
	})
	pc.voteMu.Lock()
	flags := pc.repair.entries[key]
	_, announced := pc.repair.announced[key]
	pc.voteMu.Unlock()
	if flags&repliedBits == 0 || !announced {
		t.Fatal("missing authenticated majority/bitmap exchange")
	}
}

func TestV11_20_BitmapAcrossBytes(t *testing.T) {
	f := newVoteArchiveTestFixture(t, "bitmap-boundary")
	vs := &ledger.ValidatorSet{Validators: make([]ledger.Validator, 10)}
	key := VoteSetMaj23Msg{Height: 1, VoteType: ledger.VoteTypeCommit, BlockHash: ncrypto.Hash{42}}
	hr := hrKey{Height: 1}
	f.pn.bft.precommits[hr] = make(map[ncrypto.Address]BFTVoteMsg)
	for i := range vs.Validators {
		addr := ncrypto.Address{byte(i)}
		vs.Validators[i].Address = addr
		if i == 0 || i == 7 || i == 8 {
			f.pn.bft.precommits[hr][addr] = BFTVoteMsg{Height: 1, VoteType: key.VoteType, BlockHash: key.BlockHash}
		}
	}
	bits, votes := f.pn.repairVotes(key, vs)
	if !bytes.Equal(bits, []byte{0x81, 0x01}) || len(votes) != 3 {
		t.Fatalf("bitmap = %x, votes = %d", bits, len(votes))
	}
}

func TestV11_20_ImmediateAndPeriodicSelection(t *testing.T) {
	f := newVoteArchiveTestFixture(t, "selection")
	enable19(t, f.pn)
	pc, w := repairPeer(1)
	pc.helloSeen = true
	pc.updatePeerRoundState(NewRoundStepMsg{Height: 1, Round: 1})
	f.pn.peers[pc] = struct{}{}
	behind, old := repairPeer(2)
	behind.helloSeen = true
	f.pn.peers[behind] = struct{}{}
	hash := ncrypto.Hash{4}
	for _, round := range []uint32{0, 1, 2} {
		f.deliverVote(f.signVote(0, 1, round, ledger.VoteTypePrevote, hash))
	}
	countVotes := func(frames [][]byte) int {
		count := 0
		for _, frame := range frames {
			if frame[4] == MsgPrevote || frame[4] == MsgPrecommit {
				count++
			}
		}
		return count
	}
	if countVotes(w.frames) != 1 || countVotes(old.frames) != 0 {
		t.Fatalf("immediate delivery: same height %d, other height %d", countVotes(w.frames), countVotes(old.frames))
	}
	f.deliverVote(f.signVote(1, 1, 2, ledger.VoteTypePrevote, hash))
	if countVotes(w.frames) != 3 {
		t.Fatalf("skip threshold sent %d votes, want 3", countVotes(w.frames))
	}
	pc.unclaimVoteSend(f.signVote(0, 1, 1, ledger.VoteTypePrevote, hash))
	f.pn.GossipCurrentBFTVotes()
	var rounds []uint32
	for _, raw := range w.frames {
		if raw[4] == MsgPrevote {
			var vote BFTVoteMsg
			repairDecode(t, raw, MsgPrevote, &vote)
			rounds = append(rounds, vote.Round)
		}
	}
	if len(rounds) != 4 || rounds[0] != 1 || rounds[1] != 2 || rounds[2] != 2 || rounds[3] != 1 {
		t.Fatalf("gossip rounds = %v", rounds)
	}
	if len(behind.knownVotes) != 0 {
		t.Fatal("marked a different-height peer as having a vote")
	}
	for _, i := range []int{1, 2, 3} {
		f.deliverVote(f.signVote(i, 1, 1, ledger.VoteTypePrevote, hash))
	}
	var claims int
	for _, raw := range w.frames {
		if raw[4] == MsgVoteSetMaj23 {
			claims++
			var key VoteSetMaj23Msg
			repairDecode(t, raw, MsgVoteSetMaj23, &key)
			if key.Height != 1 || key.Round != 1 || key.VoteType != ledger.VoteTypePrevote || key.BlockHash != hash {
				t.Fatal("wrong majority tuple")
			}
		}
	}
	if claims != 1 {
		t.Fatalf("majority announcements = %d", claims)
	}
}

func TestV11_20_OutgoingRepairPacing(t *testing.T) {
	w := newAsyncPeerWriter(nil, 0, 0, 18, 1024, 0, 0)
	defer w.closeSend()
	now := time.Unix(123, 0)
	for i := range 17 {
		typ := MsgVoteSetMaj23
		if i%2 != 0 {
			typ = MsgVoteSetBits
		}
		if err := w.enqueue(byte(typ), []byte{byte(i)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.enqueue(MsgPrecommit, []byte{99}, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.enqueue(MsgVoteSetBits, []byte{0}, nil); err != ErrSendQueueFull {
		t.Fatalf("repair bypassed the shared count cap: %v", err)
	}
	if w.queuedBytes() != 18 {
		t.Fatal("repairs missing from queue accounting")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if vote, ok := w.highQ.pop(); !ok || vote.raw[0] != 99 {
		t.Fatal("repair traffic delayed the precommit")
	}
	for i := range 16 {
		if frame, ok := w.popRepairLocked(now); !ok || frame.raw[0] != byte(i) {
			t.Fatalf("outbound repair burst stopped at %d", i)
		}
	}
	if _, ok := w.popRepairLocked(now); ok || w.repairQ.len() != 1 || w.repairWake == nil {
		t.Fatal("excess repair must wait for a token without being lost")
	}
	// Simulate the wakeup under the writer lock, without sleeping.
	w.repairWake.Stop()
	w.repairWake = nil
	if frame, ok := w.popRepairLocked(now.Add(repairInterval)); !ok || frame.raw[0] != 16 {
		t.Fatal("deferred repair did not resume at the next token")
	}
}
