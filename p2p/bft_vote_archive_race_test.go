package p2p

import (
	"bytes"
	"encoding/gob"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type voteArchiveTestFixture struct {
	t       *testing.T
	kps     []*ncrypto.KeyPair
	vs      *ledger.ValidatorSet
	ch      *ledger.Chain
	pn      *PeerNode
	genHash ncrypto.Hash
	nextTS  int64
}

func newVoteArchiveTestFixture(t *testing.T, tag string) *voteArchiveTestFixture {
	t.Helper()
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	alloc := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, tag+"-val-"+string(rune('0'+i)))
		vals[i] = ledger.Validator{
			Address:     kps[i].Address,
			PubKey:      kps[i].PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE,
		}
		alloc[kps[i].Address] = 100_000_000_000
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ledger.NewChainWithCommittee(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy().WithPhaseDurations(protocol.TestnetPhaseDurations()),
		kps[0],
		alloc,
		testfixtures.NewBigramBrain(),
		vs,
	)
	if err != nil {
		t.Fatal(err)
	}
	pn := NewPeerNode(tag+"-node", ch)
	pn.DisableAutoTimers = true
	pn.DisablePBTSClock = true
	return &voteArchiveTestFixture{
		t:       t,
		kps:     kps,
		vs:      vs,
		ch:      ch,
		pn:      pn,
		genHash: ch.GenesisHash(),
		nextTS:  ch.Tip().Header.TimestampUnix + 10,
	}
}

func (f *voteArchiveTestFixture) encodeVote(vm BFTVoteMsg) []byte {
	f.t.Helper()
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(vm); err != nil {
		f.t.Fatal(err)
	}
	return buf.Bytes()
}

func (f *voteArchiveTestFixture) signVote(valIdx int, h uint64, round uint32, vt ledger.VoteType, bh ncrypto.Hash) BFTVoteMsg {
	f.t.Helper()
	cv, err := ledger.SignBFTVote(f.kps[valIdx], f.genHash, h, round, vt, bh)
	if err != nil {
		f.t.Fatal(err)
	}
	return BFTVoteMsg{
		Height:    h,
		Round:     round,
		VoteType:  vt,
		BlockHash: bh,
		Vote:      cv,
	}
}

func (f *voteArchiveTestFixture) deliverVote(vm BFTVoteMsg) {
	f.t.Helper()
	msgType := byte(MsgPrecommit)
	if vm.VoteType == ledger.VoteTypePrevote {
		msgType = MsgPrevote
	}
	f.pn.handleBFTVote(nil, msgType, f.encodeVote(vm))
}

// buildNextBlockWith3Of4QC builds a valid candidate block for height curH+1 at
// round 0 and attaches a QC signed ONLY by kps[0..2] (omitting kps[3]).
func (f *voteArchiveTestFixture) buildNextBlockWith3Of4QC(round uint32) (*ledger.Block, *ledger.QuorumCertificate) {
	f.t.Helper()
	nextH := f.ch.Height() + 1
	ts := f.nextTS
	f.nextTS += 10
	prop, err := f.ch.Validators().ProposerForRound(nextH, round, f.ch.TipHash())
	if err != nil {
		f.t.Fatal(err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range f.kps {
		if kp.Address == prop.Address {
			propKP = kp
			break
		}
	}
	if propKP == nil {
		f.t.Fatalf("missing proposer key %s", prop.Address.Short())
	}
	blk, err := f.ch.BuildCandidateBlockForRound(propKP, round, ts)
	if err != nil {
		f.t.Fatal(err)
	}
	qcVotes := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(f.kps[i], f.genHash, nextH, round, ledger.VoteTypeCommit, blk.Hash())
		if err != nil {
			f.t.Fatal(err)
		}
		qcVotes = append(qcVotes, cv)
	}
	qc := &ledger.QuorumCertificate{
		Height:    nextH,
		Round:     round,
		BlockHash: blk.Hash(),
		Votes:     qcVotes,
	}
	return blk, qc
}

func hasValidatorVote(votes []BFTVoteMsg, addr ncrypto.Address, wantHash ncrypto.Hash) bool {
	for _, vm := range votes {
		if vm.Vote.ValidatorAddr == addr && vm.BlockHash == wantHash {
			return true
		}
	}
	return false
}

// TestBFTVoteArchiveRace_DeterministicScenarios deterministically reproduces
// all vote-archiving race scenarios across BOTH commit paths (synced block
// apply and local commitWithQC):
//  1. Pre-commit vote + GossipCurrentBFTVotes() advancing resetHeightLocked(h+1)
//     before onBFTHeightCommitted(blk) runs (guards pendingArchive retention).
//  2. ApplyBlock + late vote arriving into lastCommitSeen* before
//     onBFTHeightCommitted(blk) runs (guards merge instead of overwrite).
//  3. Both orders with a conflicting vote for another block, followed by a
//     commit vote for blk (plus direct merge-time conflict): equivocation MUST
//     be detected and submitted (DetectedEquivocations() == 1).
//  4. Strict round <= commitRound filtering, cross-height isolation, and
//     release of retained pendingArchive tables after consecutive commits.
func TestBFTVoteArchiveRace_DeterministicScenarios(t *testing.T) {
	t.Run("HigherRoundArrivesDuringPendingArchive", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "pending-higher-round")
		blk, qc := f.buildNextBlockWith3Of4QC(1)
		blk.QC = qc
		f.deliverVote(f.signVote(0, 1, 0, ledger.VoteTypePrevote, blk.Hash()))

		// Switch heights after verification, before the vote is inserted.
		// Validator 3 is absent from the QC, so only the pending archive can
		// supply its round-1 precommit to LastCommit.
		f.pn.onVoteVerifiedForTest = func(vm BFTVoteMsg) {
			if err := f.ch.ApplyBlock(blk); err != nil {
				t.Fatal(err)
			}
			f.pn.GossipCurrentBFTVotes()
			f.pn.bftMu.Lock()
			defer f.pn.bftMu.Unlock()
			b := &f.pn.bft
			if b.height != 2 || b.pendingArchiveHeight != 1 || b.lastCommitHeight != 0 || b.pendingArchiveMaxRoundSeen >= vm.Round {
				t.Fatalf("wrong archive gap: active=%d pending=%d last=%d maxRound=%d", b.height, b.pendingArchiveHeight, b.lastCommitHeight, b.pendingArchiveMaxRoundSeen)
			}
		}
		f.deliverVote(f.signVote(3, 1, 1, ledger.VoteTypeCommit, blk.Hash()))
		f.pn.bftMu.Lock()
		maxRound := f.pn.bft.pendingArchiveMaxRoundSeen
		f.pn.bftMu.Unlock()
		if maxRound != 1 {
			t.Errorf("pending archive max round=%d, want 1", maxRound)
		}
		f.pn.onBFTHeightCommitted(blk)
		for _, vote := range f.pn.LastCommitPrecommits(1) {
			if vote.Round == 1 && vote.Vote.ValidatorAddr == f.kps[3].Address && vote.BlockHash == blk.Hash() {
				return
			}
		}
		t.Fatal("missing round-1 precommit from validator 3 in LastCommit")
	})

	t.Run("1_PreCommitVotePreservedWhenGossipResetsHeightBeforeArchive_DirectApply", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "race-s1-direct")
		blk1, qc1 := f.buildNextBlockWith3Of4QC(0)
		blk1WithQC := blk1.Clone()
		blk1WithQC.QC = qc1

		// Pre-commit: validator 3 precommits blk1 at height 1 round 0.
		v3 := f.signVote(3, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
		f.deliverVote(v3)

		// Commit blk1 to chain, then GossipCurrentBFTVotes() runs resetHeightLocked(2)
		// BEFORE onBFTHeightCommitted(blk1) archives height 1.
		if err := f.ch.ApplyBlock(blk1WithQC); err != nil {
			t.Fatal(err)
		}
		f.pn.GossipCurrentBFTVotes()

		// Confirm height already transitioned to 2 and pendingArchive retained height 1.
		f.pn.bftMu.Lock()
		gotH := f.pn.bft.height
		gotPA := f.pn.bft.pendingArchiveHeight
		f.pn.bftMu.Unlock()
		if gotH != 2 || gotPA != 1 {
			t.Fatalf("expected height=2 pendingArchiveHeight=1 before archive, got height=%d pendingArchive=%d", gotH, gotPA)
		}

		f.pn.onBFTHeightCommitted(blk1WithQC)

		lc := f.pn.LastCommitPrecommits(1)
		if !hasValidatorVote(lc, f.kps[3].Address, blk1.Hash()) {
			t.Fatalf("validator 3 precommit LOST from LastCommitPrecommits(1) after resetHeightLocked(2) race (got %d votes)", len(lc))
		}
		if got := f.pn.ObservedCommitSignedHeights()[f.kps[3].Address]; got != 1 {
			t.Fatalf("validator 3 ObservedCommitSignedHeights=%d, want 1", got)
		}
		// Pending archive must be released immediately after consumption.
		f.pn.bftMu.Lock()
		paH := f.pn.bft.pendingArchiveHeight
		paPV := f.pn.bft.pendingArchivePrevotes
		paPC := f.pn.bft.pendingArchivePrecommits
		f.pn.bftMu.Unlock()
		if paH != 0 || paPV != nil || paPC != nil {
			t.Fatalf("pendingArchive not released after archive: h=%d pv=%v pc=%v", paH, paPV != nil, paPC != nil)
		}
	})

	t.Run("1b_PreCommitVotePreservedWhenGossipResetsHeight_CommitWithQCPath", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "race-s1-commitqc")
		blk1, qc1 := f.buildNextBlockWith3Of4QC(0)

		v3 := f.signVote(3, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
		f.deliverVote(v3)

		// Inject GossipCurrentBFTVotes() in the exact production race window
		// between chainMu.Unlock() and onBFTHeightCommitted() inside commitWithQC.
		gapHit := false
		f.pn.OnBlockApplied = func(b *ledger.Block) {
			gapHit = true
			f.pn.GossipCurrentBFTVotes()
		}
		if _, err := f.pn.commitWithQC(blk1, qc1); err != nil {
			t.Fatalf("commitWithQC: %v", err)
		}
		if !gapHit {
			t.Fatal("OnBlockApplied gap hook was not invoked")
		}
		lc := f.pn.LastCommitPrecommits(1)
		if !hasValidatorVote(lc, f.kps[3].Address, blk1.Hash()) {
			t.Fatalf("commitWithQC path: validator 3 precommit LOST from LastCommitPrecommits(1) (got %d votes)", len(lc))
		}
		if got := f.pn.ObservedCommitSignedHeights()[f.kps[3].Address]; got != 1 {
			t.Fatalf("commitWithQC path: validator 3 ObservedCommitSignedHeights=%d, want 1", got)
		}
	})

	t.Run("1c_PreCommitVotePreservedWhenGossipResetsHeight_SyncedBlockPath", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "race-s1-sync")
		sender := newVoteArchiveTestFixture(t, "race-s1-sync")
		blk1, qc1 := sender.buildNextBlockWith3Of4QC(0)
		blk1WithQC := blk1.Clone()
		blk1WithQC.QC = qc1
		if err := sender.ch.ApplyBlock(blk1WithQC); err != nil {
			t.Fatal(err)
		}

		if err := f.pn.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer f.pn.Close()
		if err := sender.pn.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer sender.pn.Close()

		// Deliver validator 3's height-1 precommit to receiver BEFORE synced block arrives.
		v3 := f.signVote(3, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
		f.deliverVote(v3)

		gapHit := make(chan struct{}, 1)
		f.pn.OnBlockApplied = func(b *ledger.Block) {
			f.pn.GossipCurrentBFTVotes()
			select {
			case gapHit <- struct{}{}:
			default:
			}
		}

		if err := f.pn.Connect(sender.pn.Addr()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-gapHit:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for synced block OnBlockApplied")
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if hasValidatorVote(f.pn.LastCommitPrecommits(1), f.kps[3].Address, blk1.Hash()) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !hasValidatorVote(f.pn.LastCommitPrecommits(1), f.kps[3].Address, blk1.Hash()) {
			t.Fatalf("synced block path: validator 3 precommit LOST from LastCommitPrecommits(1)")
		}
		if got := f.pn.ObservedCommitSignedHeights()[f.kps[3].Address]; got != 1 {
			t.Fatalf("synced block path: validator 3 ObservedCommitSignedHeights=%d, want 1", got)
		}
	})

	t.Run("2_LateVoteInGapMergedNotOverwritten_DirectAndCommitWithQC", func(t *testing.T) {
		for _, mode := range []string{"direct_apply", "commit_with_qc"} {
			t.Run(mode, func(t *testing.T) {
				f := newVoteArchiveTestFixture(t, "race-s2-"+mode)
				blk1, qc1 := f.buildNextBlockWith3Of4QC(0)
				blk1WithQC := blk1.Clone()
				blk1WithQC.QC = qc1
				v3 := f.signVote(3, 1, 0, ledger.VoteTypeCommit, blk1.Hash())

				if mode == "direct_apply" {
					if err := f.ch.ApplyBlock(blk1WithQC); err != nil {
						t.Fatal(err)
					}
					// Late vote arrives AFTER ApplyBlock, BEFORE onBFTHeightCommitted.
					f.deliverVote(v3)
					f.pn.onBFTHeightCommitted(blk1WithQC)
				} else {
					f.pn.OnBlockApplied = func(b *ledger.Block) {
						f.deliverVote(v3)
					}
					if _, err := f.pn.commitWithQC(blk1, qc1); err != nil {
						t.Fatalf("commitWithQC: %v", err)
					}
				}

				lc := f.pn.LastCommitPrecommits(1)
				if !hasValidatorVote(lc, f.kps[3].Address, blk1.Hash()) {
					t.Fatalf("%s: late vote in gap overwritten by onBFTHeightCommitted (got %d votes)", mode, len(lc))
				}
				if len(lc) != 4 {
					t.Fatalf("%s: expected all 4 LastCommitPrecommits(1), got %d", mode, len(lc))
				}
				if got := f.pn.ObservedCommitSignedHeights()[f.kps[3].Address]; got != 1 {
					t.Fatalf("%s: validator 3 ObservedCommitSignedHeights=%d, want 1", mode, got)
				}
			})
		}
	})

	t.Run("3_EquivocationDetectedAcrossRaceWindow", func(t *testing.T) {
		otherHash := ncrypto.DomainHash("race-s3-other", []byte("evil-block"))

		// 3A: Pre-commit conflicting vote -> ApplyBlock -> GossipCurrentBFTVotes() ->
		//     onBFTHeightCommitted(blk1) -> post-archive commit vote for blk1.
		t.Run("Order1_PreCommitConflictThenGossipResetThenArchiveThenCommitVote", func(t *testing.T) {
			for _, vt := range []ledger.VoteType{ledger.VoteTypeCommit, ledger.VoteTypePrevote} {
				f := newVoteArchiveTestFixture(t, "race-s3a")
				blk1, qc1 := f.buildNextBlockWith3Of4QC(0)
				blk1WithQC := blk1.Clone()
				blk1WithQC.QC = qc1

				f.deliverVote(f.signVote(3, 1, 0, vt, otherHash))
				if err := f.ch.ApplyBlock(blk1WithQC); err != nil {
					t.Fatal(err)
				}
				f.pn.GossipCurrentBFTVotes()
				f.pn.onBFTHeightCommitted(blk1WithQC)

				// Now deliver conflicting vote for blk1 at same height/round/type.
				f.deliverVote(f.signVote(3, 1, 0, vt, blk1.Hash()))
				if got := f.pn.DetectedEquivocations(); got != 1 {
					t.Fatalf("vt=%v: DetectedEquivocations()=%d, want 1", vt, got)
				}
				if evCnt := f.ch.EvidencePoolCount(); evCnt != 1 {
					t.Fatalf("vt=%v: expected 1 equivocation evidence in chain pool, got %d", vt, evCnt)
				}
			}
		})

		// 3B: ApplyBlock -> conflicting vote in gap -> onBFTHeightCommitted(blk1) ->
		//     post-archive commit vote for blk1.
		t.Run("Order2_GapConflictThenArchiveThenCommitVote", func(t *testing.T) {
			for _, vt := range []ledger.VoteType{ledger.VoteTypeCommit, ledger.VoteTypePrevote} {
				f := newVoteArchiveTestFixture(t, "race-s3b")
				blk1, qc1 := f.buildNextBlockWith3Of4QC(0)
				blk1WithQC := blk1.Clone()
				blk1WithQC.QC = qc1

				if err := f.ch.ApplyBlock(blk1WithQC); err != nil {
					t.Fatal(err)
				}
				f.deliverVote(f.signVote(3, 1, 0, vt, otherHash))
				f.pn.onBFTHeightCommitted(blk1WithQC)

				f.deliverVote(f.signVote(3, 1, 0, vt, blk1.Hash()))
				if got := f.pn.DetectedEquivocations(); got != 1 {
					t.Fatalf("vt=%v: DetectedEquivocations()=%d, want 1", vt, got)
				}
				if evCnt := f.ch.EvidencePoolCount(); evCnt != 1 {
					t.Fatalf("vt=%v: expected 1 equivocation evidence in chain pool, got %d", vt, evCnt)
				}
			}
		})

		// 3C: Direct merge-time conflict inside onBFTHeightCommitted:
		//     pre-commit vote for otherHash -> ApplyBlock -> gap vote for blk1 ->
		//     GossipCurrentBFTVotes() -> onBFTHeightCommitted(blk1) merges BOTH and
		//     MUST immediately detect and submit equivocation evidence!
		t.Run("Order3_ConflictDetectedDuringArchiveMergeItself", func(t *testing.T) {
			for _, vt := range []ledger.VoteType{ledger.VoteTypeCommit, ledger.VoteTypePrevote} {
				f := newVoteArchiveTestFixture(t, "race-s3c")
				blk1, qc1 := f.buildNextBlockWith3Of4QC(0)
				blk1WithQC := blk1.Clone()
				blk1WithQC.QC = qc1

				f.deliverVote(f.signVote(3, 1, 0, vt, otherHash))
				if err := f.ch.ApplyBlock(blk1WithQC); err != nil {
					t.Fatal(err)
				}
				// Vote for blk1 arrives into lastCommitSeen* during gap, then Gossip resets height to 2!
				f.deliverVote(f.signVote(3, 1, 0, vt, blk1.Hash()))
				f.pn.GossipCurrentBFTVotes()
				if got := f.pn.DetectedEquivocations(); got != 0 {
					t.Fatalf("vt=%v: expected 0 equivocations before merge, got %d", vt, got)
				}

				f.pn.onBFTHeightCommitted(blk1WithQC)
				if got := f.pn.DetectedEquivocations(); got != 1 {
					t.Fatalf("vt=%v: archive merge failed to detect equivocation: got %d, want 1", vt, got)
				}
				if evCnt := f.ch.EvidencePoolCount(); evCnt != 1 {
					t.Fatalf("vt=%v: expected 1 equivocation evidence submitted during merge, got %d", vt, evCnt)
				}
			}
		})
	})

	t.Run("4_RoundFilterHeightIsolationAndPendingReleaseAcrossHeights", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "race-s4-isolation")
		blk1, qc1 := f.buildNextBlockWith3Of4QC(0)
		blk1WithQC := blk1.Clone()
		blk1WithQC.QC = qc1

		// Deliver a height-1 round-1 precommit (> commitRound=0) AND a round-0
		// precommit for another hash; neither may enter LastCommitPrecommits(1),
		// and round-1 must not enter lastCommitSeenPrecommits.
		otherHash := ncrypto.DomainHash("race-s4-other", []byte("other"))
		f.deliverVote(f.signVote(3, 1, 1, ledger.VoteTypeCommit, blk1.Hash()))
		f.deliverVote(f.signVote(3, 1, 0, ledger.VoteTypeCommit, otherHash))

		if err := f.ch.ApplyBlock(blk1WithQC); err != nil {
			t.Fatal(err)
		}
		f.pn.GossipCurrentBFTVotes()
		f.pn.onBFTHeightCommitted(blk1WithQC)

		lc1 := f.pn.LastCommitPrecommits(1)
		if hasValidatorVote(lc1, f.kps[3].Address, blk1.Hash()) || hasValidatorVote(lc1, f.kps[3].Address, otherHash) {
			t.Fatalf("higher-round or non-committed-block vote leaked into LastCommitPrecommits(1): %+v", lc1)
		}
		f.pn.bftMu.Lock()
		if len(f.pn.bft.lastCommitSeenPrecommits[hrKey{Height: 1, Round: 1}]) != 0 {
			f.pn.bftMu.Unlock()
			t.Fatal("round > commitRound precommit must not be archived into lastCommitSeenPrecommits")
		}
		f.pn.bftMu.Unlock()

		// Advance through heights 2, 3, 4 (including an unarchived reset at height 2
		// followed by height 3 & 4 commits) and verify:
		//  - height-1 votes NEVER leak into height-2/3/4 archives;
		//  - at most 1 height is ever retained in pendingArchive;
		//  - after committing height 4, pendingArchive is completely released.
		for h := uint64(2); h <= 4; h++ {
			blk, qc := f.buildNextBlockWith3Of4QC(0)
			blkWithQC := blk.Clone()
			blkWithQC.QC = qc
			if h == 3 {
				// Deliver validator 3 vote ONLY at height 3.
				f.deliverVote(f.signVote(3, 3, 0, ledger.VoteTypeCommit, blk.Hash()))
			}
			if err := f.ch.ApplyBlock(blkWithQC); err != nil {
				t.Fatalf("ApplyBlock(%d): %v", h, err)
			}
			f.pn.GossipCurrentBFTVotes()
			if h != 2 {
				// Intentionally skip archiving height 2 to verify advancing to
				// height 3/4 overwrites and frees height 2's pendingArchive.
				f.pn.onBFTHeightCommitted(blkWithQC)
			}
			if h == 3 {
				lc3 := f.pn.LastCommitPrecommits(3)
				if !hasValidatorVote(lc3, f.kps[3].Address, blk.Hash()) {
					t.Fatalf("height 3: validator 3 vote missing from LastCommitPrecommits(3)")
				}
				for _, vm := range lc3 {
					if vm.Height != 3 {
						t.Fatalf("foreign height %d vote leaked into LastCommitPrecommits(3)", vm.Height)
					}
				}
			}
			if h == 4 {
				lc4 := f.pn.LastCommitPrecommits(4)
				if hasValidatorVote(lc4, f.kps[3].Address, blk.Hash()) {
					t.Fatalf("height 3 vote leaked into height 4 LastCommitPrecommits(4)")
				}
				for _, vm := range lc4 {
					if vm.Height != 4 {
						t.Fatalf("foreign height %d vote leaked into LastCommitPrecommits(4)", vm.Height)
					}
				}
			}
		}

		f.pn.bftMu.Lock()
		paH := f.pn.bft.pendingArchiveHeight
		paPV := f.pn.bft.pendingArchivePrevotes
		paPC := f.pn.bft.pendingArchivePrecommits
		f.pn.bftMu.Unlock()
		if paH != 0 || paPV != nil || paPC != nil {
			t.Fatalf("pendingArchive not released after consecutive commits: h=%d pv=%v pc=%v", paH, paPV != nil, paPC != nil)
		}
	})
}

// TestBFTVoteArchiveRace_Round1AndInFlightVerifyGuards covers three additional
// deterministic guards for PR #120's vote-archiving logic:
//
//	a) Block commits at round 1, validator 3's round-1 precommit arrives
//	   beforehand, and OnBlockApplied triggers GossipCurrentBFTVotes():
//	   validator 3's round-1 precommit must remain in LastCommitPrecommits(1),
//	   and a subsequent round-1 conflicting precommit must yield
//	   DetectedEquivocations() == 1 (guards pendingArchiveMaxRoundSeen).
//	b) Block commits at round 1, validator 3's round-0 precommit for the SAME
//	   block hash must NOT enter LastCommitPrecommits(1) (guards vm.Round ==
//	   commitRound in mergeVoteLocked).
//	c) While a height-h vote is being verified in processBFTVote (between
//	   activeConsensusContext and p.bftMu.Lock), block h commits and height
//	   advances to h+1 before archiving: the vote must not be lost after
//	   archiving, and a conflicting vote must detect equivocation (guards the
//	   pendingArchiveHeight == vm.Height branch in processBFTVote).
func TestBFTVoteArchiveRace_Round1AndInFlightVerifyGuards(t *testing.T) {
	t.Run("a_CommitRound1RetainsPendingArchiveMaxRoundSeenAndDetectsEquivocation", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "guard-a-r1")
		blk1, qc1 := f.buildNextBlockWith3Of4QC(1)

		v3R1 := f.signVote(3, 1, 1, ledger.VoteTypeCommit, blk1.Hash())
		f.deliverVote(v3R1)

		gapHit := false
		f.pn.OnBlockApplied = func(b *ledger.Block) {
			gapHit = true
			f.pn.GossipCurrentBFTVotes()
		}
		if _, err := f.pn.commitWithQC(blk1, qc1); err != nil {
			t.Fatalf("commitWithQC(round=1): %v", err)
		}
		if !gapHit {
			t.Fatal("OnBlockApplied hook was not invoked")
		}

		lc := f.pn.LastCommitPrecommits(1)
		foundR1 := false
		for _, vm := range lc {
			if vm.Vote.ValidatorAddr == f.kps[3].Address && vm.BlockHash == blk1.Hash() && vm.Round == 1 {
				foundR1 = true
				break
			}
		}
		if !foundR1 {
			t.Fatalf("validator 3 round-1 precommit missing from LastCommitPrecommits(1) (got %d votes)", len(lc))
		}
		if got := f.pn.ObservedCommitSignedHeights()[f.kps[3].Address]; got != 1 {
			t.Fatalf("validator 3 ObservedCommitSignedHeights=%d, want 1", got)
		}

		otherHash := ncrypto.DomainHash("guard-a-r1-other", []byte("other"))
		f.deliverVote(f.signVote(3, 1, 1, ledger.VoteTypeCommit, otherHash))
		if got := f.pn.DetectedEquivocations(); got != 1 {
			t.Fatalf("round-1 conflicting precommit after pendingArchive commit: DetectedEquivocations=%d, want 1", got)
		}
		if got := f.ch.EvidencePoolCount(); got != 1 {
			t.Fatalf("round-1 conflicting precommit after pendingArchive commit: EvidencePoolCount=%d, want 1", got)
		}
	})

	t.Run("b_LowerRoundSameHashPrecommitExcludedFromLastCommit", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "guard-b-r0-vs-r1")
		blk1, qc1 := f.buildNextBlockWith3Of4QC(1)

		// Validator 3 precommits the EXACT same block hash, but at round 0 (< commitRound=1).
		v3R0 := f.signVote(3, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
		f.deliverVote(v3R0)

		if _, err := f.pn.commitWithQC(blk1, qc1); err != nil {
			t.Fatalf("commitWithQC(round=1): %v", err)
		}

		lc := f.pn.LastCommitPrecommits(1)
		if hasValidatorVote(lc, f.kps[3].Address, blk1.Hash()) {
			t.Fatalf("validator 3 round-0 precommit leaked into round-1 LastCommitPrecommits(1) (len=%d)", len(lc))
		}
		if len(lc) != 3 {
			t.Fatalf("expected exactly 3 QC commit-round precommits in LastCommitPrecommits(1), got %d", len(lc))
		}
		for _, vm := range lc {
			if vm.Round != 1 {
				t.Fatalf("unexpected non-commit-round vote (round=%d) in LastCommitPrecommits(1)", vm.Round)
			}
		}
	})

	t.Run("c1_InFlightVoteVerifiedDuringCommitAndHeightResetNotLost", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "guard-c1-inflight")
		blk1, qc1 := f.buildNextBlockWith3Of4QC(0)
		blk1WithQC := blk1.Clone()
		blk1WithQC.QC = qc1

		// Establish active height 1 before validator 3's vote enters processBFTVote.
		f.deliverVote(f.signVote(0, 1, 0, ledger.VoteTypeCommit, blk1.Hash()))

		v3 := f.signVote(3, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
		hookHit := false
		f.pn.onVoteVerifiedForTest = func(vm BFTVoteMsg) {
			if hookHit || vm.Vote.ValidatorAddr != f.kps[3].Address {
				return
			}
			hookHit = true
			if err := f.ch.ApplyBlock(blk1WithQC); err != nil {
				t.Errorf("ApplyBlock(1) in verify window: %v", err)
				return
			}
			f.pn.GossipCurrentBFTVotes()
			f.pn.bftMu.Lock()
			gotH := f.pn.bft.height
			gotPA := f.pn.bft.pendingArchiveHeight
			gotLCH := f.pn.bft.lastCommitHeight
			f.pn.bftMu.Unlock()
			if gotH != 2 || gotPA != 1 || gotLCH != 0 {
				t.Errorf("unexpected state during verify window: height=%d pendingArchive=%d lastCommitHeight=%d (want 2, 1, 0)",
					gotH, gotPA, gotLCH)
			}
		}

		f.deliverVote(v3)
		if !hookHit {
			t.Fatal("onVoteVerifiedForTest hook was not invoked")
		}
		f.pn.onBFTHeightCommitted(blk1WithQC)

		lc := f.pn.LastCommitPrecommits(1)
		if !hasValidatorVote(lc, f.kps[3].Address, blk1.Hash()) {
			t.Fatalf("in-flight verified precommit LOST from LastCommitPrecommits(1) (got %d votes)", len(lc))
		}
		if got := f.pn.ObservedCommitSignedHeights()[f.kps[3].Address]; got != 1 {
			t.Fatalf("in-flight verified precommit ObservedCommitSignedHeights=%d, want 1", got)
		}
	})

	t.Run("c2_InFlightConflictingVoteVerifiedDuringCommitAndHeightResetDetectsEquivocation", func(t *testing.T) {
		f := newVoteArchiveTestFixture(t, "guard-c2-inflight-equiv")
		blk1, qc1 := f.buildNextBlockWith3Of4QC(0)
		blk1WithQC := blk1.Clone()
		blk1WithQC.QC = qc1

		otherHash := ncrypto.DomainHash("guard-c2-other", []byte("other"))
		// Validator 3 first votes for otherHash while height 1 is active.
		f.deliverVote(f.signVote(3, 1, 0, ledger.VoteTypeCommit, otherHash))

		v3 := f.signVote(3, 1, 0, ledger.VoteTypeCommit, blk1.Hash())
		hookHit := false
		f.pn.onVoteVerifiedForTest = func(vm BFTVoteMsg) {
			if hookHit || vm.Vote.ValidatorAddr != f.kps[3].Address || vm.BlockHash != blk1.Hash() {
				return
			}
			hookHit = true
			if err := f.ch.ApplyBlock(blk1WithQC); err != nil {
				t.Errorf("ApplyBlock(1) in verify window: %v", err)
				return
			}
			f.pn.GossipCurrentBFTVotes()
			f.pn.bftMu.Lock()
			gotH := f.pn.bft.height
			gotPA := f.pn.bft.pendingArchiveHeight
			gotLCH := f.pn.bft.lastCommitHeight
			f.pn.bftMu.Unlock()
			if gotH != 2 || gotPA != 1 || gotLCH != 0 {
				t.Errorf("unexpected state during verify window: height=%d pendingArchive=%d lastCommitHeight=%d (want 2, 1, 0)",
					gotH, gotPA, gotLCH)
			}
		}

		f.deliverVote(v3)
		if !hookHit {
			t.Fatal("onVoteVerifiedForTest hook was not invoked")
		}
		if got := f.pn.DetectedEquivocations(); got != 1 {
			t.Fatalf("in-flight conflicting precommit during pendingArchive window: DetectedEquivocations=%d, want 1", got)
		}
		if got := f.ch.EvidencePoolCount(); got != 1 {
			t.Fatalf("in-flight conflicting precommit during pendingArchive window: EvidencePoolCount=%d, want 1", got)
		}

		f.pn.onBFTHeightCommitted(blk1WithQC)
		if got := f.pn.DetectedEquivocations(); got != 1 {
			t.Fatalf("post-archive DetectedEquivocations=%d, want 1", got)
		}
		if got := f.ch.EvidencePoolCount(); got != 1 {
			t.Fatalf("post-archive EvidencePoolCount=%d, want 1", got)
		}
	})
}
