package p2p

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func TestAuditR14B1_SplitVotesWhileConnectedConverge(t *testing.T) {
	const t0 int64 = 1796940000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	bals := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kps[i] = p2pSecKey(t, fmt.Sprintf("r13-lcgossip-v%d", i))
		vals[i] = ledger.Validator{Address: kps[i].Address, PubKey: kps[i].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE}
		bals[kps[i].Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	chA, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	chB, err := ledger.NewChainWithCommittee(sched, policy, kps[0], bals, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}
	nA := NewPeerNode("r13-lc-A", chA)
	nB := NewPeerNode("r13-lc-B", chB)
	nA.DisableAutoTimers = true
	nB.DisableAutoTimers = true
	if err := nA.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nA.Close() })
	if err := nB.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nB.Close() })

	prop, err := vs.ProposerForRound(1, 0, chA.TipHash())
	if err != nil {
		t.Fatal(err)
	}
	var propKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == prop.Address {
			propKP = kp
			break
		}
	}
	blk1, err := chA.BuildCandidateBlockForRoundWithExam(propKP, 0, t0+10, nil)
	if err != nil {
		t.Fatal(err)
	}
	blk1Hash := blk1.Hash()
	genHash := chA.GenesisHash()

	// Commit height 1 on BOTH honest nodes with 3/4 votes (v0, v1, v2), leaving v3 absent.
	votes := make([]ledger.CommitVote, 0, 3)
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(kps[i], genHash, 1, 0, ledger.VoteTypeCommit, blk1Hash)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, cv)
	}
	qc := &ledger.QuorumCertificate{Height: 1, Round: 0, BlockHash: blk1Hash, Votes: votes}
	if _, err := nA.commitWithQC(blk1, qc); err != nil {
		t.Fatalf("nA commitWithQC: %v", err)
	}
	if _, err := nB.commitWithQC(blk1, qc); err != nil {
		t.Fatalf("nB commitWithQC: %v", err)
	}

	// Sign v3's two conflicting precommits through two separate #38 SignStateStore WALs.
	wal1, err := InitSignStateStore(filepath.Join(t.TempDir(), "v3_a.json"), genHash, 0)
	if err != nil {
		t.Fatal(err)
	}
	wal2, err := InitSignStateStore(filepath.Join(t.TempDir(), "v3_b.json"), genHash, 0)
	if err != nil {
		t.Fatal(err)
	}
	cvA, err := wal1.SignAndPersistVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, blk1Hash)
	if err != nil {
		t.Fatal(err)
	}
	altHash := ncrypto.DomainHash("r13-split-lastcommit", blk1Hash[:])
	cvB, err := wal2.SignAndPersistVote(kps[3], genHash, 1, 0, ledger.VoteTypeCommit, altHash)
	if err != nil {
		t.Fatal(err)
	}

	// Heal the partition and wait for PeerRoundState(height=2) exchange, then run
	// periodic LastCommit vote gossip so both peers converge over TCP.
	if err := nA.Connect(nB.Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		return nA.PeerCount() == 1 && nB.PeerCount() == 1
	}, "nA and nB connected")
	nA.EnsureBFTHeight(2)
	nB.EnsureBFTHeight(2)
	waitExamCond(t, 3*time.Second, func() bool {
		pcsA := nA.connectedPeers(nil)
		pcsB := nB.connectedPeers(nil)
		if len(pcsA) != 1 || len(pcsB) != 1 {
			return false
		}
		pcsA[0].voteMu.Lock()
		hA := pcsA[0].prsHeight
		pcsA[0].voteMu.Unlock()
		pcsB[0].voteMu.Lock()
		hB := pcsB[0].prsHeight
		pcsB[0].voteMu.Unlock()
		return hA == 2 && hB == 2
	}, "both peers learned PeerRoundState height=2")
	// Deliver vote A ONLY to nA and conflicting vote B ONLY to nB while partitioned
	// (eliminates any scheduling race where nA's vote reaches nB before nB sees cvB).
	nA.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: blk1Hash, Vote: cvA})
	time.Sleep(500 * time.Millisecond) // connected: A reaches nB first (realistic ordering the 51bb51f test edit avoids)
	nB.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: altHash, Vote: cvB})

	nA.GossipCurrentBFTVotes()
	nB.GossipCurrentBFTVotes()

	// LastCommit gossip over TCP must deliver the conflicting vote to both peers!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		nA.chainMu.RLock()
		ea := nA.Chain.EvidencePoolCount()
		nA.chainMu.RUnlock()
		if ea >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("connected ordering: DetectedEquivocations nA=%d nB=%d", nA.DetectedEquivocations(), nB.DetectedEquivocations())

	nA.chainMu.RLock()
	evA := nA.Chain.EvidencePoolCount()
	nA.chainMu.RUnlock()
	nB.chainMu.RLock()
	evB := nB.Chain.EvidencePoolCount()
	nB.chainMu.RUnlock()
	t.Logf("EvidencePoolCount nA=%d nB=%d", evA, evB)
	if evA != 1 || evB != 1 {
		t.Fatalf("connected ordering: evidence did not converge: EvidencePoolCount nA=%d nB=%d", evA, evB)
	}
}

