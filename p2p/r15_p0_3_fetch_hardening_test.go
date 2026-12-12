package p2p

import (
	"errors"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type failingEntropyReader struct{}

func (failingEntropyReader) Read([]byte) (int, error) {
	return 0, errors.New("simulated OS CSPRNG failure")
}

// TestR15_P0_3_CSPRNGFailureReturnsErrorNoPublicIDFallback verifies Round-15 P0 #3:
// if OS CSPRNG fails, peer construction MUST fail closed with ErrCSPRNGUnavailable
// rather than falling back to a publicly derivable hash of node ID.
func TestR15_P0_3_CSPRNGFailureReturnsErrorNoPublicIDFallback(t *testing.T) {
	if _, err := newFetchSecretKey(failingEntropyReader{}); !errors.Is(err, ErrCSPRNGUnavailable) {
		t.Fatalf("newFetchSecretKey on CSPRNG error = %v, want ErrCSPRNGUnavailable", err)
	}
	kp := p2pSecKey(t, "r15-csprng-fail")
	sched := ledger.DefaultTestnetSchedule()
	pol := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	ch, err := ledger.NewChain(sched, pol, kp, map[ncrypto.Address]uint64{}, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	pn, err := newPeerNodeWithRand("public-node-id", ch, nil, failingEntropyReader{})
	if pn != nil || !errors.Is(err, ErrCSPRNGUnavailable) {
		t.Fatalf("newPeerNodeWithRand on CSPRNG error = (%v, %v), want (nil, ErrCSPRNGUnavailable)", pn, err)
	}
}

// TestR15_P0_3_GlobalTimeoutClearsOnSuccessfulBlockDelivery verifies Round-15 P0 #3:
// cross-height global fetch timeout demotion is cleared to 0 once a peer in that
// group delivers a valid block over MsgBlock.
func TestR15_P0_3_GlobalTimeoutClearsOnSuccessfulBlockDelivery(t *testing.T) {
	e := newR11IEnv(t, "r15-clear-glob", false)
	good, err := toWireBlock(e.cand)
	if err != nil {
		t.Fatal(err)
	}
	const honestIP = "203.0.113.42"
	e.victim.bftMu.Lock()
	e.victim.bft.pendingFetchGlobalTimeouts.Record(honestIP)
	e.victim.bft.pendingFetchGlobalTimeouts.Record(honestIP)
	before := e.victim.bft.pendingFetchGlobalTimeouts.Get(honestIP)
	e.victim.bftMu.Unlock()
	if before != 2 {
		t.Fatalf("precondition: expected global timeouts=2, got %d", before)
	}

	// Install pending quorum for cand, then let honestIP deliver the valid block.
	for i := 0; i < 3; i++ {
		cv, err := ledger.SignBFTVote(e.kps[i], e.gen, 1, 0, ledger.VoteTypeCommit, e.cand.Hash())
		if err != nil {
			t.Fatal(err)
		}
		e.victim.processBFTVote(nil, MsgPrecommit, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypeCommit, BlockHash: e.cand.Hash(), Vote: cv})
	}
	honest := r15b1Attach(t, e.victim, honestIP+":5000", "honest-clear", nil)
	if err := writeFrame(honest.conn, MsgBlock, good); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 3*time.Second, func() bool { return r15b1Height(e.victim) == 1 }, "victim commits valid block from honestIP")

	e.victim.bftMu.Lock()
	after := e.victim.bft.pendingFetchGlobalTimeouts.Get(honestIP)
	e.victim.bftMu.Unlock()
	if after != 0 {
		t.Fatalf("expected global timeouts for %s to reset to 0 after valid block delivery, got %d", honestIP, after)
	}
}
