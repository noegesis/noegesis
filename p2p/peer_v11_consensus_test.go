package p2p

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func TestV11_19_FourNodeBFTConvergesAcrossDivergentLayer1RealityFeeds(t *testing.T) {
	var entries []ledger.Validator
	validators := map[ncrypto.Address]*PeerNode{}
	var peers []*PeerNode
	for i := range 4 {
		k := p2pKey(t, fmt.Sprintf("validator-%d", i))
		entries = append(entries, ledger.Validator{Address: k.Address, PubKey: k.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE})
		p := NewPeerNode(fmt.Sprintf("bft-%d", i), newUpgradeTestChain(t))
		validators[k.Address] = p
		peers = append(peers, p)
		if enable19(t, p).Address == k.Address {
			t.Fatal("transport and consensus identity reused")
		}
		p.NowFunc = func() time.Time { return time.Unix(1770000005, 0) }
		p.SetValidatorKey(k)
		if err := p.InitSignStatePath(filepath.Join(t.TempDir(), "priv_validator_state.json"), 0); err != nil {
			t.Fatal(err)
		}
		salt := fmt.Sprintf("feed-%d", i)
		p.BuildExamPayload = func(epoch uint64, _ int64, bh ncrypto.Hash) (*ledger.BlockExamPayload, error) {
			b := makeTestRealityBundle(t, epoch, bh, salt)
			return ledger.ExamPayloadFromExams(salt, b.CanaryExam, b.FullExam), nil
		}
	}
	vs, err := ledger.NewValidatorSet(entries)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range peers {
		p.Chain.EnableBFT(vs)
		start19(t, p)
		for _, other := range peers[:i] {
			if err := p.Connect(other.Addr()); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, p := range peers {
		wait19(t, "full mesh", func() bool { return p.handshakesCompleteCount() == 3 })
	}
	var root ncrypto.Hash
	for h := uint64(1); h <= 7; h++ {
		p := peers[0]
		p.chainMu.RLock()
		prev := p.Chain.Tip().Hash()
		active := p.Chain.Validators()
		p.chainMu.RUnlock()
		proposer := mustProposerForHeight(t, active, h, prev)
		blk, err := validators[proposer.Address].ProposeBFTBlockOverP2P(1770000000+int64(h), 5*time.Second)
		if err != nil {
			t.Fatalf("height %d: %v", h, err)
		}
		if h == 6 {
			root = blk.Header.ExamRoot
			if root.IsZero() || blk.ExamPayload == nil {
				t.Fatal("missing exam at height 6")
			}
		}
		for _, n := range peers {
			wait19(t, "finalized height", func() bool { return n.Height() == h })
			n.chainMu.RLock()
			tip, exam := n.Chain.Tip().Hash(), n.Chain.ActiveEpochExamRoot()
			n.chainMu.RUnlock()
			if tip != blk.Hash() || h >= 6 && exam != root {
				t.Fatalf("%s diverged at height %d", n.ID, h)
			}
		}
	}
}

func TestV11_19_ThreeNodeTCPSyncAndIndependentReplay(t *testing.T) {
	schedule := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(schedule.ToPhaseDurations())
	policy.SignificanceBatchBytes, policy.SignificanceMinBatches = 4, 2
	proposer, alice := p2pKey(t, "proposer"), p2pKey(t, "alice")
	newPeer := func(id string) *PeerNode {
		c, err := ledger.NewChain(schedule, policy, proposer, map[ncrypto.Address]uint64{alice.Address: 1000 * protocol.NoetsPerNOE}, testfixtures.NewGenesisUniformBrain())
		if err != nil {
			t.Fatal(err)
		}
		p := NewPeerNode(id, c)
		enable19(t, p)
		start19(t, p)
		return p
	}
	a, b := newPeer("producer"), newPeer("replay")
	a.BuildExamPayload = makeDeterministicExamPayload
	if err := b.Connect(a.Addr()); err != nil {
		t.Fatal(err)
	}
	wait19(t, "live sync", func() bool { return a.PeerCount() == 1 })
	m := testfixtures.NewBigramBrain()
	nonce := ncrypto.DomainHash("p2p-n", []byte("alice"))
	tier := policy.Tier.TierID
	commitment := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{MinerAddr: alice.Address, Tier: tier, Epoch: 1, ArchHash: m.ArchHash(), WeightRoot: m.WeightRoot(), Nonce: nonce})
	sc, err := ncrypto.SignCommitment(alice, tier, 1, policy.MinBondNoets, commitment)
	if err != nil {
		t.Fatal(err)
	}
	submit := func(tx *ledger.Tx, err error) {
		if err != nil {
			t.Fatal(err)
		}
		a.chainMu.Lock()
		err = a.Chain.SubmitTx(tx)
		a.chainMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	submit(ledger.NewCommitTx(alice, sc, 1000, 0))
	var examHash ncrypto.Hash
	for h := int64(1); h <= 10; h++ {
		if h == 7 {
			payload, err := makeDeterministicExamPayload(1, 0, examHash)
			if err != nil {
				t.Fatal(err)
			}
			canary, err := evalvm.Evaluate(m, payload.CanaryExam(), policy.Tier)
			if err != nil {
				t.Fatal(err)
			}
			full, err := evalvm.Evaluate(m, payload.FullExam(), policy.Tier)
			if err != nil {
				t.Fatal(err)
			}
			rev, err := protocol.SignReveal(alice, tier, 1, m, nonce, canary.LossInt64, full.LossInt64, full.TraceRoot, full.StepCheckpoints)
			if err != nil {
				t.Fatal(err)
			}
			submit(ledger.NewRevealTx(alice, rev, 1000, 1))
		}
		blk, err := a.ProduceAndBroadcast(proposer, 2000+h)
		if err != nil {
			t.Fatal(err)
		}
		if h == 5 {
			examHash = blk.Hash()
		}
	}
	waitHeight(t, b, 10)
	c := newPeer("late")
	if err := c.Connect(b.Addr()); err != nil {
		t.Fatal(err)
	}
	waitHeight(t, c, 10)
	for _, p := range []*PeerNode{b, c} {
		p.chainMu.RLock()
		tip := p.Chain.Tip()
		same := tip.Hash() == a.Chain.Tip().Hash() && tip.Header.StateRoot == a.Chain.Tip().Header.StateRoot && p.Chain.ActiveEpochBaseline().ArchHash() == m.ArchHash() && p.Chain.CirculatingSupply() == a.Chain.CirculatingSupply()
		err := p.Chain.VerifyChain()
		p.chainMu.RUnlock()
		if !same || err != nil {
			t.Fatalf("%s replay mismatch: %v", p.ID, err)
		}
	}
}
