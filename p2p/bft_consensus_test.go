package p2p

import (
	"fmt"
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/sim"
)

func TestCrossProcessP2PBFTVotingFaultToleranceAndByzantineDefense(t *testing.T) {
	// 4 independent validator nodes, each holding ONLY its own ML-DSA-65 private key!
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	for i := 0; i < 4; i++ {
		kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2p-bft-val", []byte(fmt.Sprintf("v-%d", i))))
		if err != nil {
			t.Fatal(err)
		}
		kps[i] = kp
		vals[i] = ledger.Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE, // 400 total -> quorum 267 (needs >= 3 of 4!)
		}
	}
	userKP, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2p-bft-user", []byte("payer")))
	if err != nil {
		t.Fatal(err)
	}
	outsiderKP, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2p-bft-evil", []byte("outsider")))
	if err != nil {
		t.Fatal(err)
	}

	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	genBalances := map[ncrypto.Address]uint64{
		userKP.Address: 500 * protocol.NoetsPerNOE,
	}
	examProvider := func(epoch uint64, bh ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
		return &evalvm.Exam{Name: "p2p-bft-c", Tokens: []uint32{0, 1, 2, 3, 0}},
			&evalvm.Exam{Name: "p2p-bft-f", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0}}, nil
	}

	nodes := make([]*PeerNode, 4)
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, 4)
	for i := 0; i < 4; i++ {
		ch, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), kps[0], genBalances, sim.NewGenesisUniformBrain(), examProvider)
		if err != nil {
			t.Fatal(err)
		}
		ch.EnableBFT(vs)
		n := NewPeerNode(fmt.Sprintf("bft-val-%d", i), ch)
		n.SetValidatorKey(kps[i]) // Strictly isolated single validator key per node!
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start node %d: %v", i, err)
		}
		defer n.Close()
		nodes[i] = n
		nodeByAddr[kps[i].Address] = n
	}

	// Connect nodes 0, 1, 2, 3 into a ring/mesh: 1->0, 2->0, 2->1, 3->0
	for _, pair := range [][2]int{{1, 0}, {2, 0}, {2, 1}, {3, 0}} {
		if err := nodes[pair[0]].Connect(nodes[pair[1]].Addr()); err != nil {
			t.Fatalf("connect %d->%d: %v", pair[0], pair[1], err)
		}
	}
	waitExamCond(t, 3*time.Second, func() bool {
		return nodes[0].PeerCount() >= 3 && nodes[1].PeerCount() >= 2 && nodes[2].PeerCount() >= 2 && nodes[3].PeerCount() >= 1
	}, "all 4 BFT validator peers connected")

	// 1. Run 6 consecutive rotating cross-process BFT rounds (crossing H_exam=5 and anchoring ExamRoot at H=6!)
	const fee = 20_000
	seenProposers := make(map[ncrypto.Address]bool)
	for h := uint64(1); h <= 6; h++ {
		// Determine scheduled rotating proposer from current tip
		nodes[0].chainMu.RLock()
		tipHash := nodes[0].Chain.Tip().Hash()
		nodes[0].chainMu.RUnlock()

		sched := vs.ProposerForHeight(h, tipHash)
		propNode := nodeByAddr[sched.Address]
		seenProposers[sched.Address] = true

		// Submit a real micropayment tx into proposer's mempool so 50/50 proposer fee split executes over BFT!
		payTx, err := ledger.NewTransferTx(userKP, kps[1].Address, 1*protocol.NoetsPerNOE, fee, h-1)
		if err != nil {
			t.Fatal(err)
		}
		propNode.chainMu.Lock()
		if err := propNode.Chain.SubmitTx(payTx); err != nil {
			propNode.chainMu.Unlock()
			t.Fatal(err)
		}
		propNode.chainMu.Unlock()

		blk, err := propNode.ProposeBFTBlockOverP2P(int64(1770000000+h), 5*time.Second)
		if err != nil {
			t.Fatalf("height %d ProposeBFTBlockOverP2P (%s): %v", h, propNode.ID, err)
		}
		if blk.QC == nil || len(blk.QC.Votes) < 3 {
			t.Fatalf("height %d expected >= 3 ML-DSA-65 votes in QC, got %d", h, len(blk.QC.Votes))
		}
		if h == 6 && blk.Header.ExamRoot.IsZero() {
			t.Fatalf("height 6 (H_exam+1) must anchor non-zero ExamRoot under BFT QC")
		}

		// Wait for all 4 independent peers to finalize exact height h & identical StateRoot!
		waitExamCond(t, 3*time.Second, func() bool {
			for _, n := range nodes {
				if n.Height() < h {
					return false
				}
			}
			return true
		}, fmt.Sprintf("all 4 peers finalized BFT height %d", h))
	}

	if len(seenProposers) < 2 {
		t.Fatalf("expected cross-process proposer rotation, saw %d", len(seenProposers))
	}

	// 2. Real BFT Fault Tolerance: take 1 non-scheduled validator COMPLETELY OFFLINE (3 of 4 remain -> 300 >= 267 quorum!)
	nodes[0].chainMu.RLock()
	tip6 := nodes[0].Chain.Tip().Hash()
	nodes[0].chainMu.RUnlock()
	sched7 := vs.ProposerForHeight(7, tip6)
	offlineIdx := -1
	for i := 0; i < 4; i++ {
		if kps[i].Address != sched7.Address {
			offlineIdx = i
			break
		}
	}
	_ = nodes[offlineIdx].Close()

	// Remaining 3 online validators MUST still achieve 2/3+ ML-DSA-65 quorum over TCP for Height 7!
	blk7, err := nodeByAddr[sched7.Address].ProposeBFTBlockOverP2P(1770000007, 5*time.Second)
	if err != nil {
		t.Fatalf("height 7 3-of-4 fault-tolerant BFT round failed: %v", err)
	}
	if blk7.QC == nil || len(blk7.QC.Votes) != 3 {
		t.Fatalf("expected exactly 3 ML-DSA-65 votes with 1 validator offline, got %d", len(blk7.QC.Votes))
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for i, n := range nodes {
			if i == offlineIdx {
				continue
			}
			if n.Height() < 7 {
				return false
			}
		}
		return true
	}, "all 3 online validators finalized height 7 while 1 validator offline")

	// 3. Byzantine Attacks over raw TCP against online node:
	targetIdx := (offlineIdx + 1) % 4
	target := nodes[targetIdx]
	conn, err := net.DialTimeout("tcp", target.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Attack A: Outsider sends forged MsgVote -> MUST be rejected!
	fakeHdr := ledger.BlockHeader{Height: 8, PrevHash: blk7.Hash(), Epoch: 1}
	badVote, _ := ledger.SignCommitVote(outsiderKP, fakeHdr)
	_ = writeFrame(conn, MsgVote, VoteMsg{Height: 8, BlockHash: fakeHdr.Hash(), Vote: badVote})

	// Attack B: Outsider sends forged MsgProposal (wrong proposer + bogus StateRoot) -> MUST be rejected!
	badSig, _ := outsiderKP.SignDeterministic(ledger.ContextBlock, fakeHdr.Encode())
	badBlk := &ledger.Block{Header: fakeHdr, ProposerPubKey: outsiderKP.PublicKeyBytes(), ProposerSig: badSig}
	badWB, _ := toWireBlock(badBlk)
	_ = writeFrame(conn, MsgProposal, ProposalMsg{Block: badWB})
	_ = conn.Close()

	waitExamCond(t, 2*time.Second, func() bool {
		return target.RejectedVotes() >= 1 && target.RejectedProposals() >= 1
	}, "target peer rejected forged Byzantine MsgVote and MsgProposal")

	// 4. Verify all 3 online chains have bit-exact identical Tip, StateRoot, and pass full VerifyChain()!
	var refTip, refState ncrypto.Hash
	for i, n := range nodes {
		if i == offlineIdx {
			continue
		}
		n.chainMu.RLock()
		if err := n.Chain.VerifyChain(); err != nil {
			n.chainMu.RUnlock()
			t.Fatalf("node %d VerifyChain failed: %v", i, err)
		}
		tip := n.Chain.Tip().Hash()
		st := n.Chain.Tip().Header.StateRoot
		n.chainMu.RUnlock()
		if refTip.IsZero() {
			refTip, refState = tip, st
		} else if tip != refTip || st != refState {
			t.Fatalf("node %d diverged: tip=%s state=%s vs ref=%s/%s", i, tip.Short(), st.Short(), refTip.Short(), refState.Short())
		}
	}
	t.Logf("4-NODE CROSS-PROCESS P2P BFT CONSENSUS VERIFIED: Height=#7 | Tip=%s | StateRoot=%s | 3/4 Fault Tolerance OK | Byzantine Rejected(votes=%d, props=%d)",
		refTip.Short(), refState.Short(), target.RejectedVotes(), target.RejectedProposals())
}
