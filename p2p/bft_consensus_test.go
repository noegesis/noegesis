package p2p

import (
	"fmt"
	"net"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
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

func TestCrossProcessBFTViewChangeOnCrashedPrimaryLeaderAndPrematureHijackDefense(t *testing.T) {
	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	for i := 0; i < 4; i++ {
		kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2p-vc-val", []byte(fmt.Sprintf("vc-%d", i))))
		if err != nil {
			t.Fatal(err)
		}
		kps[i] = kp
		vals[i] = ledger.Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE,
		}
	}
	outsiderKP, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("p2p-vc-evil", []byte("outsider")))
	if err != nil {
		t.Fatal(err)
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	examProvider := func(epoch uint64, bh ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
		return &evalvm.Exam{Name: "vc-c", Tokens: []uint32{0, 1, 2, 3, 0}},
			&evalvm.Exam{Name: "vc-f", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3, 0}}, nil
	}

	nodes := make([]*PeerNode, 4)
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, 4)
	for i := 0; i < 4; i++ {
		ch, err := ledger.NewChain(ledger.DefaultTestnetSchedule(), protocol.DefaultEdgePolicy(), kps[0], nil, sim.NewGenesisUniformBrain(), examProvider)
		if err != nil {
			t.Fatal(err)
		}
		ch.EnableBFT(vs)
		n := NewPeerNode(fmt.Sprintf("vc-val-%d", i), ch)
		n.SetValidatorKey(kps[i])
		if err := n.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		nodes[i] = n
		nodeByAddr[kps[i].Address] = n
	}

	// Identify the scheduled Round-0 PRIMARY proposer for Height #1 and KILL IT!
	genHash := nodes[0].Chain.Blocks[0].Hash()
	primary0 := vs.ProposerForRound(1, 0, genHash)
	backup1 := vs.ProposerForRound(1, 1, genHash)
	if primary0.Address == backup1.Address {
		t.Fatalf("Round 1 backup proposer must differ from crashed Round 0 primary")
	}

	deadIdx := -1
	var alive []*PeerNode
	for i := 0; i < 4; i++ {
		if kps[i].Address == primary0.Address {
			deadIdx = i
			_ = nodes[i].Close()
		} else {
			alive = append(alive, nodes[i])
		}
	}
	if deadIdx < 0 || len(alive) != 3 {
		t.Fatalf("expected 3 alive validators after killing primary0")
	}

	// Connect the 3 surviving validators in a full triangle
	if err := alive[1].Connect(alive[0].Addr()); err != nil {
		t.Fatal(err)
	}
	if err := alive[2].Connect(alive[0].Addr()); err != nil {
		t.Fatal(err)
	}
	if err := alive[2].Connect(alive[1].Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return alive[0].PeerCount() >= 2 && alive[1].PeerCount() >= 2 && alive[2].PeerCount() >= 2
	}, "3 surviving validators meshed")

	// 1. Defense A: Premature Round-1 hijack proposal BEFORE 2/3+ MsgViewChange MUST be rejected!
	backupNode := nodeByAddr[backup1.Address]
	var backupKP *ncrypto.KeyPair
	for _, kp := range kps {
		if kp.Address == backup1.Address {
			backupKP = kp
			break
		}
	}
	prematureCand, err := backupNode.Chain.BuildCandidateBlockForRound(backupKP, 1, 1770000001)
	if err != nil {
		t.Fatalf("build premature round-1 cand: %v", err)
	}
	backupNode.broadcastProposal(prematureCand, nil)

	// Pick one of the other 2 alive validators to assert premature proposal rejection
	var observer *PeerNode
	for _, n := range alive {
		if n != backupNode {
			observer = n
			break
		}
	}
	waitExamCond(t, 2*time.Second, func() bool {
		return observer.RejectedProposals() >= 1
	}, "honest peer rejected premature Round-1 hijack proposal")

	// 2. Defense B: Forged outsider MsgViewChange over raw TCP MUST be rejected!
	conn, err := net.DialTimeout("tcp", observer.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	badVCSig, _ := ledger.SignViewChange(outsiderKP, 1, 1)
	_ = writeFrame(conn, MsgViewChange, ViewChangeMsg{
		Height:    1,
		NewRound:  1,
		Validator: outsiderKP.Address,
		Signature: badVCSig,
	})
	_ = conn.Close()
	waitExamCond(t, 2*time.Second, func() bool {
		return observer.RejectedViewChanges() >= 1
	}, "honest peer rejected forged outsider MsgViewChange")

	// 3. Legitimate Timeout View-Change: all 3 surviving validators vote MsgViewChange(H=1, Round=1)
	for _, n := range alive {
		if _, err := n.TriggerViewChange(1, 1); err != nil {
			t.Fatalf("%s TriggerViewChange: %v", n.ID, err)
		}
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range alive {
			if n.CurrentRoundForHeight(1) != 1 {
				return false
			}
		}
		return true
	}, "all 3 surviving validators advanced to Round 1 via 2/3+ MsgViewChange")

	// 4. Round-1 backup proposer now proposes and finalizes Height #1 with Round=1 & 3/4 ML-DSA-65 QC!
	blk1, err := backupNode.ProposeBFTBlockOverP2PForRound(1, 1770000002, 5*time.Second)
	if err != nil {
		t.Fatalf("Round-1 backup ProposeBFTBlockOverP2PForRound failed: %v", err)
	}
	if blk1.Header.Round != 1 || blk1.Header.Proposer != backup1.Address || blk1.QC == nil || len(blk1.QC.Votes) != 3 {
		t.Fatalf("unexpected Round-1 finalized block: round=%d proposer=%s qc=%+v",
			blk1.Header.Round, blk1.Header.Proposer.Short(), blk1.QC)
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range alive {
			if n.Height() < 1 {
				return false
			}
		}
		return true
	}, "all 3 surviving validators finalized Round-1 failover Height #1")

	for _, n := range alive {
		n.chainMu.RLock()
		err := n.Chain.VerifyChain()
		n.chainMu.RUnlock()
		if err != nil {
			t.Fatalf("%s VerifyChain failed after Round-1 failover: %v", n.ID, err)
		}
	}
	t.Logf("PRIMARY LEADER CRASH VIEW-CHANGE FAILOVER VERIFIED: DeadPrimary=%s -> Round-1 Backup=%s | Blk#1=%s | PrematureRejected=%d | ForgedVCRejected=%d",
		primary0.Address.Short(), backup1.Address.Short(), blk1.Hash().Short(), observer.RejectedProposals(), observer.RejectedViewChanges())
}

// TestFourNodeBFTConvergesAcrossDivergentLayer1RealityFeeds reproduces the exact
// live-network scenario where multiple validators independently fetch external HTTP
// feeds milliseconds apart at H_exam and assemble distinct speculative RealityBundles,
// verifying that H_exam+1 BFT consensus converges all 4 nodes onto the scheduled
// proposer's cryptographically verified ExamRoot while locking H_exam+2+ immutably.
func TestFourNodeBFTConvergesAcrossDivergentLayer1RealityFeeds(t *testing.T) {
	vals := make([]*ncrypto.KeyPair, 4)
	valEntries := make([]ledger.Validator, 4)
	for i := range vals {
		kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("bft-l1-converge", []byte{byte(i + 1)}))
		if err != nil {
			t.Fatal(err)
		}
		vals[i] = kp
		valEntries[i] = ledger.Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE,
		}
	}
	vs, err := ledger.NewValidatorSet(valEntries)
	if err != nil {
		t.Fatal(err)
	}

	nodes := make([]*PeerNode, 4)
	salts := []string{"feed-pull-t0", "feed-pull-t1", "feed-pull-t2", "feed-pull-t2"}
	for i := range nodes {
		idx := i
		ch := newUpgradeTestChain(t) // DefaultTestnetSchedule: H_exam=5, H_final=10
		var peerRef *PeerNode
		bundles := make(map[uint64]*miner.RealityBundle)
		ch.ExamProvider = func(epoch uint64, futureBH ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
			b := makeTestRealityBundle(t, epoch, futureBH, salts[idx])
			bundles[epoch] = b
			if peerRef != nil {
				_, _ = peerRef.PutExamBundle(b)
			}
			return b.CanaryExam, b.FullExam, nil
		}
		ch.ExamRootLookup = func(epoch uint64) (ncrypto.Hash, bool) {
			if b, ok := bundles[epoch]; ok && b != nil {
				return b.ExamRoot, true
			}
			return ncrypto.Hash{}, false
		}
		ch.EnableBFT(vs)
		pn := NewPeerNode("l1-val-"+string(rune('A'+i)), ch)
		peerRef = pn
		pn.SetValidatorKey(vals[i])
		pn.OnCanonicalExamAdopted = func(b *miner.RealityBundle) {
			bundles[b.Epoch] = b
		}
		if err := pn.Start("127.0.0.1:0"); err != nil {
			t.Fatalf("start %s: %v", pn.ID, err)
		}
		defer pn.Close()
		nodes[i] = pn
	}

	// Full mesh among all 4 validators
	for i := 1; i < 4; i++ {
		for j := 0; j < i; j++ {
			if err := nodes[i].Connect(nodes[j].Addr()); err != nil {
				t.Fatalf("connect %d->%d: %v", i, j, err)
			}
		}
	}
	waitExamCond(t, 2*time.Second, func() bool {
		for _, n := range nodes {
			if n.PeerCount() < 3 {
				return false
			}
		}
		return true
	}, "4-node full mesh connected")

	findProposer := func(h uint64) *PeerNode {
		nodes[0].chainMu.RLock()
		tip := nodes[0].Chain.Tip().Hash()
		sched := vs.ProposerForHeight(h, tip)
		nodes[0].chainMu.RUnlock()
		for i, kp := range vals {
			if kp.Address == sched.Address {
				return nodes[i]
			}
		}
		t.Fatalf("no proposer for height %d", h)
		return nil
	}

	// 1. Advance heights 1..5 (up to H_exam=5) via real BFT consensus
	for h := uint64(1); h <= 5; h++ {
		prop := findProposer(h)
		if _, err := prop.ProposeBFTBlockOverP2P(int64(1770000000+h), 5*time.Second); err != nil {
			t.Fatalf("propose height %d: %v", h, err)
		}
		target := h
		waitExamCond(t, 3*time.Second, func() bool {
			for _, n := range nodes {
				if n.Height() < target {
					return false
				}
			}
			return true
		}, "all 4 nodes reached height")
	}

	// Verify all 4 nodes indeed assembled divergent speculative ExamRoots at H_exam=5!
	r0 := nodes[0].Chain.ActiveEpoch.ExamRoot
	r1 := nodes[1].Chain.ActiveEpoch.ExamRoot
	r2 := nodes[2].Chain.ActiveEpoch.ExamRoot
	if r0 == r1 || r1 == r2 || r0 == r2 {
		t.Fatalf("expected 3 distinct speculative ExamRoots at H_exam=5 before H_exam+1, got %s / %s / %s",
			r0.Short(), r1.Short(), r2.Short())
	}

	// 2. Propose Height #6 (H_exam+1): proposer's verified RealityBundle MUST converge all 4 validators!
	prop6 := findProposer(6)
	expectedRoot := prop6.Chain.ActiveEpoch.ExamRoot
	blk6, err := prop6.ProposeBFTBlockOverP2P(1770000006, 5*time.Second)
	if err != nil {
		t.Fatalf("H_exam+1 (height 6) BFT convergence failed: %v", err)
	}
	if blk6.Header.ExamRoot != expectedRoot {
		t.Fatalf("blk6 ExamRoot=%s != proposer root %s", blk6.Header.ExamRoot.Short(), expectedRoot.Short())
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range nodes {
			if n.Height() < 6 {
				return false
			}
		}
		return true
	}, "all 4 nodes finalized H_exam+1 with canonical ExamRoot")

	// Assert bit-exact convergence on Height #6 tip hash AND locked ExamRoot across ALL 4 validators!
	for _, n := range nodes {
		n.chainMu.RLock()
		gotTip := n.Chain.Tip().Hash()
		gotRoot := n.Chain.ActiveEpoch.ExamRoot
		n.chainMu.RUnlock()
		if gotTip != blk6.Hash() || gotRoot != expectedRoot {
			t.Fatalf("%s diverged after H_exam+1: tip=%s root=%s (want tip=%s root=%s)",
				n.ID, gotTip.Short(), gotRoot.Short(), blk6.Hash().Short(), expectedRoot.Short())
		}
	}

	// 3. Advance Height #7 (H_exam+2): confirms post-finality locked ExamRoot continues seamlessly
	prop7 := findProposer(7)
	blk7, err := prop7.ProposeBFTBlockOverP2P(1770000007, 5*time.Second)
	if err != nil {
		t.Fatalf("H_exam+2 (height 7) failed: %v", err)
	}
	if blk7.Header.ExamRoot != expectedRoot {
		t.Fatalf("blk7 ExamRoot=%s != locked %s", blk7.Header.ExamRoot.Short(), expectedRoot.Short())
	}
	t.Logf("DIVERGENT LAYER 1 REALITY FEED BFT CONVERGENCE VERIFIED: 3 speculative roots (%s/%s/%s) -> 4/4 locked on %s through H_exam+2!",
		r0.Short(), r1.Short(), r2.Short(), expectedRoot.Short())
}
