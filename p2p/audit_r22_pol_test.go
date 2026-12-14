package p2p

import (
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
)

// 4 个等权验证者，1 个恶意。恶意者对 honest[2] 先投 B，对 honest[0..1] 投 A，之后沉默。
// 之后由诚实节点轮流出块、正常超时，看多少轮能提交。
func TestAuditR22_EquivocatedPrevoteMustNotDefeatVerifiedPOL(t *testing.T) {
	const t0 int64 = 1_800_000_000
	cl := newA5Cluster(t, "r22-pol", ledger.DefaultTestnetSchedule(), t0, false, true)
	g := cl.nodes[0].Chain.GenesisHash()
	v0 := mustProposerForRound(t, cl.vs, 1, 0, g)
	kp, byz := cl.kpByAddr[v0.Address], cl.nodeByAddr[v0.Address]
	var h []*PeerNode
	for _, n := range cl.nodes {
		if n != byz {
			h = append(h, n)
		}
	}
	if err := h[0].Connect(h[1].Addr()); err != nil {
		t.Fatal(err)
	}
	waitExamCond(t, 2*time.Second, func() bool { return h[0].PeerCount() >= 1 && h[1].PeerCount() >= 1 }, "h0-h1")
	a, _ := byz.Chain.BuildCandidateBlockForRound(kp, 0, t0)
	b, _ := byz.Chain.BuildCandidateBlockForRound(kp, 0, t0+1)
	pvA, _ := ledger.SignPrevote(kp, g, 1, 0, a.Hash())
	pvB, _ := ledger.SignPrevote(kp, g, 1, 0, b.Hash())
	h[2].processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypePrevote, BlockHash: b.Hash(), Vote: pvB})
	h[2].processProposalMsg(nil, makeSignedProposal(t, kp, g, 0, -1, b, nil))
	h[0].processProposalMsg(nil, makeSignedProposal(t, kp, g, 0, -1, a, nil))
	h[1].processProposalMsg(nil, makeSignedProposal(t, kp, g, 0, -1, a, nil))
	for _, n := range h[:2] {
		n.processBFTVote(nil, MsgPrevote, BFTVoteMsg{Height: 1, VoteType: ledger.VoteTypePrevote, BlockHash: a.Hash(), Vote: pvA})
	}
	time.Sleep(500 * time.Millisecond)
	for _, n := range h[:2] { // 分区恢复
		if err := n.Connect(h[2].Addr()); err != nil {
			t.Fatal(err)
		}
	}
	waitExamCond(t, 2*time.Second, func() bool { return h[2].PeerCount() >= 2 }, "healed")
	time.Sleep(300 * time.Millisecond)
	done := func() bool { return h[0].Height() >= 1 && h[1].Height() >= 1 && h[2].Height() >= 1 }
	for r := uint32(0); r < 24; r++ {
		if done() {
			t.Logf("第 %d 轮前已提交", r)
			return
		}
		if r > 0 {
			p := mustProposerForRound(t, cl.vs, 1, r, g)
			if n := cl.nodeByAddr[p.Address]; n != byz {
				_, _ = n.ProposeBFTBlockOverP2PForRound(r, t0+int64(r), 400*time.Millisecond)
			}
			for _, n := range h {
				n.OnTimeoutPropose(1, r)
			}
			time.Sleep(60 * time.Millisecond)
		}
		for _, n := range h {
			n.OnTimeoutPrevote(1, r)
		}
		time.Sleep(60 * time.Millisecond)
		for _, n := range h {
			n.OnTimeoutPrecommit(1, r)
		}
		time.Sleep(60 * time.Millisecond)
	}
	for i, n := range h {
		n.bftMu.Lock()
		t.Logf("honest[%d] height=%d round=%d lockedRound=%d 高度=%d", i, n.bft.height, n.bft.round, n.bft.lockedRound, n.Height())
		n.bftMu.Unlock()
	}
	t.Fatal("24 轮都没有提交：1/4 恶意投票权使链停住")
}
