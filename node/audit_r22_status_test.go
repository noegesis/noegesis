package node

import (
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

// 健康但较远的验证者每块都签名，只是 precommit 没赶上组成 QC 的前 3 票。节点已验证并归档了这张票，/api/status 不得仍报告它从未签名。
func TestAuditR22_LateVerifiedPrecommitCountsAsSigned(t *testing.T) {
	kps, committee := makeCommitteeKeysAndEntries(t, "r22-late", 4)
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
	observer, err := NewDevnetNodeWithConfig(Config{Network: NetworkDevnet, GenesisCommittee: committee, P2PAddr: "127.0.0.1:0", Peers: []string{n.P2PAddr()}})
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("等待超时：%s", what)
	}
	wait("互联", func() bool { return n.PeerCount() >= 2 && helper.PeerCount() >= 1 && observer.PeerCount() >= 1 })

	// 区块 1 的 QC 只含前 3 个验证者；在不联网的 builder 上构造区块 1，保持 helper 停在高度 0，
	// 避免 MsgHello 握手末尾的补块逻辑抢先将区块 1 送给 n。
	blk := commitSignedBFTBlock(t, builder, kps, kps[:3], 0)
	cv, err := ledger.SignBFTVote(kps[3], n.Chain.GenesisHash(), 1, 0, ledger.VoteTypeCommit, blk.Hash())
	if err != nil {
		t.Fatal(err)
	}
	n.Peer.EnsureBFTHeight(1)
	n.Peer.BroadcastNewRoundStep(p2p.NewRoundStepMsg{Height: 1})
	observer.Peer.EnsureBFTHeight(1)
	observer.Peer.BroadcastNewRoundStep(p2p.NewRoundStepMsg{Height: 1})
	voteMsg := p2p.BFTVoteMsg{Height: 1, Round: 0, VoteType: ledger.VoteTypeCommit, BlockHash: blk.Hash(), Vote: cv}
	wait("helper 发出第 4 个验证者的 precommit", func() bool {
		helper.Peer.BroadcastBFTVote(p2p.MsgPrecommit, voteMsg, nil)
		return helper.Peer.GossipVotesSent() > 0
	})
	// 只有 n 已收到、验签并写入 height=1 precommits 表后，GossipCurrentBFTVotes 才会把该票转发给 observer。
	wait("n 收到并验证第 4 个验证者的 precommit", func() bool {
		n.Peer.GossipCurrentBFTVotes()
		return n.Peer.GossipVotesSent() > 0
	})
	helper.Peer.BroadcastBlock(blk, nil)
	wait("区块 1 提交", func() bool { return n.loadSnapshot().Height == 1 })
	wait("第 4 个验证者的票通过验证并归档", func() bool {
		for _, v := range n.Peer.LastCommitPrecommits(1) {
			if v.Vote.ValidatorAddr == kps[3].Address {
				return true
			}
		}
		return false
	})
	if b, ok := n.Chain.BlockAt(1); !ok || len(b.QC.Votes) != 3 {
		t.Fatal("前提不成立：本地 QC 应只含 3 票")
	}

	var got *uint64
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		_, st, _ := getRawAndTypedStatus(t, n)
		if got = signingHeightMap(t, st.ValidatorSigning)[kps[3].Address.String()]; got != nil && *got == 1 {
			return
		}
	}
	t.Fatalf("已验证的签名没有反映：last_signed_height=%v，应为 1", got)
}
