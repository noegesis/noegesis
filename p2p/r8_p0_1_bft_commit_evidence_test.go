package p2p

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

type r8DynamicCluster struct {
	kps        []*ncrypto.KeyPair
	vs         *ledger.ValidatorSet
	nodes      []*PeerNode
	nodeByAddr map[ncrypto.Address]*PeerNode
	kpByAddr   map[ncrypto.Address]*ncrypto.KeyPair
	simNow     *atomic.Int64
	sched      ledger.EpochSchedule
	policy     protocol.NichePolicy
	balances   map[ncrypto.Address]uint64
}

func newR8DynamicCluster(t *testing.T, tag string, startUnix int64) *r8DynamicCluster {
	t.Helper()
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	kps := make([]*ncrypto.KeyPair, 4)
	vals := make([]ledger.Validator, 4)
	kpByAddr := make(map[ncrypto.Address]*ncrypto.KeyPair, 4)
	balances := make(map[ncrypto.Address]uint64, 4)
	for i := 0; i < 4; i++ {
		kp := p2pSecKey(t, fmt.Sprintf("%s-v%d", tag, i))
		kps[i] = kp
		kpByAddr[kp.Address] = kp
		vals[i] = ledger.Validator{
			Address:     kp.Address,
			PubKey:      kp.PublicKeyBytes(),
			VotingPower: 100 * protocol.NoetsPerNOE,
		}
		balances[kp.Address] = 500 * protocol.NoetsPerNOE
	}
	vs, err := ledger.NewValidatorSet(vals)
	if err != nil {
		t.Fatal(err)
	}
	simNow := &atomic.Int64{}
	simNow.Store(startUnix)
	clockFn := func() time.Time { return time.Unix(simNow.Load(), 0) }

	nodes := make([]*PeerNode, 4)
	nodeByAddr := make(map[ncrypto.Address]*PeerNode, 4)
	for i, kp := range kps {
		ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], balances, testfixtures.NewGenesisUniformBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.EnableDynamicStakedBFT(); err != nil {
			t.Fatal(err)
		}
		pn := NewPeerNode(fmt.Sprintf("%s-%d", tag, i), ch)
		pn.SetValidatorKey(kp)
		if err := pn.InitSignStatePath(filepath.Join(t.TempDir(), "priv_validator_state.json"), 0); err != nil {
			t.Fatal(err)
		}
		pn.NowFunc = clockFn
		pn.PBTSPrecision = DefaultPBTSPrecision
		pn.PBTSMsgDelay = DefaultPBTSMsgDelay
		pn.DisableAutoTimers = true
		pn.BuildExamPayload = func(epoch uint64, hCommitTs int64, futureBlockHash ncrypto.Hash) (*ledger.BlockExamPayload, error) {
			canary := make([]uint32, 32)
			full := make([]uint32, 256)
			for k := range canary {
				canary[k] = uint32(k % 4)
			}
			for k := range full {
				full[k] = uint32((k + int(epoch)) % 4)
			}
			return &ledger.BlockExamPayload{
				Name:         fmt.Sprintf("r8-p0-1-ep%d-exam", epoch),
				CanaryTokens: canary,
				FullTokens:   full,
			}, nil
		}
		if err := pn.Start("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pn.Close() })
		nodes[i] = pn
		nodeByAddr[kp.Address] = pn
	}
	for i := 0; i < 4; i++ {
		for j := i + 1; j < 4; j++ {
			if err := nodes[i].Connect(nodes[j].Addr()); err != nil {
				t.Fatal(err)
			}
		}
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range nodes {
			if n.PeerCount() < 3 {
				return false
			}
		}
		return true
	}, "all 4 dynamic BFT validators meshed")

	return &r8DynamicCluster{
		kps:        kps,
		vs:         vs,
		nodes:      nodes,
		nodeByAddr: nodeByAddr,
		kpByAddr:   kpByAddr,
		simNow:     simNow,
		sched:      sched,
		policy:     policy,
		balances:   balances,
	}
}

func (c *r8DynamicCluster) proposeNextHeight(t *testing.T, ts int64) *ledger.Block {
	t.Helper()
	c.simNow.Store(ts)
	c.nodes[0].chainMu.RLock()
	nextH := c.nodes[0].Chain.Height() + 1
	curVS := c.nodes[0].Chain.Validators()
	tipHash := c.nodes[0].Chain.TipHash()
	c.nodes[0].chainMu.RUnlock()

	prop, err := curVS.ProposerForRound(nextH, 0, tipHash)
	if err != nil {
		t.Fatalf("ProposerForRound(%d): %v", nextH, err)
	}
	propNode := c.nodeByAddr[prop.Address]
	blk, err := propNode.ProposeBFTBlockOverP2PForRound(0, ts, 4*time.Second)
	if err != nil {
		t.Fatalf("ProposeBFTBlockOverP2PForRound(h=%d): %v", nextH, err)
	}
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range c.nodes {
			if n.FatalError() != nil {
				t.Fatalf("unexpected fatal consensus error on %s: %v", n.ID, n.FatalError())
			}
			if n.Height() < nextH {
				return false
			}
		}
		return true
	}, fmt.Sprintf("all 4 nodes committed height %d", nextH))
	return blk
}

// TestR8_P0_1_DynamicBFTEquivocationContinuesAndSlashesWithin3Blocks verifies
// Round-8 P0 #1: in a live 4-validator dynamic BFT cluster, when one validator
// double-signs, commitWithQC preserves Block.Evidence via cand.Clone(), the
// chain NEVER halts, the equivocator is slashed within 3 blocks, and all nodes
// converge on bit-identical BlockHashes and StateRoots.
func TestR8_P0_1_DynamicBFTEquivocationContinuesAndSlashesWithin3Blocks(t *testing.T) {
	const t0 int64 = 1796900000
	cl := newR8DynamicCluster(t, "r8-p0-1-dyn", t0)

	// Height 1: all 4 validators stake 100 NOE each so every validator has live
	// slashable stake under EnableDynamicStakedBFT().
	stakeAmt := 100 * protocol.NoetsPerNOE
	for _, kp := range cl.kps {
		tx, err := ledger.NewValidatorStakeTx(kp, stakeAmt, ledger.DefaultMinMempoolFeeNoets, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range cl.nodes {
			n.chainMu.Lock()
			if err := n.Chain.SubmitTx(tx); err != nil {
				n.chainMu.Unlock()
				t.Fatalf("SubmitTx stake on %s: %v", n.ID, err)
			}
			n.chainMu.Unlock()
		}
	}

	ts := t0
	for h := uint64(1); h <= 3; h++ {
		ts += 10
		cl.proposeNextHeight(t, ts)
	}

	// Verify all 4 validators hold 100 NOE active slashable stake by height 3.
	offender := cl.kps[3]
	cl.nodes[0].chainMu.RLock()
	if got := cl.nodes[0].Chain.ValidatorStakeOf(offender.Address); got != stakeAmt {
		cl.nodes[0].chainMu.RUnlock()
		t.Fatalf("expected offender stake %d before equivocation, got %d", stakeAmt, got)
	}
	genHash := cl.nodes[0].Chain.GenesisHash()
	cl.nodes[0].chainMu.RUnlock()

	// Equivocation event at committed height 3: offender signs two conflicting
	// prevotes for (GenesisHash, h=3, r=0) and broadcasts both to honest peers.
	eqHeight := uint64(3)
	hashA := ncrypto.DomainHash("r8-p0-1-eq", []byte("block-A"))
	hashB := ncrypto.DomainHash("r8-p0-1-eq", []byte("block-B"))
	vA, err := ledger.SignPrevote(offender, genHash, eqHeight, 0, hashA)
	if err != nil {
		t.Fatal(err)
	}
	vB, err := ledger.SignPrevote(offender, genHash, eqHeight, 0, hashB)
	if err != nil {
		t.Fatal(err)
	}
	ev := &ledger.EquivocationEvidence{
		GenesisHash:    genHash,
		Height:         eqHeight,
		Round:          0,
		VoteType:       ledger.VoteTypePrevote,
		BlockHashA:     hashA,
		BlockHashB:     hashB,
		OffenderPubKey: offender.PublicKeyBytes(),
		VoteA:          vA,
		VoteB:          vB,
	}
	// Inject via P2P evidence gossip from node 0 so every validator's EvidencePool
	// receives the evidence over the wire before proposing height 4.
	cl.nodes[0].submitAndBroadcastEquivocation(ev)
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range cl.nodes {
			n.chainMu.RLock()
			cnt := len(n.Chain.PendingEvidence())
			n.chainMu.RUnlock()
			if cnt == 0 {
				return false
			}
		}
		return true
	}, "all 4 nodes received equivocation evidence via P2P gossip")

	// Continue producing blocks 4, 5, 6 (3 blocks after height 3).
	// Before Round-8 P0 #1 fix, block 4 dropped Block.Evidence inside commitWithQC
	// and silently halted the entire network forever!
	var slashedHeight uint64
	for h := uint64(4); h <= 6; h++ {
		ts += 10
		blk := cl.proposeNextHeight(t, ts)
		if len(blk.Evidence) > 0 && slashedHeight == 0 {
			slashedHeight = blk.Header.Height
		}
	}

	if slashedHeight == 0 || slashedHeight > eqHeight+3 {
		t.Fatalf("expected equivocation evidence included and slashed within 3 blocks (<=%d), got slashedHeight=%d", eqHeight+3, slashedHeight)
	}

	// Verify offender is slashed (0 remaining stake, >= 90% burned) and all 4 nodes
	// agree bit-for-bit on every committed height 1..6.
	ref := cl.nodes[0]
	ref.chainMu.RLock()
	refStake := ref.Chain.ValidatorStakeOf(offender.Address)
	refBurned := ref.Chain.TotalBurned()
	refTipHash := ref.Chain.TipHash()
	refStateRoot := ref.Chain.Tip().Header.StateRoot
	ref.chainMu.RUnlock()

	if refStake != 0 {
		t.Fatalf("expected offender stake 0 after slashing, got %d", refStake)
	}
	minBurn := (stakeAmt * 9_000) / 10_000 // 90% burn
	if refBurned < minBurn {
		t.Fatalf("expected burned >= %d (90%% of slashed stake), got %d", minBurn, refBurned)
	}
	for _, n := range cl.nodes[1:] {
		n.chainMu.RLock()
		if n.Chain.TipHash() != refTipHash || n.Chain.Tip().Header.StateRoot != refStateRoot {
			n.chainMu.RUnlock()
			t.Fatalf("node %s diverged: tip=%s sr=%s != ref tip=%s sr=%s",
				n.ID, n.Chain.TipHash().Short(), n.Chain.Tip().Header.StateRoot.Short(), refTipHash.Short(), refStateRoot.Short())
		}
		if n.Chain.ValidatorStakeOf(offender.Address) != 0 {
			n.chainMu.RUnlock()
			t.Fatalf("node %s still shows non-zero stake for slashed offender", n.ID)
		}
		n.chainMu.RUnlock()
	}
}

// TestR8_P0_1_FatalStopOnCommittedBlockApplyFailure verifies CometBFT fatal-stop
// semantics: when a block that already obtained +2/3 precommits fails ApplyBlock,
// commitWithQC MUST NOT silently return nil — it returns ErrFatalConsensusCommit,
// fires OnFatalConsensusError, closes p.closed, and halts all subsequent BFT calls.
func TestR8_P0_1_FatalStopOnCommittedBlockApplyFailure(t *testing.T) {
	const t0 int64 = 1796910000
	sched := ledger.DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())

	v0 := p2pSecKey(t, "r8-p0-1-fatal-v0")
	vs, err := ledger.NewValidatorSet([]ledger.Validator{
		{Address: v0.Address, PubKey: v0.PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ledger.NewChainWithCommittee(sched, policy, v0, map[ncrypto.Address]uint64{
		v0.Address: 200 * protocol.NoetsPerNOE,
	}, testfixtures.NewGenesisUniformBrain(), vs)
	if err != nil {
		t.Fatal(err)
	}

	pn := NewPeerNode("fatal-node", ch)
	pn.SetValidatorKey(v0)
	if err := pn.InitSignStatePath(filepath.Join(t.TempDir(), "priv_validator_state.json"), 0); err != nil {
		t.Fatal(err)
	}
	var hookErr atomic.Pointer[error]
	pn.OnFatalConsensusError = func(e error) {
		hookErr.Store(&e)
	}
	if err := pn.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pn.Close() })

	cand, err := ch.BuildCandidateBlock(v0, t0+10)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an unrecoverable committed-block apply mismatch (e.g. non-zero
	// EvidenceHash with missing Evidence slice or corrupted StateRoot).
	tampered := cand.Clone()
	tampered.Header.StateRoot[0] ^= 0xFF
	badHash := tampered.Hash()
	vote, err := ledger.SignPrecommit(v0, ch.GenesisHash(), tampered.Header.Height, 0, badHash)
	if err != nil {
		t.Fatal(err)
	}
	qc := &ledger.QuorumCertificate{
		Height:    tampered.Header.Height,
		Round:     0,
		BlockHash: badHash,
		Votes:     []ledger.CommitVote{vote},
	}

	blk, cerr := pn.commitWithQC(tampered, qc)
	if blk != nil {
		t.Fatalf("expected nil block on fatal apply failure")
	}
	if !errors.Is(cerr, ErrFatalConsensusCommit) {
		t.Fatalf("expected ErrFatalConsensusCommit from commitWithQC, got %v", cerr)
	}
	if !errors.Is(pn.FatalError(), ErrFatalConsensusCommit) {
		t.Fatalf("expected FatalError() to wrap ErrFatalConsensusCommit, got %v", pn.FatalError())
	}
	if pErr := hookErr.Load(); pErr == nil || !errors.Is(*pErr, ErrFatalConsensusCommit) {
		t.Fatalf("expected OnFatalConsensusError to fire with ErrFatalConsensusCommit, got %v", pErr)
	}
	select {
	case <-pn.closed:
	default:
		t.Fatalf("expected pn.closed to be closed immediately after fatal commit failure")
	}
	if _, perr := pn.ProposeBFTBlockOverP2PForRound(0, t0+20, time.Second); !errors.Is(perr, ErrFatalConsensusCommit) {
		t.Fatalf("expected subsequent ProposeBFTBlockOverP2PForRound to fail with ErrFatalConsensusCommit, got %v", perr)
	}
}

type p2pReplayBlockDigest struct {
	Height             uint64 `json:"height"`
	Epoch              uint64 `json:"epoch"`
	BlockHash          string `json:"block_hash"`
	StateRoot          string `json:"state_root"`
	ValidatorsHash     string `json:"validators_hash"`
	NextValidatorsHash string `json:"next_validators_hash"`
	TxRoot             string `json:"tx_root"`
	EvidenceHash       string `json:"evidence_hash"`
	EvidenceCount      int    `json:"evidence_count"`
	TotalBurned        uint64 `json:"total_burned"`
	Circulating        uint64 `json:"circulating"`
}

type p2pCommitReplayReport struct {
	Schema      string                 `json:"schema"`
	Description string                 `json:"description,omitempty"`
	GOOS        string                 `json:"goos,omitempty"`
	GOARCH      string                 `json:"goarch,omitempty"`
	GenesisHash string                 `json:"genesis_hash"`
	PolicyHash  string                 `json:"policy_hash"`
	Blocks      []p2pReplayBlockDigest `json:"blocks"`
}

// TestR8_P0_1_P2PCommitPathAndWireReplayDeterminism verifies Round-8 P0 #1:
// builds a deterministic 6-block dynamic BFT sequence through the REAL p2p
// commit path (ProposeBFTBlockOverP2PForRound + commitWithQC) including a live
// Block.Evidence equivocation-slashing block, round-trips EVERY block through
// EncodeBlock -> DecodeBlock (wire codec), replays the wire-decoded blocks on a
// fresh ledger.Chain, and verifies bit-exact StateRoot parity against the
// committed cross-platform golden file p2p/testdata/p2p_commit_replay_golden.json.
func TestR8_P0_1_P2PCommitPathAndWireReplayDeterminism(t *testing.T) {
	const t0 int64 = 1796920000
	cl := newR8DynamicCluster(t, "r8-p0-1-replay", t0)

	stakeAmt := 100 * protocol.NoetsPerNOE
	for _, kp := range cl.kps {
		tx, err := ledger.NewValidatorStakeTx(kp, stakeAmt, ledger.DefaultMinMempoolFeeNoets, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range cl.nodes {
			n.chainMu.Lock()
			if err := n.Chain.SubmitTx(tx); err != nil {
				n.chainMu.Unlock()
				t.Fatal(err)
			}
			n.chainMu.Unlock()
		}
	}
	txXfer, err := ledger.NewTransferTx(cl.kps[0], cl.kps[1].Address, 15*protocol.NoetsPerNOE, ledger.DefaultMinMempoolFeeNoets, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range cl.nodes {
		n.chainMu.Lock()
		if err := n.Chain.SubmitTx(txXfer); err != nil {
			n.chainMu.Unlock()
			t.Fatal(err)
		}
		n.chainMu.Unlock()
	}

	ts := t0
	for h := uint64(1); h <= 3; h++ {
		ts += 10
		cl.proposeNextHeight(t, ts)
	}

	// Deterministic equivocation by v3 at height 3, delivered over P2P MsgEvidence.
	offender := cl.kps[3]
	cl.nodes[0].chainMu.RLock()
	genHash := cl.nodes[0].Chain.GenesisHash()
	cl.nodes[0].chainMu.RUnlock()
	hashA := ncrypto.DomainHash("r8-p0-1-replay-eq", []byte("A"))
	hashB := ncrypto.DomainHash("r8-p0-1-replay-eq", []byte("B"))
	vA, err := ledger.SignPrevote(offender, genHash, 3, 0, hashA)
	if err != nil {
		t.Fatal(err)
	}
	vB, err := ledger.SignPrevote(offender, genHash, 3, 0, hashB)
	if err != nil {
		t.Fatal(err)
	}
	ev := &ledger.EquivocationEvidence{
		GenesisHash:    genHash,
		Height:         3,
		Round:          0,
		VoteType:       ledger.VoteTypePrevote,
		BlockHashA:     hashA,
		BlockHashB:     hashB,
		OffenderPubKey: offender.PublicKeyBytes(),
		VoteA:          vA,
		VoteB:          vB,
	}
	cl.nodes[0].submitAndBroadcastEquivocation(ev)
	waitExamCond(t, 3*time.Second, func() bool {
		for _, n := range cl.nodes {
			n.chainMu.RLock()
			cnt := len(n.Chain.PendingEvidence())
			n.chainMu.RUnlock()
			if cnt == 0 {
				return false
			}
		}
		return true
	}, "all 4 replay nodes received equivocation evidence")

	for h := uint64(4); h <= 6; h++ {
		ts += 10
		cl.proposeNextHeight(t, ts)
	}

	// Wire-encode EVERY committed block 1..6 via EncodeBlock -> DecodeBlock and
	// replay onto a clean ledger.Chain, asserting bit-exact consensus determinism.
	wireBlocks := make([]*ledger.Block, 0, 6)
	var evidenceBlocks int
	cl.nodes[0].chainMu.RLock()
	for h := uint64(1); h <= 6; h++ {
		blk, ok := cl.nodes[0].Chain.BlockAt(h)
		if !ok {
			cl.nodes[0].chainMu.RUnlock()
			t.Fatalf("missing block %d", h)
		}
		raw, err := EncodeBlock(blk)
		if err != nil {
			cl.nodes[0].chainMu.RUnlock()
			t.Fatalf("EncodeBlock(%d): %v", h, err)
		}
		dec, err := DecodeBlock(raw)
		if err != nil {
			cl.nodes[0].chainMu.RUnlock()
			t.Fatalf("DecodeBlock(%d): %v", h, err)
		}
		if len(dec.Evidence) > 0 {
			evidenceBlocks++
		}
		wireBlocks = append(wireBlocks, dec)
	}
	cl.nodes[0].chainMu.RUnlock()
	if evidenceBlocks == 0 {
		t.Fatalf("expected at least one wire-decoded evidence block in p2p commit replay fixture")
	}

	replayChain, err := ledger.NewChainWithCommittee(cl.sched, cl.policy, cl.kps[0], cl.balances, testfixtures.NewGenesisUniformBrain(), cl.vs)
	if err != nil {
		t.Fatal(err)
	}
	if err := replayChain.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}

	snap := func(c *ledger.Chain, blk *ledger.Block) p2pReplayBlockDigest {
		return p2pReplayBlockDigest{
			Height:             blk.Header.Height,
			Epoch:              blk.Header.Epoch,
			BlockHash:          blk.Hash().Hex(),
			StateRoot:          blk.Header.StateRoot.Hex(),
			ValidatorsHash:     blk.Header.ValidatorsHash.Hex(),
			NextValidatorsHash: blk.Header.NextValidatorsHash.Hex(),
			TxRoot:             blk.Header.TxRoot.Hex(),
			EvidenceHash:       blk.Header.EvidenceHash.Hex(),
			EvidenceCount:      len(blk.Evidence),
			TotalBurned:        c.TotalBurned(),
			Circulating:        c.CirculatingSupply(),
		}
	}

	genBlk, _ := replayChain.BlockAt(0)
	report := p2pCommitReplayReport{
		Schema:      "noegesis-p2p-commit-replay-golden/v1",
		Description: "Deterministic 6-block dynamic BFT P2P commitWithQC + wire EncodeBlock/DecodeBlock replay fixture including a live Block.Evidence equivocation-slashing block (Round-8 P0 #1)",
		GOOS:        runtime.GOOS,
		GOARCH:      runtime.GOARCH,
		GenesisHash: replayChain.GenesisHash().Hex(),
		PolicyHash:  cl.policy.PolicyHash().Hex(),
		Blocks:      []p2pReplayBlockDigest{snap(replayChain, genBlk)},
	}

	for _, blk := range wireBlocks {
		if err := replayChain.ApplyBlock(blk); err != nil {
			t.Fatalf("replay ApplyBlock(%d) after wire DecodeBlock failed: %v", blk.Header.Height, err)
		}
		report.Blocks = append(report.Blocks, snap(replayChain, blk))
	}

	// Verify bit-exact parity with live cluster tip.
	cl.nodes[0].chainMu.RLock()
	liveSR := cl.nodes[0].Chain.Tip().Header.StateRoot
	liveTip := cl.nodes[0].Chain.TipHash()
	cl.nodes[0].chainMu.RUnlock()
	if replayChain.Tip().Header.StateRoot != liveSR || replayChain.TipHash() != liveTip {
		t.Fatalf("wire replay diverged from live p2p cluster: tip=%s sr=%s != live tip=%s sr=%s",
			replayChain.TipHash().Short(), replayChain.Tip().Header.StateRoot.Short(), liveTip.Short(), liveSR.Short())
	}

	goldenPath := filepath.Join("testdata", "p2p_commit_replay_golden.json")
	if os.Getenv("UPDATE_P2P_REPLAY_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		toWrite := report
		toWrite.GOOS = ""
		toWrite.GOARCH = ""
		raw, err := json.MarshalIndent(toWrite, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	rawGolden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read %s: %v", goldenPath, err)
	}
	var golden p2pCommitReplayReport
	if err := json.Unmarshal(rawGolden, &golden); err != nil {
		t.Fatalf("parse %s: %v", goldenPath, err)
	}
	if report.GenesisHash != golden.GenesisHash || report.PolicyHash != golden.PolicyHash {
		t.Fatalf("genesis/policy mismatch vs golden: got (%s,%s) want (%s,%s)",
			report.GenesisHash, report.PolicyHash, golden.GenesisHash, golden.PolicyHash)
	}
	if len(report.Blocks) != len(golden.Blocks) {
		t.Fatalf("block count mismatch: got %d want %d", len(report.Blocks), len(golden.Blocks))
	}
	for i := range golden.Blocks {
		if report.Blocks[i] != golden.Blocks[i] {
			t.Fatalf("height %d drift vs p2p commit replay golden:\n got:  %+v\n want: %+v",
				i, report.Blocks[i], golden.Blocks[i])
		}
	}

	if outPath := os.Getenv("NOEGESIS_P2P_REPLAY_REPORT_OUT"); outPath != "" {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			t.Fatal(err)
		}
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outPath, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
