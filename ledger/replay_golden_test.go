package ledger

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

type replayBlockDigest struct {
	Height             uint64 `json:"height"`
	Epoch              uint64 `json:"epoch"`
	BlockHash          string `json:"block_hash"`
	StateRoot          string `json:"state_root"`
	ValidatorsHash     string `json:"validators_hash"`
	NextValidatorsHash string `json:"next_validators_hash"`
	TxRoot             string `json:"tx_root"`
	EvidenceHash       string `json:"evidence_hash"`
	ExamRoot           string `json:"exam_root"`
	BaselineArchHash   string `json:"baseline_arch_hash"`
	BaselineWeightRoot string `json:"baseline_weight_root"`
	TotalMinted        uint64 `json:"total_minted"`
	TotalBurned        uint64 `json:"total_burned"`
	Circulating        uint64 `json:"circulating"`
}

type deterministicReplayReport struct {
	Schema      string              `json:"schema"`
	Description string              `json:"description,omitempty"`
	GOOS        string              `json:"goos,omitempty"`
	GOARCH      string              `json:"goarch,omitempty"`
	GenesisHash string              `json:"genesis_hash"`
	PolicyHash  string              `json:"policy_hash"`
	Blocks      []replayBlockDigest `json:"blocks"`
}

// buildCanonicalReplayFixture deterministically builds a 12-block Wire v9 BFT
// block sequence exercising every consensus state transition:
//   - Genesis 3-validator BFT committee + dynamic staking + DAS
//   - TxTransfer, TxValidatorStake (H+2 pipeline + ProposerPriority), TxValidatorUnstake (unbonding queue)
//   - TxCommit (bonded) + TxBootstrapCommit (zero-bond micro-PoW free slot)
//   - BlockExamPayload at H_exam+1 + Block.Evidence double-sign slashing (90% burn / 10% proposer)
//   - TxReveal (pure-integer evalvm + canary screening + deterministic ranking)
//   - H_final Open-Source Ratchet + SPEC-005 Mint + bond return + Epoch 2 transition + CASStore GC
func buildCanonicalReplayFixture(t *testing.T) (*Chain, []*Block) {
	t.Helper()

	mustKey := func(label string) *ncrypto.KeyPair {
		kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis/p1-11/replay-golden", []byte(label)))
		if err != nil {
			t.Fatalf("key %s: %v", label, err)
		}
		return kp
	}

	val1 := mustKey("val1")
	val2 := mustKey("val2")
	val3 := mustKey("val3")
	alice := mustKey("alice")
	bob := mustKey("bob")
	miner1 := mustKey("miner1")
	miner2 := mustKey("miner2")

	allKPs := map[ncrypto.Address]*ncrypto.KeyPair{
		val1.Address:  val1,
		val2.Address:  val2,
		val3.Address:  val3,
		alice.Address: alice,
	}

	bootVS, err := NewValidatorSet([]Validator{
		{Address: val1.Address, PubKey: val1.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		{Address: val2.Address, PubKey: val2.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
		{Address: val3.Address, PubKey: val3.PublicKeyBytes(), VotingPower: 200 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatalf("NewValidatorSet: %v", err)
	}

	sched := DefaultTestnetSchedule()
	policy := protocol.DefaultEdgePolicy()
	policy.Tier = evalvm.TierEdge()
	policy.SignificanceBatchBytes = 64
	policy.SignificanceMinBatches = 4
	policy.MinBondNoets = 10 * protocol.NoetsPerNOE

	genBalances := map[ncrypto.Address]uint64{
		val1.Address:   500 * protocol.NoetsPerNOE,
		val2.Address:   500 * protocol.NoetsPerNOE,
		val3.Address:   500 * protocol.NoetsPerNOE,
		alice.Address:  500 * protocol.NoetsPerNOE,
		bob.Address:    100 * protocol.NoetsPerNOE,
		miner1.Address: 200 * protocol.NoetsPerNOE,
	}

	newBaseChain := func() *Chain {
		c, err := NewChainWithCommittee(sched, policy, val1, genBalances, testfixtures.NewGenesisUniformBrain(), bootVS)
		if err != nil {
			t.Fatalf("NewChainWithCommittee: %v", err)
		}
		c.EnableDynamicStakedBFT()
		if err := c.EnableDAS(storage.NewCASStore(), 4); err != nil {
			t.Fatalf("EnableDAS: %v", err)
		}
		if err := c.SetGenesisBootstrapDifficultyBits(4); err != nil {
			t.Fatalf("SetGenesisBootstrapDifficultyBits: %v", err)
		}
		return c
	}

	producer := newBaseChain()
	genHash := producer.GenesisHash()

	// Prepare Epoch 1 bonded commit (miner1 -> RecurrentGatedBrain) and free-slot commit (miner2 -> BigramBrain)
	brain1 := testfixtures.NewRecurrentGatedBrain()
	brain2 := testfixtures.NewBigramBrain()
	nonce1 := ncrypto.DomainHash("noegesis/p1-11/replay-nonce", []byte("miner1-ep1"))
	nonce2 := ncrypto.DomainHash("noegesis/p1-11/replay-nonce", []byte("miner2-ep1"))

	ch1 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  miner1.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   brain1.ArchHash(),
		WeightRoot: brain1.WeightRoot(),
		Nonce:      nonce1,
	})
	sc1, err := ncrypto.SignCommitment(miner1, policy.Tier.TierID, 1, policy.MinBondNoets, ch1)
	if err != nil {
		t.Fatal(err)
	}
	txCommit1, err := NewCommitTx(miner1, sc1, DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}

	ch2 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  miner2.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   brain2.ArchHash(),
		WeightRoot: brain2.WeightRoot(),
		Nonce:      nonce2,
	})
	sc2, err := ncrypto.SignCommitment(miner2, policy.Tier.TierID, 1, 0, ch2)
	if err != nil {
		t.Fatal(err)
	}
	reqBits, _, err := producer.ActiveEpochRequiredFreeEntryDifficulty()
	if err != nil {
		t.Fatal(err)
	}
	ticket2 := protocol.MineGenesisTicket(miner2.Address, 1, policy.Tier.TierID, ch2, reqBits)
	txBoot2, err := NewBootstrapCommitTx(miner2, sc2, &ticket2, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Height 1 txs: transfer + validator stake (alice joins committee) + commits
	txTransfer, err := NewTransferTx(alice, bob.Address, 25*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	txStakeVal1, err := NewValidatorStakeTx(val1, 150*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	txStakeVal2, err := NewValidatorStakeTx(val2, 150*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	txStakeVal3, err := NewValidatorStakeTx(val3, 150*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 0)
	if err != nil {
		t.Fatal(err)
	}
	txStakeAlice, err := NewValidatorStakeTx(alice, 200*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range []*Tx{txTransfer, txStakeVal1, txStakeVal2, txStakeVal3, txStakeAlice, txCommit1, txBoot2} {
		if err := producer.SubmitTx(tx); err != nil {
			t.Fatalf("SubmitTx height 1 (%s): %v", tx.Type, err)
		}
	}

	produceBFT := func(ts int64, payload *BlockExamPayload) *Block {
		t.Helper()
		vs := producer.Validators()
		nextH := producer.Height() + 1
		schedProp := mustProposerForHeight(t, vs, nextH, producer.Tip().Hash())
		propKP := allKPs[schedProp.Address]
		if propKP == nil {
			t.Fatalf("missing local key for proposer %s at height %d", schedProp.Address.Short(), nextH)
		}
		signers := make([]*ncrypto.KeyPair, 0, len(vs.Validators))
		for _, v := range vs.Validators {
			if kp := allKPs[v.Address]; kp != nil {
				signers = append(signers, kp)
			}
		}
		blk, err := producer.ProduceBFTBlockWithExam(propKP, signers, ts, payload)
		if err != nil {
			t.Fatalf("ProduceBFTBlockWithExam height %d: %v", nextH, err)
		}
		return blk
	}

	_, _, hExam, _, _ := sched.Bounds(1)
	blocks := make([]*Block, 0, 12)
	ts := int64(1770000000)

	for h := uint64(1); h <= 12; h++ {
		ts += 10

		if h == 2 {
			// Alice partially unstakes -> enters 1-epoch unbonding queue
			txUnstake, err := NewValidatorUnstakeTx(alice, 50*protocol.NoetsPerNOE, DefaultMinMempoolFeeNoets, 2)
			if err != nil {
				t.Fatal(err)
			}
			if err := producer.SubmitTx(txUnstake); err != nil {
				t.Fatalf("SubmitTx unstake: %v", err)
			}
		}

		var payload *BlockExamPayload
		if h == hExam+1 {
			// Deterministic post-cutoff cyclic-pattern exam matching 4-token testfixture brains
			// (RecurrentGatedBrain strongly beats GenesisUniformBrain & BigramBrain).
			toks := make([]uint32, 320)
			for i := range toks {
				toks[i] = uint32(i % 4)
			}
			canary := &evalvm.Exam{Name: "p1-11-golden-canary", Tokens: toks[:64]}
			full := &evalvm.Exam{Name: "p1-11-golden-full", Tokens: toks}
			payload = ExamPayloadFromExams("p1-11-golden-ep1", canary, full)

			// Submit genuine double-sign EquivocationEvidence for val3 at height 4 (within window)
			// so Block.Evidence + EvidenceHash + 90% burn / 10% proposer reward execute at H_exam+1.
			hashA := ncrypto.DomainHash("p1-11-equivocation", []byte("fork-A"))
			hashB := ncrypto.DomainHash("p1-11-equivocation", []byte("fork-B"))
			vA, err := SignBFTVote(val3, genHash, 4, 0, VoteTypePrevote, hashA)
			if err != nil {
				t.Fatal(err)
			}
			vB, err := SignBFTVote(val3, genHash, 4, 0, VoteTypePrevote, hashB)
			if err != nil {
				t.Fatal(err)
			}
			ev := &EquivocationEvidence{
				GenesisHash:    genHash,
				Height:         4,
				Round:          0,
				RoundB:         0,
				VoteType:       VoteTypePrevote,
				BlockHashA:     hashA,
				BlockHashB:     hashB,
				OffenderPubKey: val3.PublicKeyBytes(),
				VoteA:          vA,
				VoteB:          vB,
			}
			if err := producer.SubmitEvidence(ev); err != nil {
				t.Fatalf("SubmitEvidence val3: %v", err)
			}
		}

		if h == hExam+2 {
			// Reveal stage: miner1 & miner2 submit honest deterministic reveals
			submitReveal := func(kp *ncrypto.KeyPair, brain *evalvm.Brain, nonce [ncrypto.NonceSize]byte, fee, txNonce uint64) {
				canEval, err := evalvm.Evaluate(brain, producer.ActiveEpochCanaryExam(), policy.Tier)
				if err != nil {
					t.Fatal(err)
				}
				fullEval, err := evalvm.Evaluate(brain, producer.ActiveEpochFullExam(), policy.Tier)
				if err != nil {
					t.Fatal(err)
				}
				rev, err := protocol.SignReveal(kp, policy.Tier.TierID, 1, brain, nonce, canEval.LossInt64, fullEval.LossInt64, fullEval.TraceRoot, fullEval.StepCheckpoints)
				if err != nil {
					t.Fatal(err)
				}
				txRev, err := NewRevealTx(kp, rev, fee, txNonce)
				if err != nil {
					t.Fatal(err)
				}
				if err := producer.SubmitTx(txRev); err != nil {
					t.Fatalf("SubmitTx reveal: %v", err)
				}
			}
			submitReveal(miner1, brain1, nonce1, DefaultMinMempoolFeeNoets, 1)
			submitReveal(miner2, brain2, nonce2, 0, 1)
		}

		blk := produceBFT(ts, payload)
		blocks = append(blocks, blk)
	}

	// Sanity assertions: make sure our canonical fixture actually exercised minting, slashing, and ratcheting!
	if producer.TotalMinted() == 0 {
		t.Fatalf("canonical replay fixture expected non-zero TotalMinted after Epoch 1 breakthrough")
	}
	if producer.TotalBurned() == 0 {
		t.Fatalf("canonical replay fixture expected non-zero TotalBurned (fees + equivocation slash)")
	}
	if producer.EpochHistoryLen() < 1 {
		t.Fatalf("canonical replay fixture expected finalized Epoch 1 history")
	}
	if producer.ActiveEpochBaseline().Name != brain1.Name {
		t.Fatalf("canonical replay fixture expected ratcheted baseline %q, got %q", brain1.Name, producer.ActiveEpochBaseline().Name)
	}

	return newBaseChain(), blocks
}

func digestFromChainTip(c *Chain) replayBlockDigest {
	blk := c.Tip()
	return replayBlockDigest{
		Height:             blk.Header.Height,
		Epoch:              blk.Header.Epoch,
		BlockHash:          blk.Hash().Hex(),
		StateRoot:          blk.Header.StateRoot.Hex(),
		ValidatorsHash:     blk.Header.ValidatorsHash.Hex(),
		NextValidatorsHash: blk.Header.NextValidatorsHash.Hex(),
		TxRoot:             blk.Header.TxRoot.Hex(),
		EvidenceHash:       blk.Header.EvidenceHash.Hex(),
		ExamRoot:           blk.Header.ExamRoot.Hex(),
		BaselineArchHash:   blk.Header.BaselineArchHash.Hex(),
		BaselineWeightRoot: blk.Header.BaselineWeightRoot.Hex(),
		TotalMinted:        c.TotalMinted(),
		TotalBurned:        c.TotalBurned(),
		Circulating:        c.CirculatingSupply(),
	}
}

// TestP1_11_CrossPlatformDeterministicBlockReplayGolden replays an identical
// 12-block Wire v9 BFT block sequence from Genesis -> Tip on a fresh follower
// chain, verifying bit-for-bit StateRoot and header agreement against the
// committed ledger golden file (ledger/testdata/deterministic_replay_golden.json)
// and optionally exporting the per-platform report for CI cross-OS comparison.
func TestP1_11_CrossPlatformDeterministicBlockReplayGolden(t *testing.T) {
	follower, blocks := buildCanonicalReplayFixture(t)

	got := deterministicReplayReport{
		Schema:      "noegesis/ledger-replay-golden/v1",
		Description: "Cross-platform bit-exact block-by-block StateRoot golden vectors (linux/amd64, linux/arm64, darwin/arm64, darwin/amd64, windows/amd64).",
		GOOS:        runtime.GOOS,
		GOARCH:      runtime.GOARCH,
		GenesisHash: follower.GenesisHash().Hex(),
		PolicyHash:  follower.Policy().PolicyHash().Hex(),
		Blocks:      make([]replayBlockDigest, 0, len(blocks)+1),
	}
	got.Blocks = append(got.Blocks, digestFromChainTip(follower))

	for _, blk := range blocks {
		if err := follower.ApplyBlock(blk.Clone()); err != nil {
			t.Fatalf("follower ApplyBlock height %d: %v", blk.Header.Height, err)
		}
		got.Blocks = append(got.Blocks, digestFromChainTip(follower))
	}

	if err := follower.VerifyChain(); err != nil {
		t.Fatalf("follower VerifyChain failed: %v", err)
	}

	// Optional CI artifact export for cross-platform bit-for-bit comparison.
	if outPath := os.Getenv("NOEGESIS_REPLAY_REPORT_OUT"); outPath != "" {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			t.Fatalf("mkdir replay report dir: %v", err)
		}
		rawOut, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatalf("marshal replay report: %v", err)
		}
		if err := os.WriteFile(outPath, append(rawOut, '\n'), 0o644); err != nil {
			t.Fatalf("write replay report %s: %v", outPath, err)
		}
	}

	goldenPath := filepath.Join("testdata", "deterministic_replay_golden.json")
	if os.Getenv("UPDATE_LEDGER_REPLAY_GOLDEN") == "1" {
		goldenOut := got
		goldenOut.GOOS = ""
		goldenOut.GOARCH = ""
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatalf("mkdir golden dir: %v", err)
		}
		raw, err := json.MarshalIndent(goldenOut, "", "  ")
		if err != nil {
			t.Fatalf("marshal golden: %v", err)
		}
		if err := os.WriteFile(goldenPath, append(raw, '\n'), 0o644); err != nil {
			t.Fatalf("write golden %s: %v", goldenPath, err)
		}
		t.Logf("wrote golden replay vectors to %s (%d blocks)", goldenPath, len(goldenOut.Blocks))
		return
	}

	rawGolden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden file %s: %v", goldenPath, err)
	}
	var want deterministicReplayReport
	if err := json.Unmarshal(rawGolden, &want); err != nil {
		t.Fatalf("unmarshal golden file %s: %v", goldenPath, err)
	}

	if got.GenesisHash != want.GenesisHash {
		t.Fatalf("GenesisHash drift on %s/%s: got %s want %s", runtime.GOOS, runtime.GOARCH, got.GenesisHash, want.GenesisHash)
	}
	if got.PolicyHash != want.PolicyHash {
		t.Fatalf("PolicyHash drift on %s/%s: got %s want %s", runtime.GOOS, runtime.GOARCH, got.PolicyHash, want.PolicyHash)
	}
	if len(got.Blocks) != len(want.Blocks) {
		t.Fatalf("block count mismatch: got %d want %d", len(got.Blocks), len(want.Blocks))
	}
	for i := range want.Blocks {
		if got.Blocks[i] != want.Blocks[i] {
			t.Fatalf("height %d deterministic replay drift on %s/%s:\n  got:  %+v\n  want: %+v",
				i, runtime.GOOS, runtime.GOARCH, got.Blocks[i], want.Blocks[i])
		}
	}
	t.Logf("Cross-platform deterministic replay golden verified on %s/%s: %d blocks (H=0..%d), tip StateRoot=%s",
		runtime.GOOS, runtime.GOARCH, len(got.Blocks), got.Blocks[len(got.Blocks)-1].Height, got.Blocks[len(got.Blocks)-1].StateRoot[:16])
}
