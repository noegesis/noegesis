// Package node provides a zero-dependency local Noegesis Devnet node wrapping
// the Fast Layer post-quantum blockchain, Slow Layer 7-stage evolutionary engine,
// HTTP JSON API, and embedded real-time epoch dashboard.
package node

import (
	"errors"
	"fmt"
	"sync"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/sim"
)

const DefaultBaseFee uint64 = 1_000 // 1,000 noets burned per fast-layer tx

var (
	ErrUnknownAccount = errors.New("node: unknown demo account name")
	ErrUnknownBrain   = errors.New("node: unknown brain preset")
)

// PendingSubmission remembers a demo miner's pre-cutoff secret (brain + nonce)
// so it can be revealed cleanly during Stage 3 (H_exam, H_reveal].
type PendingSubmission struct {
	MinerName string
	Epoch     uint64
	Brain     *evalvm.Brain
	Nonce     [ncrypto.NonceSize]byte
	ForgeLoss bool // If true, lies about ClaimedFullLoss to demonstrate bisection challenge
}

// DevnetNode runs a single-process interactive Noegesis blockchain node.
type DevnetNode struct {
	mu       sync.RWMutex
	Chain    *ledger.Chain
	Proposer *ncrypto.KeyPair
	Accounts map[string]*ncrypto.KeyPair
	AccOrder []string

	// Latest post-cutoff exams keyed by epoch (populated strictly at H_exam)
	CanaryExams map[uint64]*evalvm.Exam
	FullExams   map[uint64]*evalvm.Exam

	// Off-chain miner secret store for interactive demo reveals
	Pending map[string]*PendingSubmission // key: "<epoch>:<minerName>"

	BaseTime int64
}

func devnetKey(label string) (*ncrypto.KeyPair, error) {
	return ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis/v0/devnet-key", []byte(label)))
}

// NewDevnetNode initializes a fresh local devnet at Height 0 (Epoch 1) with
// deterministic ML-DSA-65 accounts and a 10-block epoch schedule.
func NewDevnetNode() (*DevnetNode, error) {
	proposer, err := devnetKey("proposer")
	if err != nil {
		return nil, err
	}

	names := []string{"Alice", "Carol", "Eve", "Spammer", "Mallory", "VerifierBob"}
	accounts := make(map[string]*ncrypto.KeyPair, len(names))
	genesisBalances := make(map[ncrypto.Address]uint64, len(names))
	for _, n := range names {
		kp, err := devnetKey(n)
		if err != nil {
			return nil, err
		}
		accounts[n] = kp
		genesisBalances[kp.Address] = 1_000 * protocol.NoetsPerNOE
	}

	node := &DevnetNode{
		Proposer:    proposer,
		Accounts:    accounts,
		AccOrder:    names,
		CanaryExams: make(map[uint64]*evalvm.Exam),
		FullExams:   make(map[uint64]*evalvm.Exam),
		Pending:     make(map[string]*PendingSubmission),
		BaseTime:    time.Now().Unix(),
	}

	examProvider := func(epoch uint64, futureBlockHash ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
		// Deterministically rotate starting token from futureBlockHash while keeping cyclic structure
		start := uint32(futureBlockHash[0] & 3)
		canaryToks := make([]uint32, 6)
		for i := range canaryToks {
			canaryToks[i] = (start + uint32(i)) & 3
		}
		fullToks := make([]uint32, 17)
		for i := range fullToks {
			fullToks[i] = (start + uint32(i)) & 3
		}
		canary := &evalvm.Exam{Name: fmt.Sprintf("ep%d-canary", epoch), Tokens: canaryToks}
		full := &evalvm.Exam{Name: fmt.Sprintf("ep%d-reality", epoch), Tokens: fullToks}
		node.CanaryExams[epoch] = canary
		node.FullExams[epoch] = full
		return canary, full, nil
	}

	chain, err := ledger.NewChain(
		ledger.DefaultTestnetSchedule(),
		protocol.DefaultEdgePolicy(),
		proposer,
		genesisBalances,
		sim.NewGenesisUniformBrain(),
		examProvider,
	)
	if err != nil {
		return nil, err
	}
	node.Chain = chain
	return node, nil
}

// ProduceBlocks seals n consecutive Fast Layer blocks (1 <= n <= 50).
func (n *DevnetNode) ProduceBlocks(count int) ([]*ledger.Block, error) {
	if count < 1 {
		count = 1
	}
	if count > 50 {
		count = 50
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	produced := make([]*ledger.Block, 0, count)
	for i := 0; i < count; i++ {
		ts := n.BaseTime + int64(n.Chain.Height()+1)
		blk, err := n.Chain.ProduceBlock(n.Proposer, ts)
		if err != nil {
			return produced, err
		}
		produced = append(produced, blk)
	}
	return produced, nil
}

// SubmitTransfer creates, signs (ML-DSA-65), and queues a fast-layer transfer.
func (n *DevnetNode) SubmitTransfer(fromName, toName string, amountNoets uint64) (ncrypto.Hash, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	fromKP, ok := n.Accounts[fromName]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownAccount, fromName)
	}
	toKP, ok := n.Accounts[toName]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownAccount, toName)
	}
	nonce := n.nextMempoolNonce(fromKP.Address)
	tx, err := ledger.NewTransferTx(fromKP, toKP.Address, amountNoets, DefaultBaseFee, nonce)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		return ncrypto.Hash{}, err
	}
	return tx.ID(), nil
}

// SubmitDemoCommit signs and queues a Stage 1 blind commitment for a named preset brain.
// Valid presets: "bigram", "recurrent", "spam", "fraud", "tweak".
func (n *DevnetNode) SubmitDemoCommit(minerName, brainPreset string) (ncrypto.Hash, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	kp, ok := n.Accounts[minerName]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownAccount, minerName)
	}
	var brain *evalvm.Brain
	var forge bool
	switch brainPreset {
	case "bigram":
		brain = sim.NewBigramBrain()
	case "recurrent":
		brain = sim.NewRecurrentGatedBrain()
	case "spam":
		brain = sim.NewSpamGarbageBrain()
	case "tweak":
		brain = sim.NewTrivialTweakBrain()
	case "fraud":
		brain = sim.NewGenesisUniformBrain()
		brain.Name = "Forged-Fraud-Claim"
		forge = true
	default:
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownBrain, brainPreset)
	}

	ep := n.Chain.ActiveEpoch.Epoch
	tier := n.Chain.Policy.Tier.TierID
	nonce := ncrypto.DomainHash("devnet-commit-nonce", []byte(fmt.Sprintf("%d:%s:%s", ep, minerName, brainPreset)))
	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  kp.Address,
		Tier:       tier,
		Epoch:      ep,
		ArchHash:   brain.ArchHash(),
		WeightRoot: brain.WeightRoot(),
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(kp, tier, ep, n.Chain.Policy.MinBondNoets, commitHash)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	tx, err := ledger.NewCommitTx(kp, sc, DefaultBaseFee, n.nextMempoolNonce(kp.Address))
	if err != nil {
		return ncrypto.Hash{}, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		return ncrypto.Hash{}, err
	}

	key := fmt.Sprintf("%d:%s", ep, minerName)
	n.Pending[key] = &PendingSubmission{
		MinerName: minerName,
		Epoch:     ep,
		Brain:     brain,
		Nonce:     nonce,
		ForgeLoss: forge,
	}
	return tx.ID(), nil
}

// SubmitDemoReveal signs and queues a Stage 3 reveal for a miner who committed in this epoch.
func (n *DevnetNode) SubmitDemoReveal(minerName string) (ncrypto.Hash, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	kp, ok := n.Accounts[minerName]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownAccount, minerName)
	}
	ep := n.Chain.ActiveEpoch.Epoch
	key := fmt.Sprintf("%d:%s", ep, minerName)
	pend, ok := n.Pending[key]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("node: no pending pre-cutoff commitment for %s in epoch %d", minerName, ep)
	}
	canary, ok1 := n.CanaryExams[ep]
	full, ok2 := n.FullExams[ep]
	if !ok1 || !ok2 {
		return ncrypto.Hash{}, fmt.Errorf("node: epoch %d exam not yet finalized (wait until H_exam)", ep)
	}

	cRes, err := evalvm.Evaluate(pend.Brain, canary, n.Chain.Policy.Tier)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	fRes, err := evalvm.Evaluate(pend.Brain, full, n.Chain.Policy.Tier)
	if err != nil {
		return ncrypto.Hash{}, err
	}

	claimedLoss := fRes.LossInt64
	claimedRoot := fRes.TraceRoot
	claimedSteps := fRes.StepCheckpoints
	if pend.ForgeLoss {
		claimedLoss = 1_500
		forged := append([]ncrypto.Hash(nil), fRes.StepCheckpoints...)
		for i := 5; i < len(forged); i++ {
			forged[i][0] ^= 0xCC
		}
		claimedSteps = forged
		claimedRoot = forged[len(forged)-1]
	}

	rev, err := protocol.SignReveal(kp, n.Chain.Policy.Tier.TierID, ep, pend.Brain, pend.Nonce, cRes.LossInt64, claimedLoss, claimedRoot, claimedSteps)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	tx, err := ledger.NewRevealTx(kp, rev, DefaultBaseFee, n.nextMempoolNonce(kp.Address))
	if err != nil {
		return ncrypto.Hash{}, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		return ncrypto.Hash{}, err
	}
	return tx.ID(), nil
}

// SubmitDemoChallenge signs and queues a Stage 6 O(log T) bisection fraud challenge.
func (n *DevnetNode) SubmitDemoChallenge(challengerName string) (ncrypto.Hash, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	kp, ok := n.Accounts[challengerName]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownAccount, challengerName)
	}
	ep := n.Chain.ActiveEpoch.Epoch
	tx, err := ledger.NewChallengeTx(kp, ep, n.Chain.Policy.Tier.TierID, DefaultBaseFee, n.nextMempoolNonce(kp.Address))
	if err != nil {
		return ncrypto.Hash{}, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		return ncrypto.Hash{}, err
	}
	return tx.ID(), nil
}

func (n *DevnetNode) nextMempoolNonce(addr ncrypto.Address) uint64 {
	nonce := n.Chain.NextNonce(addr)
	for _, tx := range n.Chain.Mempool {
		if tx.Sender == addr {
			nonce++
		}
	}
	return nonce
}
