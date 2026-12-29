package ledger

import (
	"bytes"
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/protocol"
)

func TestV11_22_ExecuteMixedBlockAtomically(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 3)
	proposer, miner, recipient := keys[0], keys[1], keys[2]
	bond, committee := v11SWNewChain(t, keys[:1], []uint64{200 * protocol.NoetsPerNOE}, 10, 5000)
	bond.Ledger.Mint(miner.Address, 500*protocol.NoetsPerNOE)
	baseline := testfixtures.NewGenesisUniformBrain()
	epoch, err := protocol.NewEpochEngineV11(1, bond.Policy, bond.Ledger, baseline)
	if err != nil {
		t.Fatal(err)
	}
	state := &ExecutionStateV11{State: StateRootInputV11{
		Bonding: bond, Committee: committee, GenesisDocHash: ncrypto.Hash{1},
		BaselineArchHash: baseline.ArchHash(), BaselineWeightRoot: baseline.WeightRoot(),
	}, Epoch: epoch}
	before := ComputeStateRootV11(state.State)
	state.genesis = ncrypto.Hash{2}
	sc, err := ncrypto.SignCommitment(miner, bond.Policy.Tier.TierID, 1, bond.Policy.MinBondNoets, ncrypto.Hash{3})
	if err != nil {
		t.Fatal(err)
	}
	commit, err := NewCommitTx(miner, sc, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	transfer, err := NewTransferTx(miner, recipient.Address, protocol.NoetsPerNOE, 1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	stake, err := NewValidatorStakeTx(miner, MinValidatorStakeNoets, 1000, 2)
	if err != nil {
		t.Fatal(err)
	}
	pool := NewMempoolV11(state)
	if len(pool.Candidates()) != 0 || pool.PendingCount() != 0 || pool.pool.mp != nil {
		t.Fatal("reading an empty pool must not initialize the index under a shared lock")
	}
	badWitness := commit.Clone()
	badWitness.Signature[0] ^= 1
	if _, _, err := pool.Submit(badWitness); !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("forged commitment: %v", err)
	}
	if _, added, err := pool.Submit(transfer); err != nil || !added || pool.PendingCount() != 0 {
		t.Fatalf("future nonce: %v", err)
	}
	if len(pool.PendingForRelay(1)) != 0 {
		t.Fatal("relay included a transaction behind a nonce gap")
	}
	replacement, err := NewTransferTx(miner, recipient.Address, protocol.NoetsPerNOE, 2000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, added, err := pool.Submit(replacement); err != nil || !added {
		t.Fatalf("replacement: %v", err)
	}
	if _, _, err := pool.Submit(transfer); !errors.Is(err, ErrReplacementUnderpriced) {
		t.Fatalf("underpriced replacement: %v", err)
	}
	for _, tx := range []*Tx{stake, commit} {
		if _, added, err := pool.Submit(tx); err != nil || !added {
			t.Fatalf("admission at nonce %d: %v", tx.Nonce, err)
		}
	}
	relay := pool.PendingForRelay(1)
	if len(relay) != 1 || relay[0].Nonce != 0 || len(pool.PendingForRelay(0)) != 0 {
		t.Fatal("relay ignored the count limit or sender nonce order")
	}
	relay[0].Signature[0] ^= 1
	if !bytes.Equal(pool.PendingForRelay(1)[0].Signature, commit.Signature) {
		t.Fatal("relay snapshot aliased the pending witness")
	}
	candidates := pool.Candidates()
	if len(candidates) != 3 || candidates[0].Nonce != 0 || candidates[1].Fee != replacement.Fee || candidates[2].Nonce != 2 {
		t.Fatal("queued transactions were not promoted in nonce order")
	}
	candidates[0].Signature[0] ^= 1
	if !bytes.Equal(pool.Candidates()[0].Signature, commit.Signature) {
		t.Fatal("candidate snapshot aliased the pending witness")
	}
	var size uint64
	for _, tx := range pool.Candidates() {
		n, err := EstimateTxBytesV11(tx)
		if err != nil {
			t.Fatal(err)
		}
		size += n
	}
	if pool.pool.mp.totalBytes != size || pool.pool.mp.clone().totalBytes != size {
		t.Fatal("incorrect byte accounting after replacement or promotion")
	}
	header := BlockHeaderV11{Height: 1, Epoch: 1, PrevHash: state.genesis, Proposer: proposer.Address,
		EvidenceHash: ComputeEvidenceRootV11(nil), LastCommitHash: EmptyLastCommitHashV11()}
	execute := func(txs ...*Tx) (*ExecutionStateV11, error) {
		h := header
		h.TxCount = uint32(len(txs))
		root, err := ComputeTxRootV11(txs)
		if err != nil {
			t.Fatal(err)
		}
		h.TxRoot = root
		return state.executeBodyV11(h, BlockBodyV11{Txs: txs})
	}
	next, err := execute(commit, transfer, stake)
	if err != nil {
		t.Fatal(err)
	}
	pool.Advance(next)
	if pool.PendingCount() != 0 || pool.pool.mp.totalBytes != 0 || pool.pool.mp.byID.Len() != 0 {
		t.Fatal("certified nonces did not evict all pending witnesses")
	}
	nonce, _ := next.State.Nonces.Get(miner.Address)
	if nonce != 3 || next.State.Bonding.Ledger.BalanceOf(recipient.Address) != protocol.NoetsPerNOE ||
		next.State.Bonding.Ledger.LockedBondOf(miner.Address) != bond.Policy.MinBondNoets+MinValidatorStakeNoets ||
		next.State.Committee.Tip != 1 {
		t.Fatal("mixed block did not update balances, bonds, nonce and committee together")
	}
	replay, err := execute(commit, transfer, stake)
	if err != nil || ComputeStateRootV11(replay.State) != ComputeStateRootV11(next.State) {
		t.Fatalf("replay diverged: %v", err)
	}
	bad := stake.Clone()
	bad.Signature[0] ^= 1
	if got, err := execute(commit, transfer, bad); got != nil || !errors.Is(err, ncrypto.ErrInvalidSignature) {
		t.Fatalf("accepted invalid last signature: %v", err)
	}
	if got, err := execute(commit, transfer, transfer); got != nil || !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("accepted duplicate nonce: %v", err)
	}
	expensive, err := NewCommitTx(miner, sc, ^uint64(0), 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := execute(expensive); got != nil || !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("accepted overflowing fee and bond: %v", err)
	}
	header.ExamRoot = ncrypto.Hash{4}
	if got, err := execute(commit); got != nil || !errors.Is(err, ErrExamRootMismatch) {
		t.Fatalf("accepted premature exam root: %v", err)
	}
	if ComputeStateRootV11(state.State) != before || state.State.Committee.Tip != 0 || bond.Ledger.LockedBondOf(miner.Address) != 0 {
		t.Fatal("proposal execution mutated the predecessor")
	}
}

func TestV11_22_CertifiedEpochReplay(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 1)
	key := keys[0]
	bond, committee := v11SWNewChain(t, keys, []uint64{200 * protocol.NoetsPerNOE}, 10, 5000)
	baseline := testfixtures.NewGenesisUniformBrain()
	epoch, err := protocol.NewEpochEngineV11(1, bond.Policy, bond.Ledger, baseline)
	if err != nil {
		t.Fatal(err)
	}
	initial := StateRootInputV11{Bonding: bond, Committee: committee, GenesisDocHash: ncrypto.Hash{1},
		BaselineArchHash: baseline.ArchHash(), BaselineWeightRoot: baseline.WeightRoot()}
	genesis := BlockHeaderV11{StateRoot: ComputeStateRootV11(initial), HistoryRoot: ncrypto.MMREmptyRoot(),
		ValidatorsHash: committee.Validators.Hash(), NextValidatorsHash: committee.NextValidators.Hash(),
		BaselineArchHash: initial.BaselineArchHash, BaselineWeightRoot: initial.BaselineWeightRoot,
		TxRoot: ncrypto.ComputeMerkleRoot(nil), EvidenceHash: ComputeEvidenceRootV11(nil), LastCommitHash: EmptyLastCommitHashV11()}
	live, err := NewExecutionStateV11(genesis, initial, epoch)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := NewExecutionStateV11(genesis, initial, epoch)
	if err != nil {
		t.Fatal(err)
	}
	var previous *QuorumCertificate
	_, _, exam, _, final := bond.Schedule.Bounds(1)
	for height := uint64(1); height <= final+1; height++ {
		com := live.State.Committee
		body := BlockBodyV11{LastCommit: previous}
		h := BlockHeaderV11{Height: height, Epoch: live.Epoch.Epoch(), TimestampUnix: int64(height),
			PrevHash: live.tip.Hash(), HistoryRoot: live.history.Root(), Proposer: key.Address,
			TxRoot: genesis.TxRoot, EvidenceHash: genesis.EvidenceHash, LastCommitHash: ComputeLastCommitHashV11(previous),
			ValidatorsHash: com.Validators.Hash(), NextValidatorsHash: com.NextValidators.Hash(),
			BaselineArchHash: initial.BaselineArchHash, BaselineWeightRoot: initial.BaselineWeightRoot,
			ExamRoot: live.Epoch.ExamRoot()}
		if height == exam+1 {
			body.ExamPayload = &BlockExamPayload{Name: "epoch-one", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2, 3, 4}}
			h.ExamRoot, err = body.ExamPayload.CanonicalExamRootV11(h.Epoch, h.PrevHash)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := live.PrepareBlockV11(h, body); got != nil || !errors.Is(err, evalvm.ErrInvalidExam) {
				t.Fatalf("accepted an exam outside the incumbent vocabulary: %v", err)
			}
			body.ExamPayload.FullTokens[3] = 0
			h.ExamRoot, err = body.ExamPayload.CanonicalExamRootV11(h.Epoch, h.PrevHash)
			if err != nil {
				t.Fatal(err)
			}
		}
		dry, err := live.PrepareBlockV11(h, body)
		if err != nil {
			t.Fatalf("prepare %d: %v", height, err)
		}
		h.StateRoot = ComputeStateRootV11(dry.State)
		built, err := live.BuildProposalHeaderV11(key.Address, 0, int64(height), body)
		if err != nil || built != h {
			t.Fatalf("builder disagrees with independently assembled header at %d: %v", height, err)
		}
		if height == 1 {
			for _, bad := range []BlockBodyV11{
				{Txs: []*Tx{nil}}, {Evidence: []*EquivocationEvidence{nil}},
				{ExamPayload: &BlockExamPayload{Name: "early", CanaryTokens: []uint32{1, 2}, FullTokens: []uint32{1, 2}}},
			} {
				if got, err := live.BuildProposalHeaderV11(key.Address, 0, int64(height), bad); err == nil || got != (BlockHeaderV11{}) {
					t.Fatal("invalid body produced a signable header")
				}
			}
		}
		certify := func(header BlockHeaderV11) ([]byte, *QuorumCertificate) {
			sig, err := key.SignDeterministic(ContextBlock, header.Encode())
			if err != nil {
				t.Fatal(err)
			}
			return sig, v11LCSignLastCommit(t, keys, genesis.Hash(), height, 0, header.Hash())
		}
		sig, qc := certify(h)
		if height == 2 {
			for _, tc := range []struct {
				name   string
				change func(*BlockHeaderV11)
				want   error
			}{
				{"state", func(h *BlockHeaderV11) { h.StateRoot[0] ^= 1 }, ErrStateRootMismatch},
				{"history", func(h *BlockHeaderV11) { h.HistoryRoot[0] ^= 1 }, ErrChainCommitmentMismatch},
				{"timestamp", func(h *BlockHeaderV11) { h.TimestampUnix-- }, ErrInvalidTimestamp},
				{"proposer", func(h *BlockHeaderV11) { h.Proposer = ncrypto.Address{} }, ErrUnexpectedProposer},
			} {
				forged := h
				tc.change(&forged)
				badSig, badQC := certify(forged)
				if got, err := live.ApplyCertifiedBlockV11(forged, body, key.PublicKeyBytes(), badSig, badQC); got != nil || !errors.Is(err, tc.want) {
					t.Fatalf("certified %s mismatch: %v", tc.name, err)
				}
			}
			if got, err := live.ApplyCertifiedBlockV11(h, body, key.PublicKeyBytes(), sig, nil); got != nil || err == nil {
				t.Fatal("accepted a block without a QC")
			}
			if live.history.Count() != height || live.State.Committee.Tip != height-1 {
				t.Fatal("failed block advanced history")
			}
		}
		live, err = live.ApplyCertifiedBlockV11(h, body, key.PublicKeyBytes(), sig, qc)
		if err != nil {
			t.Fatalf("apply %d: %v", height, err)
		}
		replay, err = replay.ApplyCertifiedBlockV11(h, body, key.PublicKeyBytes(), sig, qc)
		if err != nil || live.history.Root() != replay.history.Root() || ComputeStateRootV11(replay.State) != h.StateRoot {
			t.Fatalf("replay %d: %v", height, err)
		}
		previous = qc
	}
	if live.Epoch.Epoch() != 2 || live.Epoch.Stage() != protocol.StageCommit || live.history.Count() != final+2 ||
		live.tip.ExamRoot != (ncrypto.Hash{}) || committee.Tip != 0 {
		t.Fatal("incorrect epoch rollover or mutation of genesis")
	}
}

func TestHTTPPreparedWitnessV11(t *testing.T) {
	keys := v11LCGetSortedKeys(t, 3)
	bond, committee := v11SWNewChain(t, keys[:1], []uint64{200 * protocol.NoetsPerNOE}, 10, 5000)
	sender := keys[1]
	bond.Ledger.Mint(sender.Address, 500*protocol.NoetsPerNOE)
	epoch, err := protocol.NewEpochEngineV11(1, bond.Policy, bond.Ledger, testfixtures.NewGenesisUniformBrain())
	if err != nil {
		t.Fatal(err)
	}
	state := &ExecutionStateV11{State: StateRootInputV11{Bonding: bond, Committee: committee}, Epoch: epoch}
	pool := NewMempoolV11(state)
	for _, empty := range []*PreparedMempoolTxV11{nil, {}} {
		if _, added, err := pool.SubmitPrepared(empty); err == nil || added {
			t.Fatal("empty admission accepted")
		}
	}
	tx, err := NewTransferTx(sender, keys[2].Address, protocol.NoetsPerNOE, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tx.WTxID()
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareMempoolTxV11(tx)
	if err != nil {
		t.Fatal(err)
	}
	tx.Signature[0] ^= 1
	tx.Amount++
	if _, err := PrepareMempoolTxV11(tx); err == nil {
		t.Fatal("altered witness accepted")
	}
	if got, added, err := pool.SubmitPrepared(prepared); err != nil || !added || got != id {
		t.Fatalf("admit: %v, %v, %v", got, added, err)
	}
	stored := pool.Candidates()[0]
	if got, err := stored.WTxID(); err != nil || got != id || VerifyTxV11(stored) != nil {
		t.Fatal("caller replaced a prepared witness")
	}
	// A newer transaction can win the nonce while verification is in progress.
	replacement, err := NewTransferTx(sender, keys[2].Address, protocol.NoetsPerNOE, 2000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, added, err := pool.Submit(replacement); !added || err != nil {
		t.Fatal(err)
	}
	if _, added, err := pool.SubmitPrepared(prepared); added || !errors.Is(err, ErrReplacementUnderpriced) {
		t.Fatalf("stale preparation bypassed replacement rules: %v", err)
	}
}
