package p2p

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"io"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// The v11 proposal and sync records share the same signed block. The header
// uses the canonical codec; the outer frame and the transaction wire records
// use gob. These records are isolated from the v10 chain until item 22.
type wireBlockV11 struct {
	Header            []byte
	Txs               []WireTx
	Evidence          []*ledger.EquivocationEvidence
	ExamPayload       *ledger.BlockExamPayload
	NoExamCertificate []byte
	LastCommit        *ledger.QuorumCertificate
	ProposerPubKey    []byte
	ProposerSig       []byte
	QC                *ledger.QuorumCertificate
}

type proposalMsgV11 struct {
	Height         uint64
	Round          uint32
	ValidRound     int64
	Block          *wireBlockV11
	POLPrevotes    []ledger.CommitVote
	Proposer       ncrypto.Address
	ProposerPubKey []byte
	ProposerSig    []byte
}

// At cutover initialize this schema immediately after the legacy schema,
// before any I/O. Until then only the isolated v11 construction path uses
// it. Registering it globally would change unrelated v10 gob type IDs.
var primeProposalV11 = sync.OnceFunc(func() {
	_ = gob.NewEncoder(io.Discard).Encode(proposalMsgV11{Block: &wireBlockV11{}})
})

// A v11 producer signs a fresh proposal or a POL re-proposal only after
// measuring its exact signed block. Votes use the same gate independently,
// including when the proposal was received from another validator.
func (b *wireBlockV11) signProposal(current int, key *ncrypto.KeyPair, genesis ncrypto.Hash, round uint32, validRound int64, pol []ledger.CommitVote) (proposalMsgV11, error) {
	h, err := b.votingHeader(current)
	if err != nil {
		return proposalMsgV11{}, err
	}
	sig, err := ledger.SignProposal(key, genesis, h.Height, round, validRound, h.Hash())
	if err != nil {
		return proposalMsgV11{}, err
	}
	return proposalMsgV11{Height: h.Height, Round: round, ValidRound: validRound, Block: b,
		POLPrevotes: pol, Proposer: key.Address, ProposerPubKey: key.PublicKeyBytes(), ProposerSig: sig}, nil
}

func (b *wireBlockV11) votingHeader(current int) (ledger.BlockHeaderV11, error) {
	if _, err := b.checkProposal(current); err != nil {
		return ledger.BlockHeaderV11{}, err
	}
	return ledger.DecodeBlockHeaderV11(b.Header)
}

func (b *wireBlockV11) signVote(current int, key *ncrypto.KeyPair, genesis ncrypto.Hash, round uint32, step ledger.VoteType) (ledger.CommitVote, error) {
	h, err := b.votingHeader(current)
	if err != nil {
		return ledger.CommitVote{}, err
	}
	return ledger.SignBFTVote(key, genesis, h.Height, round, step, h.Hash())
}

func makeWireBlockV11(header ledger.BlockHeaderV11, body ledger.BlockBodyV11, pub, sig []byte) (*wireBlockV11, error) {
	primeProposalV11()
	if _, err := ledger.CheckBlockTxBytesV11(body.Txs); err != nil {
		return nil, err
	}
	block := &wireBlockV11{
		Header: header.Encode(), Evidence: body.Evidence, ExamPayload: body.ExamPayload, NoExamCertificate: body.NoExamCertificate,
		LastCommit: body.LastCommit, ProposerPubKey: pub, ProposerSig: sig,
		Txs: make([]WireTx, len(body.Txs)),
	}
	for i, tx := range body.Txs {
		wire, err := toWireTx(tx)
		if err != nil {
			return nil, err
		}
		block.Txs[i] = *wire
	}
	return block, nil
}

func (b *wireBlockV11) measure() (int, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(b); err != nil {
		return 0, err
	}
	return buf.Len(), nil
}

// The voting gate applies to new proposals, re-proposals, prevotes and
// precommits. The actual LastCommit is part of the signed body. A finalized
// block is sent through the ordinary frame limit, and WAL replay never
// consults this local policy.
func (b *wireBlockV11) checkProposal(current int) (int, error) {
	if current < 1 || current > protocol.MaxActiveValidators || b.QC != nil {
		return 0, ledger.ErrInvalidBlock
	}
	size, err := b.measure()
	if err != nil {
		return 0, err
	}
	if limit := ProposalBlockLimit(current); size > limit {
		return size, fmt.Errorf("%w: v11 proposal %d > %d", ErrBlockEncodedTooLarge, size, limit)
	}
	return size, nil
}

// Compute both reservations from the committee at the corresponding height.
// For assembly, charge the entire previous committee even with a sparse
// LastCommit. The final gate above measures the actual signed body once.
type proposalBudgetV11 struct {
	header   ledger.BlockHeaderV11
	body     ledger.BlockBodyV11
	previous int
	current  int
}

func newProposalBudgetV11(header ledger.BlockHeaderV11, body ledger.BlockBodyV11, com *ledger.CommitteeStateV11) (proposalBudgetV11, error) {
	if com == nil || header.Height == 0 || header.Height != com.Tip+1 {
		return proposalBudgetV11{}, ledger.ErrInvalidBlock
	}
	if com.SoloProposer != (ncrypto.Address{}) {
		if body.LastCommit != nil || len(body.Evidence) != 0 {
			return proposalBudgetV11{}, ledger.ErrInvalidBlock
		}
		return proposalBudgetV11{header: header, body: body}, nil
	}
	current, ok := com.ValidatorSetAtHeight(header.Height)
	if !ok || len(current.Validators) == 0 || len(current.Validators) > protocol.MaxActiveValidators {
		return proposalBudgetV11{}, ledger.ErrInvalidBlock
	}
	budget := proposalBudgetV11{header: header, body: body, current: len(current.Validators)}
	if header.Height == 1 {
		if body.LastCommit != nil {
			return proposalBudgetV11{}, ledger.ErrInvalidLastCommit
		}
		return budget, nil
	}
	previous, ok := com.ValidatorSetAtHeight(header.Height - 1)
	if !ok || len(previous.Validators) == 0 || len(previous.Validators) > protocol.MaxActiveValidators ||
		body.LastCommit == nil || len(body.LastCommit.Votes) > len(previous.Validators) {
		return proposalBudgetV11{}, ledger.ErrInvalidLastCommit
	}
	budget.previous = len(previous.Validators)
	return budget, nil
}

func (budget proposalBudgetV11) fits(evidence []*ledger.EquivocationEvidence, txs []*ledger.Tx) bool {
	body := budget.body
	body.Evidence, body.Txs = evidence, txs
	// The header's roots and counts can change during execution. Reserve
	// the largest suffix and fixed-width signatures before we have them.
	header := budget.header
	header.ExamRoot, header.Round = ncrypto.Hash{1}, 1
	block, err := makeWireBlockV11(header, body, make([]byte, ncrypto.PublicKeySize), make([]byte, ncrypto.SignatureSize))
	if err != nil {
		return false
	}
	if lc := body.LastCommit; lc != nil {
		// The LC metadata has fixed bounds. Charge the full committee's
		// votes separately instead of counting a partial vote list twice.
		meta := *lc
		meta.Votes = nil
		block.LastCommit = &meta
	}
	n, err := block.measure()
	return err == nil && n <= ProposalBlockLimit(budget.current)-budget.previous*proposalVoteBytes
}

func (budget proposalBudgetV11) assemble(bond *ledger.BondingStateV11, com *ledger.CommitteeStateV11, evidence []*ledger.EquivocationEvidence, txs []*ledger.Tx) (ledger.BlockBodyV11, []*ledger.EquivocationEvidence) {
	body := budget.body
	var deferred []*ledger.EquivocationEvidence
	body.Evidence, body.Txs, deferred = ledger.AssembleBlockWithPolicyV11(
		bond, com, budget.header.Height, budget.header.Proposer, body.LastCommit, evidence, txs, budget.fits)
	return body, deferred
}

// assembleProposalV11 uses the full epoch executor for admission. A miner
// transaction may depend on earlier transactions in this very block. The
// committee-only assembler cannot decide that case. The common path checks
// the entire candidate set once, falling back to ordered selection on error.
func (p *PeerNode) assembleProposalV11(state *ledger.ExecutionStateV11, proposer ncrypto.Address, round uint32, timestamp int64, exam *ledger.BlockExamPayload, candidates []*ledger.Tx) (ledger.BlockHeaderV11, ledger.BlockBodyV11, error) {
	var empty ledger.BlockHeaderV11
	tip := state.TipHeader()
	body := ledger.BlockBodyV11{ExamPayload: exam}
	if tip.Height > 0 && state.State.Committee.SoloProposer == (ncrypto.Address{}) {
		archived := p.LastCommitPrecommits(tip.Height)
		if len(archived) == 0 {
			return empty, ledger.BlockBodyV11{}, ledger.ErrInvalidLastCommit
		}
		votes := make([]ledger.CommitVote, len(archived))
		for i, msg := range archived {
			votes[i] = msg.Vote
		}
		var err error
		body.LastCommit, err = ledger.NewLastCommitV11(tip.Height, archived[0].Round, tip.Hash(), votes)
		if err != nil {
			return empty, ledger.BlockBodyV11{}, err
		}
	}
	p.chainMu.RLock()
	rt := p.syncRuntimeV11()
	if rt.state != state {
		p.chainMu.RUnlock()
		return empty, ledger.BlockBodyV11{}, ledger.ErrChainLinkBroken
	}
	if exam == nil && state.IsTechTestnetV11() && state.NextExamSlot() != nil {
		body.ExamPayload, body.NoExamCertificate = rt.decision()
		if body.ExamPayload == nil && len(body.NoExamCertificate) == 0 {
			p.chainMu.RUnlock()
			return empty, ledger.BlockBodyV11{}, ledger.ErrInsufficientQuorum
		}
	}
	pending := rt.evidence.Pool().PendingEvidence()
	p.chainMu.RUnlock()
	header := ledger.BlockHeaderV11{Height: tip.Height + 1, Proposer: proposer}
	budget, err := newProposalBudgetV11(header, body, state.State.Committee)
	if err != nil {
		return empty, ledger.BlockBodyV11{}, err
	}
	build := func(trial ledger.BlockBodyV11) (ledger.BlockHeaderV11, error) {
		if !budget.fits(trial.Evidence, trial.Txs) {
			return empty, ErrBlockEncodedTooLarge
		}
		return state.BuildProposalHeaderV11(proposer, round, timestamp, trial)
	}
	if len(candidates) > ledger.MaxBlockTxs {
		candidates = candidates[:ledger.MaxBlockTxs]
	}
	if len(pending) <= ledger.MaxBlockEvidenceCount {
		trial := body
		trial.Evidence, trial.Txs = pending, candidates
		if h, err := build(trial); err == nil {
			return h, trial, nil
		}
	}
	header, err = build(body)
	if err != nil {
		return empty, ledger.BlockBodyV11{}, err
	}
	for _, ev := range pending {
		if len(body.Evidence) == ledger.MaxBlockEvidenceCount {
			break
		}
		trial := body
		trial.Evidence = append(trial.Evidence, ev)
		if h, err := build(trial); err == nil {
			header, body = h, trial
		}
	}
	for _, tx := range candidates {
		trial := body
		trial.Txs = append(trial.Txs, tx)
		if h, err := build(trial); err == nil {
			header, body = h, trial
		}
	}
	return header, body, nil
}
