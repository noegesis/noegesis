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
	Header         []byte
	Txs            []WireTx
	Evidence       []*ledger.EquivocationEvidence
	ExamPayload    *ledger.BlockExamPayload
	LastCommit     *ledger.QuorumCertificate
	ProposerPubKey []byte
	ProposerSig    []byte
	QC             *ledger.QuorumCertificate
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
		Header: header.Encode(), Evidence: body.Evidence, ExamPayload: body.ExamPayload,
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
