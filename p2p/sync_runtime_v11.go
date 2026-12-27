package p2p

import (
	"bytes"
	"crypto/rand"
	"encoding/gob"
	"errors"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// CertifiedHistoryV11 stores a complete, bounded MsgBlock frame per height.
// Save must be durable before returning. Read is also used for serving peers.
type CertifiedHistoryV11 interface {
	SaveCertifiedV11(height uint64, frame []byte) error
	ReadCertifiedV11(height uint64) ([]byte, error)
}

type syncRuntimeV11 struct {
	material examMaterialV11
	voting   bool
	solo     *soloRuntimeV11
	// The peer's chainMu serializes state publication and evidence changes.
	state    *ledger.ExecutionStateV11
	history  CertifiedHistoryV11
	evidence EvidenceStoreV11
	mempool  *ledger.MempoolV11
	index    *CertifiedIndexV11
}

// NewSyncPeerV11 constructs a non-voting peer around a verified and replayed
// v11 chain. It has no legacy chain, validator key or fallback wire version.
func NewSyncPeerV11(networkID string, cfg PeerConfigV11, state *ledger.ExecutionStateV11, history CertifiedHistoryV11, evidence EvidenceStoreV11, index *CertifiedIndexV11) (*PeerNode, error) {
	if cfg.Identity == nil || state == nil || state.State.Bonding == nil || state.State.Committee == nil ||
		history == nil || evidence == nil {
		return nil, errors.New("p2p: incomplete v11 sync state")
	}
	policy, ok := protocol.PolicyForNetwork(networkID)
	sunset := protocol.TestnetSunsetPolicyParams()
	if networkID == "noegesis-mainnet-1" {
		sunset = protocol.MainnetSunsetPolicyParams()
	}
	expected := "noegesis-" + state.State.Bonding.Network + "-1"
	if state.IsTechTestnetV11() {
		expected = protocol.TechTestnetID
		sunset = protocol.TechTestnetSunsetPolicyParams()
	}
	bond := state.State.Bonding
	if !ok || protocol.PolicyHashV3(policy, sunset) != protocol.PolicyHashV3(bond.Policy, bond.SunsetParams) ||
		networkID != expected {
		return nil, errors.New("p2p: mismatched v11 network")
	}
	p, err := newPeerNodeWithRand(cfg.Identity.Address.String(), nil, nil, rand.Reader)
	if err != nil {
		return nil, err
	}
	p.NetworkID = networkID
	if err := p.EnableWireV11(cfg); err != nil {
		return nil, err
	}
	rt := &syncRuntimeV11{state: state, history: history, evidence: evidence, mempool: ledger.NewMempoolV11(state)}
	if index != nil && (uint64(len(index.blocks)) != state.Height()+1 || index.blocks[state.Height()].Hash != state.TipHeader().Hash()) {
		return nil, errors.New("p2p: v11 index does not match the certified tip")
	}
	rt.index = index
	if state.State.Committee.SoloProposer != (ncrypto.Address{}) {
		source, ok := history.(soloGenesisSourceV11)
		if !ok || index == nil {
			return nil, errors.New("p2p: single-proposer sync requires indexed history and genesis")
		}
		genesis := source.SoloGenesisV11()
		if genesis == nil || genesis.State.Committee == nil || genesis.Height() != 0 || genesis.GenesisHash() != state.GenesisHash() ||
			genesis.State.Committee.SoloProposer != state.State.Committee.SoloProposer {
			return nil, ledger.ErrInvalidBlock
		}
		rt.solo = &soloRuntimeV11{genesis: genesis}
	} else if state.State.Committee.Validators == nil {
		return nil, ledger.ErrEmptyValidatorSet
	}
	p.transport.blocks = &blockReceiverV11{
		node: p, runtime: rt,
		applied: func(b *wireBlockV11) {
			rt.regossip(p, b.QC.Height)
			if rt.voting {
				p.onCertifiedV11(b)
			}
		},
		view: func() blockViewV11 { return executionViewV11(rt.state) },
		persist: func(b *wireBlockV11) error {
			h, err := ledger.DecodeBlockHeaderV11(b.Header)
			if err != nil {
				return err
			}
			frame, err := encodeWireFrame(MsgBlock, b)
			if err != nil {
				return err
			}
			return history.SaveCertifiedV11(h.Height, frame)
		},
		committed: func(*wireBlockV11) error {
			_, err := evidence.PruneAfterBlock(rt.state)
			return err
		},
	}
	return p, nil
}

func (p *PeerNode) syncRuntimeV11() *syncRuntimeV11 {
	if p.transport == nil || p.transport.blocks == nil {
		return nil
	}
	return p.transport.blocks.runtime
}

func (p *PeerNode) heightLocked() uint64 {
	if rt := p.syncRuntimeV11(); rt != nil {
		return rt.state.Height()
	}
	return p.Chain.Height()
}

func (p *PeerNode) helloChainLocked() (ncrypto.Hash, ncrypto.Hash, uint64) {
	if rt := p.syncRuntimeV11(); rt != nil {
		bond := rt.state.State.Bonding
		return protocol.PolicyHashV3(bond.Policy, bond.SunsetParams), rt.state.GenesisHash(), rt.state.Height()
	}
	return p.Chain.Policy().PolicyHash(), p.Chain.GenesisHash(), p.Chain.Height()
}

func executionViewV11(s *ledger.ExecutionStateV11) blockViewV11 {
	return blockViewV11{tip: s.TipHeader(), genesis: s.GenesisHash(), history: s.History(),
		committee: s.State.Committee, examSlot: s.NextExamSlot()}
}

func (rt *syncRuntimeV11) prepare(h ledger.BlockHeaderV11, body ledger.BlockBodyV11, b *wireBlockV11) (func(), error) {
	if b.QC == nil {
		next, err := rt.state.PrepareBlockV11(h, body)
		if err != nil {
			return nil, err
		}
		if ledger.ComputeStateRootV11(next.State) != h.StateRoot ||
			next.State.BaselineArchHash != h.BaselineArchHash || next.State.BaselineWeightRoot != h.BaselineWeightRoot {
			return nil, ledger.ErrStateRootMismatch
		}
		return nil, nil
	}
	next, err := rt.state.ApplyCertifiedBlockV11(h, body, b.ProposerPubKey, b.ProposerSig, b.QC)
	if err != nil {
		return nil, err
	}
	return func() {
		rt.state = next
		rt.material = examMaterialV11{}
		rt.mempool.Advance(next)
		if rt.index != nil {
			rt.index.AppendRecord(&CertifiedRecordV11{State: next, Body: body, QC: b.QC})
		}
	}, nil
}

// EncodeCertifiedV11 uses the same record for durable storage and catch-up.
func EncodeCertifiedV11(h ledger.BlockHeaderV11, body ledger.BlockBodyV11, pub, signature []byte, qc *ledger.QuorumCertificate) ([]byte, error) {
	if qc == nil || h.Height == 0 {
		return nil, ledger.ErrInvalidBlock
	}
	b, err := makeWireBlockV11(h, body, pub, signature)
	if err != nil {
		return nil, err
	}
	b.QC = qc
	return encodeWireFrame(MsgBlock, b)
}

// CertifiedRecordV11 exposes the authenticated body and certificate to
// offline consumers without decoding or trusting a second copy of the frame.
type CertifiedRecordV11 struct {
	State *ledger.ExecutionStateV11
	Body  ledger.BlockBodyV11
	QC    *ledger.QuorumCertificate
}

func ReplayCertifiedV11(state *ledger.ExecutionStateV11, frame []byte) (*ledger.ExecutionStateV11, error) {
	record, err := ReplayCertifiedRecordV11(state, frame)
	if err != nil {
		return nil, err
	}
	return record.State, nil
}

// ReplayCertifiedRecordV11 accepts exactly one framed block. Local disk data
// has the same trust boundary as a remote peer, including QC and state checks.
func ReplayCertifiedRecordV11(state *ledger.ExecutionStateV11, frame []byte) (*CertifiedRecordV11, error) {
	if state == nil {
		return nil, ledger.ErrInvalidBlock
	}
	b, err := decodeCertifiedFrameV11(frame)
	if err != nil {
		return nil, err
	}
	h, err := ledger.DecodeBlockHeaderV11(b.Header)
	if err != nil {
		return nil, err
	}
	body, err := executionViewV11(state).verifyBody(h, b)
	if err != nil {
		return nil, err
	}
	next, err := state.ApplyCertifiedBlockV11(h, body, b.ProposerPubKey, b.ProposerSig, b.QC)
	if err != nil {
		return nil, err
	}
	return &CertifiedRecordV11{State: next, Body: body, QC: b.QC}, nil
}

func decodeCertifiedFrameV11(frame []byte) (*wireBlockV11, error) {
	r := bytes.NewReader(frame)
	typ, payload, err := readFrame(r)
	if err != nil || typ != MsgBlock || r.Len() != 0 {
		return nil, ledger.ErrInvalidBlock
	}
	// bytes.Reader implements io.ByteReader, so gob does not buffer
	// past the end of the decoded record into a second message.
	record := bytes.NewReader(payload)
	var b wireBlockV11
	if err := gob.NewDecoder(record).Decode(&b); err != nil {
		return nil, err
	}
	if record.Len() != 0 {
		return nil, ledger.ErrInvalidBlock
	}
	return &b, nil
}

func (rt *syncRuntimeV11) pullSources(p *PeerNode) peerPullSources {
	return peerPullSources{
		tip: p.Height,
		blockEpoch: func(height uint64) (uint64, bool) {
			p.chainMu.RLock()
			defer p.chainMu.RUnlock()
			if height == 0 || height > rt.state.Height() {
				return 0, false
			}
			return (height-1)/rt.state.Schedule().EpochDuration() + 1, true
		},
		fetchBlock: func(height uint64) ([]byte, bool) {
			frame, err := rt.history.ReadCertifiedV11(height)
			if err != nil {
				p.TriggerFatalConsensusStop(fmt.Errorf("p2p: read certified v11 block %d: %w", height, err))
				return nil, false
			}
			return frame, true
		},
		// Each v11 block carries the exam payload at its committed slot.
		fetchExamBundle: func(uint64, bool) ([]byte, bool) { return nil, false },
	}
}

// CertifiedIndexV11 is an observation cache, built from verified replay
// and handed to the peer before starting workers. It never feeds consensus.
type CertifiedIndexV11 struct {
	blocks     []BlockCommitmentV11
	lastSigned map[ncrypto.Address]uint64
	generation uint64
	loss       int64
	recent     [128][]ncrypto.Hash
	receipts   map[ncrypto.Hash]uint64
}

type BlockCommitmentV11 struct {
	Hash, StateRoot ncrypto.Hash
}

func NewCertifiedIndexV11(genesis ledger.BlockHeaderV11) *CertifiedIndexV11 {
	index := &CertifiedIndexV11{lastSigned: make(map[ncrypto.Address]uint64), receipts: make(map[ncrypto.Hash]uint64)}
	index.Append(genesis, nil)
	return index
}

// Append records an already verified, consecutive block and its QC.
func (index *CertifiedIndexV11) Append(h ledger.BlockHeaderV11, qc *ledger.QuorumCertificate) {
	// Expire exactly one slot, including when the incoming block is empty.
	slot := h.Height % uint64(len(index.recent))
	for _, id := range index.recent[slot] {
		if index.receipts[id]+uint64(len(index.recent)) == h.Height {
			delete(index.receipts, id)
		}
	}
	index.recent[slot] = index.recent[slot][:0]
	index.blocks = append(index.blocks, BlockCommitmentV11{Hash: h.Hash(), StateRoot: h.StateRoot})
	if qc != nil {
		for _, vote := range qc.Votes {
			index.lastSigned[vote.ValidatorAddr] = h.Height
		}
	}
}

// AppendRecord rebuilds the same bounded receipt window on replay and live
// publication. Retain hashes only, never submitted model bytes.
func (index *CertifiedIndexV11) AppendRecord(record *CertifiedRecordV11) {
	h := record.State.TipHeader()
	index.Append(h, record.QC)
	if winner := record.State.FinalizedWinner(); winner != nil {
		index.generation++
		index.loss = winner.WinnerFullLoss
	}
	slot := h.Height % uint64(len(index.recent))
	ids := index.recent[slot]
	for _, tx := range record.Body.Txs {
		// Canonical encoding was checked during body verification.
		if id, err := tx.WTxID(); err == nil {
			ids = append(ids, id)
			index.receipts[id] = h.Height
		}
	}
	index.recent[slot] = ids
}

// RecentTransactionV11 looks up a witness in the last 128 certified blocks.
func (p *PeerNode) RecentTransactionV11(id ncrypto.Hash) (uint64, bool) {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	rt := p.syncRuntimeV11()
	if rt == nil || rt.index == nil {
		return 0, false
	}
	height, ok := rt.index.receipts[id]
	return height, ok
}

type AccountStatusV11 struct {
	Tip                            ledger.BlockHeaderV11
	Liquid, Locked, Nonce, Pending uint64
}

func (p *PeerNode) AccountStatusV11(addr ncrypto.Address) (AccountStatusV11, error) {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	rt := p.syncRuntimeV11()
	if rt == nil {
		return AccountStatusV11{}, ledger.ErrInvalidBlock
	}
	s := rt.state
	l := s.State.Bonding.Ledger
	nonce, _ := s.State.Nonces.Get(addr)
	return AccountStatusV11{Tip: s.TipHeader(), Liquid: l.BalanceOf(addr), Locked: l.LockedBondOf(addr), Nonce: nonce, Pending: rt.mempool.PendingNonce(addr)}, nil
}

func (p *PeerNode) CurrentExamV11() (uint64, *evalvm.Exam, *evalvm.Exam) {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	rt := p.syncRuntimeV11()
	if rt == nil {
		return 0, nil, nil
	}
	e := rt.state.Epoch
	return e.Epoch(), e.CanaryExam(), e.FullExam()
}

func (p *PeerNode) BlockCommitmentV11(height uint64) (BlockCommitmentV11, bool) {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	rt := p.syncRuntimeV11()
	if rt == nil || rt.index == nil || height >= uint64(len(rt.index.blocks)) {
		return BlockCommitmentV11{}, false
	}
	return rt.index.blocks[height], true
}

// CertifiedStatusV11 captures the tip, active committee and verified QC
// heights under one read lock. Only the addresses in V_{tip+1} are exposed.
type CertifiedStatusV11 struct {
	Epoch, Start, Commit, Exam, Reveal, Final uint64
	Baseline                                  string
	Generation, Minted, MinBond               uint64
	WinnerLoss                                int64
	Tier                                      uint32
	Free                                      bool
	Difficulty                                uint8
	Tip                                       ledger.BlockHeaderV11
	Validators                                []ncrypto.Address
	LastSigned                                map[ncrypto.Address]uint64
	Pending                                   int
}

func (p *PeerNode) CertifiedStatusV11() (CertifiedStatusV11, error) {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	rt := p.syncRuntimeV11()
	if rt == nil {
		return CertifiedStatusV11{}, ledger.ErrInvalidBlock
	}
	var active []ledger.Validator
	if set := rt.state.State.Committee.Validators; set != nil {
		active = set.Validators
	}
	status := CertifiedStatusV11{
		Tip: rt.state.TipHeader(), Pending: rt.mempool.PendingCount(),
		Validators: make([]ncrypto.Address, len(active)),
		LastSigned: make(map[ncrypto.Address]uint64, len(active)),
	}
	s := rt.state
	status.Epoch = s.Epoch.Epoch()
	status.Start, status.Commit, status.Exam, status.Reveal, status.Final = s.Schedule().Bounds(status.Epoch)
	status.Baseline = s.Epoch.BaselineName()
	if rt.index != nil {
		status.Generation, status.WinnerLoss = rt.index.generation, rt.index.loss
	}
	b := s.State.Bonding
	status.Tier, status.MinBond, status.Minted = b.Policy.Tier.TierID, b.Policy.MinBondNoets, b.Ledger.TotalMinted()
	bits, remaining, err := s.Epoch.RequiredFreeEntryDifficulty()
	status.Free, status.Difficulty = err == nil && remaining > 0, bits
	for i, v := range active {
		status.Validators[i] = v.Address
		if rt.index != nil {
			status.LastSigned[v.Address] = rt.index.lastSigned[v.Address]
		}
	}
	return status, nil
}

// CertifiedTipV11 captures a single verified tip for read-only exports.
func (p *PeerNode) CertifiedTipV11() (ledger.BlockHeaderV11, error) {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	rt := p.syncRuntimeV11()
	if rt == nil {
		return ledger.BlockHeaderV11{}, ledger.ErrInvalidBlock
	}
	return rt.state.TipHeader(), nil
}

// PendingTxCountV11 reports executable transactions, excluding nonce gaps.
func (p *PeerNode) PendingTxCountV11() int {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	if rt := p.syncRuntimeV11(); rt != nil {
		return rt.mempool.PendingCount()
	}
	return 0
}

// A submission made in isolation has no gossip target. On the first
// authenticated connection, offer at most one default burst to that peer.
// Do not hold the chain lock during encoding or network queue operations.
func (p *PeerNode) relayPendingV11(pc *peerConn) {
	rt := p.syncRuntimeV11()
	if rt == nil {
		return
	}
	p.chainMu.RLock()
	pending := rt.mempool.PendingForRelay(DefaultTxBurst)
	p.chainMu.RUnlock()
	for _, tx := range pending {
		wt, err := toWireTx(tx)
		if err != nil || pc.send(MsgTx, TxMsg{Tx: wt}) != nil {
			return
		}
	}
}

// SubmitTxV11 admits only a fully verified witness. A peer never suppresses
// another witness based on the legacy transaction ID or a failed admission.
func (p *PeerNode) SubmitTxV11(tx *ledger.Tx) (ncrypto.Hash, error) {
	return p.submitTxV11(tx, nil)
}

func (p *PeerNode) submitTxV11(tx *ledger.Tx, source *peerConn) (ncrypto.Hash, error) {
	rt := p.syncRuntimeV11()
	if rt == nil {
		return ncrypto.Hash{}, ledger.ErrInvalidBlock
	}
	latch := p.FatalLatch()
	if err := latch.Err(); err != nil {
		return ncrypto.Hash{}, err
	}
	select {
	case <-p.closed:
		return ncrypto.Hash{}, errors.New("p2p: node closed")
	default:
	}
	// Only types with an early state-dependent rejection need this read.
	// SubmitPrepared checks again against the tip at insertion.
	if tx != nil {
		switch tx.Type {
		case ledger.TxReveal, ledger.TxChallenge, ledger.TxValidatorStake, ledger.TxValidatorUnstake:
			p.chainMu.RLock()
			err := rt.mempool.CheckTxType(tx.Type)
			p.chainMu.RUnlock()
			if err != nil {
				return ncrypto.Hash{}, err
			}
		}
	}
	// Signature verification, encoding and copying must not block commits.
	prepared, err := ledger.PrepareMempoolTxV11(tx)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	p.chainMu.Lock()
	if err := latch.Err(); err != nil {
		p.chainMu.Unlock()
		return ncrypto.Hash{}, err
	}
	select {
	case <-p.closed:
		p.chainMu.Unlock()
		return ncrypto.Hash{}, errors.New("p2p: node closed")
	default:
	}
	id, added, err := rt.mempool.SubmitPrepared(prepared)
	p.chainMu.Unlock()
	if added {
		p.BroadcastTx(tx, source)
	}
	return id, err
}
