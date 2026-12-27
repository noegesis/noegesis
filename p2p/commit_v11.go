package p2p

import (
	"bytes"
	"encoding/gob"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// The isolated v11 chain supplies a trusted tip, not an exam slot or a
// validator set inferred from the incoming block. Views are immutable.
type blockViewV11 struct {
	tip       ledger.BlockHeaderV11
	genesis   ncrypto.Hash
	committee *ledger.CommitteeStateV11
	history   *ncrypto.HistoryMMR
	examSlot  *ledger.ExamSlotV11
}

// The chain owner provides the same prepare/save/publish boundary used by
// commitWithQC. prepare must return an unpublished transition and must not
// write to disk. Only a certified block can cross the persistence boundary.
type blockReceiverV11 struct {
	node      *PeerNode
	runtime   *syncRuntimeV11
	view      func() blockViewV11
	prepare   func(ledger.BlockHeaderV11, ledger.BlockBodyV11) (ledger.StateRootInputV11, func(), error)
	persist   func(*wireBlockV11) error
	committed func(*wireBlockV11) error
	applied   func(*wireBlockV11)
	proposed  func(*proposalMsgV11)
}

func (v blockViewV11) verifyProposal(pm *proposalMsgV11, h ledger.BlockHeaderV11) error {
	vs := v.committee.Validators
	if pm.Height != h.Height || pm.Round > ledger.MaxBFTRound || pm.ValidRound < -1 ||
		pm.ValidRound >= int64(pm.Round) || pm.Block.QC != nil {
		return ledger.ErrInvalidBlock
	}
	prop, err := vs.ProposerForRound(pm.Height, pm.Round, v.tip.Hash())
	if err != nil || prop.Address != pm.Proposer || ncrypto.AddressFromPublicKey(pm.ProposerPubKey) != pm.Proposer {
		return ledger.ErrInvalidBlock
	}
	if _, err := ledger.VerifyProposal(vs, v.genesis, pm.Height, pm.Round, pm.ValidRound, h.Hash(), pm.Proposer, pm.ProposerSig); err != nil {
		return err
	}
	if pm.ValidRound == -1 {
		if len(pm.POLPrevotes) != 0 || h.Round != pm.Round || h.Proposer != pm.Proposer {
			return ledger.ErrInvalidBlock
		}
		return nil
	}
	if h.Round > uint32(pm.ValidRound) {
		return ledger.ErrInvalidBlock
	}
	return ledger.VerifyPOLPrevotes(vs, v.genesis, pm.Height, pm.ValidRound, h.Hash(), pm.POLPrevotes)
}

// SPEC-003 §4.5.8 #3. The hash of LastCommit belongs here. Checking the
// meaning of a matching LastCommit belongs to execution, after certification.
func (v blockViewV11) verifyBody(h ledger.BlockHeaderV11, b *wireBlockV11) (ledger.BlockBodyV11, error) {
	var body ledger.BlockBodyV11
	if ncrypto.AddressFromPublicKey(b.ProposerPubKey) != h.Proposer {
		return body, ledger.ErrInvalidBlock
	}
	if err := ncrypto.Verify(b.ProposerPubKey, ledger.ContextBlock, b.Header, b.ProposerSig); err != nil {
		return body, fmt.Errorf("%w: block proposer: %w", ledger.ErrInvalidBlock, err)
	}
	if len(b.Txs) != int(h.TxCount) || len(b.Txs) > ledger.MaxBlockTxs || len(b.Evidence) > ledger.MaxBlockEvidenceCount {
		return body, ledger.ErrInvalidBlock
	}
	body.Txs = make([]*ledger.Tx, len(b.Txs))
	for i := range b.Txs {
		tx, err := fromWireTx(&b.Txs[i])
		if err != nil {
			return body, err
		}
		body.Txs[i] = tx
	}
	body.NoExamCertificate = b.NoExamCertificate
	body.Evidence, body.LastCommit, body.ExamPayload = b.Evidence, b.LastCommit, b.ExamPayload
	if err := ledger.VerifyBodyCommitmentsV11(h, body, v.examSlot); err != nil {
		return body, err
	}
	return body, nil
}

// The sync, proposal and outstanding-quorum reply paths all use this gate.
// Return true when the read loop must close the connection.
func (r *blockReceiverV11) receive(pc *peerConn, typ byte, payload []byte) bool {
	p := r.node
	if p.FatalError() != nil {
		return true
	}
	record := bytes.NewReader(payload)
	decoder := gob.NewDecoder(record)
	var b *wireBlockV11
	var pm *proposalMsgV11
	if typ == MsgProposal {
		pm = new(proposalMsgV11)
		if err := decoder.Decode(pm); err != nil || pm.Block == nil {
			return r.rejectMalformed(pc, 35)
		}
		b = pm.Block
	} else {
		b = new(wireBlockV11)
		if err := decoder.Decode(b); err != nil {
			return r.rejectMalformed(pc, 35)
		}
	}
	h, err := ledger.DecodeBlockHeaderV11(b.Header)
	if err != nil {
		return r.rejectMalformed(pc, 50)
	}
	if r.runtime != nil && r.runtime.solo != nil {
		if typ != MsgBlock || record.Len() != 0 {
			return false
		}
		return r.receiveSoloV11(pc, h, b)
	}
	p.chainMu.RLock()
	v := r.view()
	p.chainMu.RUnlock()
	if h.Height <= v.tip.Height {
		return false
	}
	if h.Height != v.tip.Height+1 {
		_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: v.tip.Height + 1})
		return false
	}
	hash := h.Hash()
	p.bftMu.Lock()
	otherHash := p.bft.pendingQuorumQC != nil && p.bft.pendingQuorumHeight == h.Height && p.bft.pendingQuorumHash != hash
	solicited := p.bft.pendingFetchInFlight && p.bft.pendingFetchTargetConnID == pc.connID
	p.bftMu.Unlock()
	if otherHash {
		if solicited && pm == nil {
			return r.reject(pc, h, nil)
		}
		return false
	}
	if pm != nil {
		if err := v.verifyProposal(pm, h); err != nil {
			return r.reject(pc, h, nil)
		}
		b.QC = p.pendingQuorumQCFor(h.Height, hash)
	}
	if pm == nil || b.QC != nil {
		if err := ledger.VerifyQuorumCertificateV11(v.committee.Validators, v.genesis, h, b.QC); err != nil {
			return r.reject(pc, h, nil)
		}
	}
	body, err := v.verifyBody(h, b)
	if err != nil {
		return r.reject(pc, h, b.QC)
	}
	if pm != nil && b.QC == nil {
		if _, err := b.checkProposal(len(v.committee.Validators.Validators)); err != nil {
			return r.reject(pc, h, nil)
		}
		// An uncommitted proposal may be invalid. Dry-run it, but never
		// publish it or turn a failed proposal into a fatal consensus error.
		p.chainMu.RLock()
		if r.view().tip != v.tip || p.FatalError() != nil {
			p.chainMu.RUnlock()
			return false
		}
		_, err := r.prepareTransition(v, h, body, b)
		p.chainMu.RUnlock()
		if err != nil {
			return r.reject(pc, h, nil)
		}
		if r.proposed != nil && p.FatalError() == nil {
			r.proposed(pm)
		}
		return false
	}
	p.clearFetchGlobalTimeout(pc)
	return r.commit(v, h, body, b)
}

// A truncated reply may not contain a usable height or hash. Only rotate
// an outstanding request when this connection was its target.
func (r *blockReceiverV11) rejectMalformed(pc *peerConn, points int) bool {
	p := r.node
	p.chainMu.Lock()
	if p.FatalError() != nil {
		p.chainMu.Unlock()
		return true
	}
	p.rejected++
	p.bftMu.Lock()
	target := p.bft.pendingQuorumHash
	p.bftMu.Unlock()
	p.chainMu.Unlock()
	closePeer := p.penalizePeer(pc, points)
	if p.markPendingFetchPeerBad(pc, target) {
		p.requestPendingQuorumBlockExcept(false, true, pc)
	}
	return closePeer
}

// Only an authenticated QC can pin a hash. For an unprovable header ask
// another peer for the height, without allowing the sender to pin a fork.
func (r *blockReceiverV11) reject(pc *peerConn, h ledger.BlockHeaderV11, qc *ledger.QuorumCertificate) bool {
	p := r.node
	hash := h.Hash()
	p.chainMu.Lock()
	if p.FatalError() != nil || r.view().tip.Height+1 != h.Height {
		p.chainMu.Unlock()
		return false
	}
	p.rejected++
	p.bftMu.Lock()
	if qc != nil && p.bft.pendingQuorumQC == nil {
		p.bft.pendingQuorumHeight, p.bft.pendingQuorumHash = h.Height, hash
		p.bft.pendingQuorumQC = qc.Clone()
	}
	pending := p.bft.pendingQuorumQC != nil && p.bft.pendingQuorumHeight == h.Height
	target := p.bft.pendingQuorumHash
	p.bftMu.Unlock()
	p.chainMu.Unlock()
	closePeer := p.penalizePeer(pc, 50)
	if pending {
		if p.markPendingFetchPeerBad(pc, target) || qc != nil {
			p.requestPendingQuorumBlockExcept(false, true, pc)
		}
	} else {
		for _, other := range p.connectedPeers(pc) {
			if other.send(MsgGetBlocks, GetBlocksMsg{FromHeight: h.Height}) == nil {
				break
			}
		}
	}
	return closePeer
}

func (r *blockReceiverV11) prepareTransition(v blockViewV11, h ledger.BlockHeaderV11, body ledger.BlockBodyV11, b *wireBlockV11) (func(), error) {
	if r.runtime != nil {
		return r.runtime.prepare(h, body, b)
	}
	if err := ledger.VerifyChainCommitmentsV11(h, v.history, v.committee); err != nil {
		return nil, err
	}
	prev, _ := v.committee.ValidatorSetAtHeight(v.tip.Height)
	if err := ledger.ValidateLastCommitForHeaderV11(h, v.tip, v.genesis, prev, body.LastCommit); err != nil {
		return nil, err
	}
	next, publish, err := r.prepare(h, body)
	if err != nil {
		return nil, err
	}
	if next.Bonding == nil || next.Committee == nil || publish == nil ||
		next.Committee.Tip != h.Height || next.BaselineArchHash != h.BaselineArchHash ||
		next.BaselineWeightRoot != h.BaselineWeightRoot || ledger.ComputeStateRootV11(next) != h.StateRoot {
		return nil, ledger.ErrStateRootMismatch
	}
	return publish, nil
}

// Keep the stop latch and the commit under the same chain lock. The fatal
// callback must run after unlocking, even if persistence itself failed.
func (r *blockReceiverV11) commit(v blockViewV11, h ledger.BlockHeaderV11, body ledger.BlockBodyV11, b *wireBlockV11) bool {
	p := r.node
	p.chainMu.Lock()
	if p.FatalError() != nil {
		p.chainMu.Unlock()
		return true
	}
	if r.view().tip != v.tip {
		p.chainMu.Unlock()
		return false
	}
	// A quorum can arrive while a different peer's body is being verified.
	p.bftMu.Lock()
	conflict := p.bft.pendingQuorumQC != nil && p.bft.pendingQuorumHeight == h.Height && p.bft.pendingQuorumHash != h.Hash()
	p.bftMu.Unlock()
	if conflict {
		p.chainMu.Unlock()
		return false
	}
	publish, err := r.prepareTransition(v, h, body, b)
	if err == nil {
		err = r.persist(b)
	}
	if err == nil {
		publish()
		p.bftMu.Lock()
		p.clearPendingQuorumLocked()
		p.bftMu.Unlock()
		if r.committed != nil {
			err = r.committed(b)
		}
	}
	if err != nil {
		fatal := p.LatchFatalStop(fmt.Errorf("%w: v11 height=%d hash=%s: %w", ErrFatalConsensusCommit, h.Height, h.Hash().Short(), err))
		p.chainMu.Unlock()
		p.triggerFatalConsensusStop(fatal)
		return true
	}
	p.chainMu.Unlock()
	if r.applied != nil {
		r.applied(b)
	}
	return false
}
