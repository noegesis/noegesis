package p2p

import (
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

func (prop *storedProposal) coordinates() (uint64, int64) {
	if prop.v11 != nil {
		return prop.v11.Height, prop.v11.ValidRound
	}
	return prop.Msg.Height, prop.Msg.ValidRound
}

func (prop *storedProposal) encodeForWAL() ([]byte, error) {
	if prop.v11 != nil {
		return (&walProposal{v11: prop.v11.Block}).encode()
	}
	return encodeBlockForWAL(prop.Block)
}

// Restore the same Tendermint lock and validValue that were persisted before
// the precommit. A shared WAL body is decoded only once.
func (p *PeerNode) restoreBlocksV11(st ValidatorSignState, height uint64) error {
	restore := func(field, encoded, hashHex string) (ncrypto.Hash, error) {
		hash, err := decodeWALHashHex(field, hashHex)
		if err != nil {
			return hash, err
		}
		if encoded == "" && p.bft.blocksV11[hash] != nil {
			return hash, nil
		}
		block, err := decodeWALProposal(true, field, encoded, height, hash)
		if err != nil {
			return hash, err
		}
		p.bft.blocksV11[hash] = block.v11
		return hash, nil
	}
	if st.LockedHeight == height {
		hash, err := restore("locked_block_hex", st.LockedBlockHex, st.LockedBlockHash)
		if err != nil {
			return err
		}
		p.bft.lockedBlockHash, p.bft.lockedRound = hash, st.LockedRound
	}
	if st.ValidHeight == height {
		hash, err := restore("valid_block_hex", st.ValidBlockHex, st.ValidBlockHash)
		if err != nil {
			return err
		}
		p.bft.validHashV11, p.bft.validRound = hash, st.ValidRound
	}
	return nil
}

// EnableValidatorV11 must run before Start or Connect, after replay. The
// active committee, rather than the presence of a key, determines eligibility.
func (p *PeerNode) EnableValidatorV11(path string, key *ncrypto.KeyPair) error {
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	rt := p.syncRuntimeV11()
	if rt == nil || rt.voting || rt.solo != nil || p.networkStarted || p.reconnectStarted || p.FatalError() != nil {
		return ErrSignStateRequired
	}
	select {
	case <-p.closed:
		return ErrSignStateRequired
	default:
	}
	store, err := OpenSignStateStoreV11(path, rt.state, key)
	if err != nil {
		return err
	}
	store.AttachFatalLatch(p.FatalLatch())
	p.bftMu.Lock()
	p.bft.validatorKey, p.bft.signState = key, store
	err = p.resetHeightLocked(rt.state.Height() + 1)
	p.bftMu.Unlock()
	if err != nil {
		return err
	}
	rt.voting = true
	p.transport.blocks.proposed = p.admitProposalV11

	if rt.state.Height() > 0 {
		frame, err := rt.history.ReadCertifiedV11(rt.state.Height())
		if err != nil {
			return p.LatchFatalStop(err)
		}
		b, err := decodeCertifiedFrameV11(frame)
		if err != nil || b.QC == nil || b.QC.BlockHash != rt.state.TipHeader().Hash() {
			return p.LatchFatalStop(ledger.ErrInvalidBlock)
		}
		vs, _ := rt.state.State.Committee.ValidatorSetAtHeight(rt.state.Height())
		if vs == nil || ledger.VerifyQuorumCertificateV11(vs, rt.state.GenesisHash(), rt.state.TipHeader(), b.QC) != nil {
			return p.LatchFatalStop(ledger.ErrInvalidBlock)
		}
		p.bftMu.Lock()
		p.archiveCommitLocked(b.QC.Height, b.QC.BlockHash, b.QC, vs, rt.state.GenesisHash())
		p.bftMu.Unlock()
	}
	return nil
}

func (p *PeerNode) onCertifiedV11(b *wireBlockV11) {
	p.chainMu.RLock()
	state := p.syncRuntimeV11().state
	p.chainMu.RUnlock()
	vs, _ := state.State.Committee.ValidatorSetAtHeight(b.QC.Height)
	p.archiveCommit(b.QC.Height, b.QC.BlockHash, b.QC, vs, state.GenesisHash())
	for _, pc := range p.connectedPeers(nil) {
		_ = pc.enqueueBlockRange(b.QC.Height, b.QC.Height, true)
	}
}

func (p *PeerNode) commitQuorum(legacy *ledger.Block, qc *ledger.QuorumCertificate) {
	if legacy != nil {
		_, _ = p.commitWithQC(legacy, qc)
		return
	}
	r := p.transport.blocks
	p.bftMu.Lock()
	block := p.bft.blocksV11[qc.BlockHash]
	p.bftMu.Unlock()
	if block == nil {
		return
	}
	b := *block
	b.QC = qc
	p.chainMu.RLock()
	view := r.view()
	p.chainMu.RUnlock()
	if view.tip.Height+1 != qc.Height {
		return
	}
	h, err := ledger.DecodeBlockHeaderV11(b.Header)
	if err == nil {
		err = ledger.VerifyQuorumCertificateV11(view.committee.Validators, view.genesis, h, qc)
	}
	if err != nil {
		p.triggerFatalConsensusStop(fmt.Errorf("v11 local QC: %w", err))
		return
	}
	body, err := view.verifyBody(h, &b)
	if err != nil {
		p.triggerFatalConsensusStop(err)
		return
	}
	r.commit(view, h, body, &b)
}

func (p *PeerNode) sendProposalsV11(pc *peerConn, height uint64) {
	p.bftMu.Lock()
	var proposals []*proposalMsgV11
	if p.bft.height == height {
		for round := uint32(0); round <= p.bft.maxRoundSeen; round++ {
			if prop := p.bft.proposalsByHR[hrKey{Height: height, Round: round}]; prop != nil && prop.v11 != nil {
				proposals = append(proposals, prop.v11)
			}
		}
	}
	p.bftMu.Unlock()
	for _, pm := range proposals {
		_ = pc.send(MsgProposal, pm)
	}
}

// Called after the receiver authenticates the proposal, POL, body and dry
// execution. Only a fresh proposal needs CometBFT PBTS timeliness.
func (p *PeerNode) admitProposalV11(pm *proposalMsgV11) {
	h, err := ledger.DecodeBlockHeaderV11(pm.Block.Header)
	if err != nil {
		return
	}
	vs, tip, _, genesis := p.activeConsensusContext()
	if vs == nil || tip+1 != h.Height {
		return
	}
	if pm.Block.ExamPayload != nil {
		p.chainMu.Lock()
		if rt := p.syncRuntimeV11(); rt != nil && rt.state.IsTechTestnetV11() && rt.state.TipHeader().Hash() == h.PrevHash && rt.material.exam == nil {
			rt.material.exam = pm.Block.ExamPayload.Clone()
		}
		p.chainMu.Unlock()
	}
	timely := pm.ValidRound >= 0 || p.isProposalTimestampTimely(h.TimestampUnix)
	key := hrKey{Height: pm.Height, Round: pm.Round}
	p.bftMu.Lock()
	if p.bft.halted || p.bft.height != pm.Height || p.bft.proposalsByHR[key] != nil {
		p.bftMu.Unlock()
		return
	}
	hash := h.Hash()
	p.bft.blocksV11[hash] = pm.Block
	p.bft.proposalsByHR[key] = &storedProposal{v11: pm, BlockHash: hash, Valid: true, Timely: timely, POLVerified: pm.ValidRound >= 0, POLValSetHash: vs.Hash()}
	p.recordRoundSenderLocked(pm.Height, pm.Round, pm.Proposer)
	outbound, blk, qc, err := p.advanceBFTStateLocked(vs, genesis)
	nrs, changed := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()
	if err != nil {
		p.triggerFatalConsensusStop(err)
		return
	}
	if timely {
		for _, pc := range p.connectedPeers(nil) {
			_ = pc.send(MsgProposal, pm)
		}
	}
	if changed {
		p.BroadcastNewRoundStep(nrs)
	}
	p.flushOutboundBFT(outbound)
	if qc != nil {
		p.commitQuorum(blk, qc)
	} else {
		p.requestPendingQuorumBlockIfNeeded(false, false)
	}
}

// ProposeNextV11 builds a fresh body from the locally verified tip, archived
// precommits and pending evidence. The producer supplies the exam and ordered
// transaction candidates. A POL re-proposal reuses the original body.
func (p *PeerNode) ProposeNextV11(timestamp int64, exam *ledger.BlockExamPayload, candidates []*ledger.Tx) error {
	return p.proposeV11(false, func(state *ledger.ExecutionStateV11, proposer ncrypto.Address, round uint32) (ledger.BlockHeaderV11, ledger.BlockBodyV11, error) {
		return p.assembleProposalV11(state, proposer, round, timestamp, exam, candidates)
	})
}

// TryProposeV11 arms the current round timer and assembles a fresh block
// only on the scheduled validator. Fetching an exam may take longer than
// the round. proposeV11 rechecks the height, round and step before signing.
func (p *PeerNode) TryProposeV11(clock func() int64, fetch func(ledger.ExamSlotV11, int64) (*ledger.BlockExamPayload, error)) error {
	return p.proposeV11(true, func(state *ledger.ExecutionStateV11, proposer ncrypto.Address, round uint32) (ledger.BlockHeaderV11, ledger.BlockBodyV11, error) {
		var header ledger.BlockHeaderV11
		var body ledger.BlockBodyV11
		if clock() <= state.TipHeader().TimestampUnix {
			return header, body, nil
		}
		var exam *ledger.BlockExamPayload
		if slot := state.NextExamSlot(); slot != nil && !slot.TechTestnet {
			var err error
			if fetch == nil {
				return header, body, ledger.ErrExamPayloadInvalid
			}
			exam, err = fetch(*slot, state.CommitTimestamp())
			if err != nil {
				return header, body, err
			}
			if exam == nil {
				return header, body, ledger.ErrExamPayloadInvalid
			}
		}
		p.chainMu.RLock()
		rt := p.syncRuntimeV11()
		if rt.state != state {
			p.chainMu.RUnlock()
			return header, body, nil
		}
		candidates := rt.mempool.Candidates()
		p.chainMu.RUnlock()
		return p.assembleProposalV11(state, proposer, round, clock(), exam, candidates)
	})
}

// ProposeV11 signs an explicitly supplied body after checking every commitment.
// Both entry points follow Tendermint Algorithm 1, lines 10–21.
func (p *PeerNode) ProposeV11(timestamp int64, body ledger.BlockBodyV11) error {
	return p.proposeV11(false, func(state *ledger.ExecutionStateV11, proposer ncrypto.Address, round uint32) (ledger.BlockHeaderV11, ledger.BlockBodyV11, error) {
		h, err := state.BuildProposalHeaderV11(proposer, round, timestamp, body)
		return h, body, err
	})
}

func (p *PeerNode) proposeV11(automatic bool, build func(*ledger.ExecutionStateV11, ncrypto.Address, uint32) (ledger.BlockHeaderV11, ledger.BlockBodyV11, error)) error {
	rt := p.syncRuntimeV11()
	if rt == nil {
		return ErrSignStateRequired
	}
	if rt.solo != nil {
		return p.proposeSoloV11(automatic, build)
	}
	if !rt.voting {
		return ErrSignStateRequired
	}
	p.chainMu.RLock()
	state := rt.state
	p.chainMu.RUnlock()
	if automatic && len(state.State.Committee.Validators.Validators) > 1 && p.PeerCount() == 0 {
		return nil
	}
	p.bftMu.Lock()
	key, store := p.bft.validatorKey, p.bft.signState
	round, validRound := p.bft.round, p.bft.validRound
	pol := append([]ledger.CommitVote(nil), p.bft.validPOL...)
	b := p.bft.blocksV11[p.bft.validHashV11]
	ready := p.bft.height == state.Height()+1 && p.bft.step == StepPropose && !p.bft.halted
	if automatic && ready {
		p.scheduleProposeTimerLocked(p.bft.height, round)
	}
	p.bftMu.Unlock()
	if !ready {
		if automatic {
			return nil
		}
		return ledger.ErrInvalidBlock
	}
	proposer, err := state.State.Committee.Validators.ProposerForRound(state.Height()+1, round, state.TipHeader().Hash())
	if err != nil || proposer.Address != key.Address {
		if automatic {
			return err
		}
		return ledger.ErrUnexpectedProposer
	}
	if validRound < 0 {
		h, body, err := build(state, key.Address, round)
		// Polling before the exam or its alternative is ready is normal.
		// No proposal was signed and the usual round timers stay in force.
		if automatic && (err == errExamPendingV11 || (err == nil && h.Height == 0)) {
			return nil
		}
		if err != nil {
			return err
		}
		sig, err := key.SignDeterministic(ledger.ContextBlock, h.Encode())
		if err != nil {
			return err
		}
		b, err = makeWireBlockV11(h, body, key.PublicKeyBytes(), sig)
		if err != nil {
			return err
		}
	}
	prepared, err := store.prepareProposalV11(state, key, b, round, validRound, pol)
	if err != nil {
		return err
	}
	// Collection may have completed during packing or dry execution. Serialize
	// the last preference check with signing, but never replace a POL value.
	pm, err := func() (*proposalMsgV11, error) {
		if validRound < 0 && len(b.NoExamCertificate) != 0 {
			p.chainMu.RLock()
			defer p.chainMu.RUnlock()
			if rt.state != state || rt.material.exam != nil {
				return nil, ledger.ErrInvalidBlock
			}
		}
		p.bftMu.Lock()
		defer p.bftMu.Unlock()
		if p.bft.halted || p.bft.height != state.Height()+1 || p.bft.round != round || p.bft.step != StepPropose || p.bft.validRound != validRound {
			return nil, ledger.ErrInvalidBlock
		}
		return store.signPreparedProposalV11(state, key, prepared, round, validRound, pol)
	}()
	if err != nil {
		if isFatalWALError(err) {
			p.triggerFatalConsensusStop(err)
		}
		return err
	}
	p.admitProposalV11(pm)
	return p.FatalError()
}
