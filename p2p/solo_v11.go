package p2p

import (
	"errors"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// A trusted devnet uses a distinct signed-block path and never starts BFT.
// Retain only the initial state for reconstructing a disputed predecessor.
type soloGenesisSourceV11 interface {
	SoloGenesisV11() *ledger.ExecutionStateV11
}

type soloRuntimeV11 struct {
	genesis *ledger.ExecutionStateV11
	signer  *ncrypto.KeyPair
	save    func(uint64, ncrypto.Hash, ncrypto.Hash, []byte) error
}

// EnableSoloProposerV11 attaches the validated journal before any network
// worker starts. A transport key or a synced observer cannot enable signing.
func (p *PeerNode) EnableSoloProposerV11(key *ncrypto.KeyPair, save func(uint64, ncrypto.Hash, ncrypto.Hash, []byte) error) error {
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	p.chainMu.Lock()
	defer p.chainMu.Unlock()
	rt := p.syncRuntimeV11()
	if rt == nil || rt.solo == nil || rt.solo.signer != nil || key == nil || save == nil ||
		p.networkStarted || p.reconnectStarted || p.FatalError() != nil {
		return ErrSignStateRequired
	}
	select {
	case <-p.closed:
		return ErrSignStateRequired
	default:
	}
	derived, err := ncrypto.KeyPairFromSeed(key.Seed())
	if err != nil || derived.Address != rt.state.State.Committee.SoloProposer || derived.Address != key.Address ||
		ncrypto.AddressFromPublicKey(key.PublicKeyBytes()) != derived.Address {
		return ledger.ErrUnexpectedProposer
	}
	rt.solo.signer, rt.solo.save = derived, save
	return nil
}

func (p *PeerNode) proposeSoloV11(automatic bool, build func(*ledger.ExecutionStateV11, ncrypto.Address, uint32) (ledger.BlockHeaderV11, ledger.BlockBodyV11, error)) error {
	p.chainMu.RLock()
	rt := p.syncRuntimeV11()
	state, key := rt.state, rt.solo.signer
	p.chainMu.RUnlock()
	if key == nil {
		return ErrSignStateRequired
	}
	h, body, err := build(state, key.Address, 0)
	if err != nil || (automatic && h.Height == 0) {
		return err
	}
	p.chainMu.Lock()
	select {
	case <-p.closed:
		p.chainMu.Unlock()
		return ErrSignStateRequired
	default:
	}
	if err := p.FatalError(); err != nil {
		p.chainMu.Unlock()
		return err
	}
	if rt.state != state {
		p.chainMu.Unlock()
		return ledger.ErrChainLinkBroken
	}
	sig, err := key.SignDeterministic(ledger.ContextBlock, h.Encode())
	if err != nil {
		p.chainMu.Unlock()
		return err
	}
	block, err := makeWireBlockV11(h, body, key.PublicKeyBytes(), sig)
	if err != nil {
		p.chainMu.Unlock()
		return err
	}
	frame, err := encodeWireFrame(MsgBlock, block)
	if err != nil {
		p.chainMu.Unlock()
		return err
	}
	record, err := ReplayCertifiedRecordV11(state, frame)
	if err != nil {
		p.chainMu.Unlock()
		return err
	}
	// The signed frame is private until both durable writes succeed.
	if err := rt.solo.save(h.Height, h.PrevHash, h.Hash(), frame); err != nil {
		return p.stopSoloLockedV11(err)
	}
	return p.publishSoloLockedV11(record, frame)
}

// A local failure or an authenticated fork halts the chain, never a relay.
func (p *PeerNode) stopSoloLockedV11(err error) error {
	fatal := p.LatchFatalStop(fmt.Errorf("%w: single proposer: %w", ErrFatalConsensusCommit, err))
	p.chainMu.Unlock()
	p.triggerFatalConsensusStop(fatal)
	return fatal
}

func (p *PeerNode) publishSoloLockedV11(record *CertifiedRecordV11, frame []byte) error {
	next := record.State
	rt := p.syncRuntimeV11()
	height := next.Height()
	if err := rt.history.SaveCertifiedV11(height, frame); err != nil {
		return p.stopSoloLockedV11(err)
	}
	rt.state = next
	rt.mempool.Advance(next)
	rt.index.AppendRecord(record)
	p.chainMu.Unlock()
	for _, pc := range p.connectedPeers(nil) {
		_ = pc.enqueueBlockRange(height, height, true)
	}
	return nil
}

func (r *blockReceiverV11) receiveSoloV11(pc *peerConn, h ledger.BlockHeaderV11, b *wireBlockV11) bool {
	p, rt := r.node, r.runtime
	if h.Height == 0 || b.QC != nil || h.Proposer != rt.solo.genesis.State.Committee.SoloProposer ||
		ncrypto.AddressFromPublicKey(b.ProposerPubKey) != h.Proposer ||
		ncrypto.Verify(b.ProposerPubKey, ledger.ContextBlock, b.Header, b.ProposerSig) != nil {
		return false
	}
	p.chainMu.Lock()
	if p.FatalError() != nil {
		p.chainMu.Unlock()
		return true
	}
	tip := rt.state.Height()
	if h.Height > tip+1 {
		p.chainMu.Unlock()
		_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: tip + 1})
		return false
	}
	if h.PrevHash != rt.index.blocks[h.Height-1].Hash ||
		(h.Height <= tip && rt.index.blocks[h.Height].Hash == h.Hash()) {
		p.chainMu.Unlock()
		return false
	}
	frame, err := encodeWireFrame(MsgBlock, b)
	if err != nil {
		p.chainMu.Unlock()
		return false
	}
	state := rt.state
	if h.Height <= tip {
		// Only a second authenticated header for the same predecessor can
		// trigger this replay. A malformed alternate must not halt the node.
		state = rt.solo.genesis
		for height := uint64(1); height < h.Height; height++ {
			stored, err := rt.history.ReadCertifiedV11(height)
			if err != nil {
				_ = p.stopSoloLockedV11(err)
				return true
			}
			state, err = ReplayCertifiedV11(state, stored)
			if err != nil || state.TipHeader().Hash() != rt.index.blocks[height].Hash {
				_ = p.stopSoloLockedV11(errors.New("invalid stored single-proposer history"))
				return true
			}
		}
	}
	record, err := ReplayCertifiedRecordV11(state, frame)
	if err != nil {
		p.chainMu.Unlock()
		return false
	}
	if h.Height <= tip || rt.solo.signer != nil {
		_ = p.stopSoloLockedV11(fmt.Errorf("signer equivocation or unexpected signed successor at height %d", h.Height))
		return true
	}
	return p.publishSoloLockedV11(record, frame) != nil
}
