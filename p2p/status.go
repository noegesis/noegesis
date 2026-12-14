package p2p

import ncrypto "github.com/noegesis/noegesis/crypto"

// BFTRoundState returns a read-only snapshot of the local BFT state machine's
// active consensus height, round, and step without acquiring chainMu.
// ok is false when the BFT state machine has not entered any consensus height
// (e.g., BFT disabled or node just booted before entering height 1).
func (p *PeerNode) BFTRoundState() (height uint64, round uint32, step uint8, ok bool) {
	if p == nil {
		return 0, 0, 0, false
	}
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.height == 0 {
		return 0, 0, 0, false
	}
	return p.bft.height, p.bft.round, uint8(p.bft.step), true
}

// ObservedCommitSignedHeights returns a read-only copy of the highest committed
// block height at which this node observed a cryptographically verified
// precommit voting for the committed block from each validator (including late
// precommits archived in LastCommit that missed the block's QC).
//
// In-memory only: archived late precommits are not persisted to disk and reset
// on node restart (callers merge with persisted QC heights via max). Never
// acquires chainMu and never feeds back into consensus.
func (p *PeerNode) ObservedCommitSignedHeights() map[ncrypto.Address]uint64 {
	if p == nil {
		return nil
	}
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if len(p.bft.observedCommitSigned) == 0 {
		return nil
	}
	out := make(map[ncrypto.Address]uint64, len(p.bft.observedCommitSigned))
	for addr, h := range p.bft.observedCommitSigned {
		out[addr] = h
	}
	return out
}
