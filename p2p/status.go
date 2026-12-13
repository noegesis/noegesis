package p2p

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
