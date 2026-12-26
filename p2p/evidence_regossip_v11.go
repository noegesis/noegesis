package p2p

import (
	"errors"
	"fmt"

	"github.com/noegesis/noegesis/ledger"
)

// EvidenceRegossipIntervalBlocks is the local-policy block-height cadence for
// periodic Wire v11 evidence re-gossip over MsgEvidence (SPEC-003 §3.6,
// docs/WIRE-V11-PLAN.md item 05b). This constant is strictly local node policy
// and does not affect block validity, wire encoding, or state roots.
const EvidenceRegossipIntervalBlocks uint64 = 10

// SelectEvidenceForRegossipV11 is a pure height-triggered selector returning
// deep copies of all pending v11 evidence entries (in canonical Height, Offender
// order) when committedHeight is a positive multiple of
// EvidenceRegossipIntervalBlocks, and nil at all other heights (including 0).
func SelectEvidenceForRegossipV11(committedHeight uint64, pool *ledger.EvidencePoolV11) []*ledger.EquivocationEvidence {
	if committedHeight == 0 || committedHeight%EvidenceRegossipIntervalBlocks != 0 || pool == nil {
		return nil
	}
	return pool.PendingEvidence()
}

func (p *PeerNode) isClosedForRegossipV11() bool {
	if p == nil {
		return true
	}
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

// RegossipEvidenceAtHeightV11 broadcasts every pending evidence selected by
// SelectEvidenceForRegossipV11 over MsgEvidence, returning the number of
// evidence items broadcast. Respects graceful shutdown (#119): once SignalClose
// or Close has closed p.closed, it performs zero broadcasts and returns 0.
//
// Height-triggered with no background timer.
func (p *PeerNode) RegossipEvidenceAtHeightV11(committedHeight uint64, pool *ledger.EvidencePoolV11) int {
	if p.isClosedForRegossipV11() {
		return 0
	}
	evs := SelectEvidenceForRegossipV11(committedHeight, pool)
	if len(evs) == 0 {
		return 0
	}
	sent := 0
	for _, ev := range evs {
		if p.isClosedForRegossipV11() {
			break
		}
		p.BroadcastEvidence(ev, nil)
		sent++
	}
	return sent
}

// EvidenceStoreV11 is owned by one peer and serialized by its chain lock.
type EvidenceStoreV11 interface {
	Submit(ledger.EvidenceChainV11, *ledger.EquivocationEvidence, ledger.EvidenceSourceV11) (bool, error)
	PruneAfterBlock(ledger.EvidenceChainV11) (ledger.EvidencePoolPruneReportV11, error)
	Pool() *ledger.EvidencePoolV11
}

func (rt *syncRuntimeV11) receiveEvidence(p *PeerNode, pc *peerConn, ev *ledger.EquivocationEvidence) (stop, invalid bool) {
	source := ledger.EvidenceSourceRemote
	if pc == nil {
		source = ledger.EvidenceSourceLocal
		ev = ev.Clone()
		ev.RoundB = ev.Round
	} else if p.hasSeenEvidence(ev.HashV11()) {
		p.seenEvMu.Lock()
		p.dedupedEvidence++
		p.seenEvMu.Unlock()
		return false, false
	}
	p.chainMu.Lock()
	if p.FatalError() != nil {
		p.chainMu.Unlock()
		return true, false
	}
	added, err := rt.evidence.Submit(rt.state, ev, source)
	if err != nil && !isObjectiveInvalidEvidenceError(err) && !errors.Is(err, ledger.ErrStaleEvidence) &&
		!errors.Is(err, ledger.ErrDuplicateEvidence) && !errors.Is(err, ledger.ErrMempoolFull) {
		fatal := p.LatchFatalStop(fmt.Errorf("p2p: persist v11 evidence: %w", err))
		p.chainMu.Unlock()
		p.triggerFatalConsensusStop(fatal)
		return true, false
	}
	p.chainMu.Unlock()
	if err != nil {
		return false, isObjectiveInvalidEvidenceError(err)
	}
	p.markSeenEvidence(ev.HashV11())
	if added {
		p.BroadcastEvidence(ev, pc)
	}
	return false, false
}

func (rt *syncRuntimeV11) regossip(p *PeerNode, height uint64) {
	if height%EvidenceRegossipIntervalBlocks != 0 {
		return
	}
	p.chainMu.RLock()
	pending := rt.evidence.Pool()
	p.chainMu.RUnlock()
	p.RegossipEvidenceAtHeightV11(height, pending)
}
