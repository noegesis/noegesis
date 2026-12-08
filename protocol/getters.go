package protocol

import (
	"bytes"
	"sort"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/storage"
)

// Read-only getters and controlled conservation-preserving mutators on Ledger
// (Consensus Invariant #5: all mutable state fields are unexported so external
// packages cannot mutate balances or supply counters directly).

// BalanceOf returns the liquid balance (in noets) for addr.
func (l *Ledger) BalanceOf(addr ncrypto.Address) uint64 {
	if l == nil {
		return 0
	}
	return l.balances[addr]
}

// LockedBondOf returns the escrowed bond balance (in noets) for addr.
func (l *Ledger) LockedBondOf(addr ncrypto.Address) uint64 {
	if l == nil {
		return 0
	}
	return l.lockedBonds[addr]
}

// TotalGenesis returns cumulative genesis-seeded noets.
func (l *Ledger) TotalGenesis() uint64 {
	if l == nil {
		return 0
	}
	return l.totalGenesis
}

// TotalMinted returns cumulative Proof-of-Intelligence minted noets.
func (l *Ledger) TotalMinted() uint64 {
	if l == nil {
		return 0
	}
	return l.totalMinted
}

// TotalBurned returns cumulative permanently burned noets.
func (l *Ledger) TotalBurned() uint64 {
	if l == nil {
		return 0
	}
	return l.totalBurned
}

// SortedAddresses returns all tracked addresses in balances or lockedBonds
// in canonical ascending byte order (for bit-exact deterministic StateRoot computation).
func (l *Ledger) SortedAddresses() []ncrypto.Address {
	if l == nil {
		return nil
	}
	seen := make(map[ncrypto.Address]struct{}, len(l.balances)+len(l.lockedBonds))
	addrs := make([]ncrypto.Address, 0, len(l.balances)+len(l.lockedBonds))
	for a := range l.balances {
		seen[a] = struct{}{}
		addrs = append(addrs, a)
	}
	for a := range l.lockedBonds {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			addrs = append(addrs, a)
		}
	}
	sort.Slice(addrs, func(i, j int) bool {
		return bytes.Compare(addrs[i][:], addrs[j][:]) < 0
	})
	return addrs
}

// Transfer atomically moves amount liquid noets from sender to recipient.
func (l *Ledger) Transfer(from, to ncrypto.Address, amount uint64) error {
	if l.balances[from] < amount {
		return ErrInsufficientBalance
	}
	l.balances[from] -= amount
	l.balances[to] += amount
	return nil
}

// CollectFee deducts fee from sender, burns burnBps/10000 permanently, and
// credits the remainder to proposer, returning the proposer's tip.
func (l *Ledger) CollectFee(sender, proposer ncrypto.Address, fee, burnBps uint64) (tip uint64, err error) {
	if fee == 0 {
		return 0, nil
	}
	if l.balances[sender] < fee {
		return 0, ErrInsufficientBalance
	}
	l.balances[sender] -= fee
	burn := (fee * burnBps) / BasisPoints
	tip = fee - burn
	l.totalBurned += burn
	l.balances[proposer] += tip
	return tip, nil
}

// Read-only getters on EpochEngine (Consensus Invariant #5: all mutable state
// fields on EpochEngine are unexported).

func (e *EpochEngine) Epoch() uint64                           { return e.epoch }
func (e *EpochEngine) Policy() NichePolicy                     { return e.policy }
func (e *EpochEngine) Stage() Stage                            { return e.stage }
func (e *EpochEngine) Baseline() *evalvm.Brain                 { return e.baseline }
func (e *EpochEngine) BaselineManifest() *storage.BrainManifest { return e.baselineManifest }
func (e *EpochEngine) FutureBlockHash() ncrypto.Hash           { return e.futureBlockHash }
func (e *EpochEngine) ExamRoot() ncrypto.Hash                  { return e.examRoot }
func (e *EpochEngine) CanaryExam() *evalvm.Exam                { return e.canaryExam }
func (e *EpochEngine) FullExam() *evalvm.Exam                  { return e.fullExam }
func (e *EpochEngine) NoExamStagnant() bool                    { return e.noExamStagnant }
func (e *EpochEngine) FreeSlotsUsed() int                      { return e.freeSlotsUsed }
func (e *EpochEngine) CandidateCount() int                     { return len(e.candidates) }
func (e *EpochEngine) Summary() *EpochSummary                  { return e.summary }

// HasCandidate reports whether addr has submitted a commitment in this epoch.
func (e *EpochEngine) HasCandidate(addr ncrypto.Address) bool {
	if e == nil {
		return false
	}
	_, ok := e.candidates[addr]
	return ok
}

// CandidateBond returns the escrowed bond for addr's commitment in this epoch.
func (e *EpochEngine) CandidateBond(addr ncrypto.Address) (uint64, bool) {
	if e == nil {
		return 0, false
	}
	rec, ok := e.candidates[addr]
	if !ok || rec == nil || rec.Commitment == nil {
		return 0, false
	}
	return rec.Commitment.Bond, true
}

// CandidateStatus returns the status of addr's candidate record in this epoch.
func (e *EpochEngine) CandidateStatus(addr ncrypto.Address) (CandidateStatus, bool) {
	if e == nil {
		return "", false
	}
	rec, ok := e.candidates[addr]
	if !ok || rec == nil {
		return "", false
	}
	return rec.Status, true
}

// AttachOverlayStore binds a dry-run CASStore overlay on a cloned EpochEngine.
func (e *EpochEngine) AttachOverlayStore(overlay *storage.CASStore) {
	if e == nil {
		return
	}
	e.daStore = overlay
	e.skipGC = true
}

// FinalizeDryRunStore swaps the committed parent CASStore back onto a dry-run
// EpochEngine after atomic block commit.
func (e *EpochEngine) FinalizeDryRunStore(parent *storage.CASStore) {
	if e == nil {
		return
	}
	if parent != nil {
		e.daStore = parent
	}
	e.skipGC = false
}
