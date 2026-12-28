package ledger

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

// PreparedEvaluationV12 is local and opaque. Its input is the particular
// immutable snapshot that froze the work. It cannot be decoded from a block.
// The isolated distribution transition accepts no account mutations between
// fixing the inputs and consuming this result.
type PreparedEvaluationV12 struct {
	input         *evaluationInputV12
	epoch         *protocol.EpochEngine
	accounts      *protocol.Ledger
	summary       *protocol.EpochSummary
	arch, weights ncrypto.Hash
}

type evaluationInputV12 struct{ due uint64 }

// PrepareEvaluation runs on a worker outside block application. Only
// H_avail and H_canary create jobs. A late worker can use any intervening
// snapshot that still carries that exact input. No clock or I/O is needed.
func (s *AvailabilityStateV12) PrepareEvaluation(brains map[ncrypto.Hash]*evalvm.Brain) (*PreparedEvaluationV12, error) {
	if s == nil || s.work == nil || s.height >= s.work.due {
		return nil, ErrInvalidBlock
	}
	result := &PreparedEvaluationV12{input: s.work, accounts: s.common.Bonding.Ledger.Clone()}
	if s.work.due == s.window.Canary {
		var eligible []*protocol.RevealSubmission
		for i := range s.records {
			rec := &s.records[i]
			if !rec.eligible {
				continue
			}
			brain := brains[rec.admission.CandidateKey]
			if err := rec.match(brain); err != nil {
				return nil, err
			}
			sub := *rec.claims
			sub.Brain = brain
			eligible = append(eligible, &sub)
		}
		epoch, err := s.epoch.ScreenEligibleV12(result.accounts, eligible)
		if err != nil {
			return nil, err
		}
		result.epoch = epoch
	} else {
		epoch := s.epoch.CloneForDryRun(result.accounts)
		summary, err := epoch.FinalizeRatchetAndMint()
		if err != nil {
			return nil, err
		}
		result.summary = summary
		baseline := epoch.Baseline()
		result.arch, result.weights = baseline.ArchHash(), baseline.WeightRoot()
		result.epoch, err = protocol.NewEpochEngineV11(epoch.Epoch()+1, epoch.Policy(), result.accounts, baseline)
		if err != nil {
			return nil, err
		}
	}
	if err := result.accounts.CheckConservation(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *AvailabilityStateV12) consume(p *PreparedEvaluationV12) error {
	if p == nil || s.work == nil || s.work != p.input || s.height != s.work.due || p.epoch == nil || p.accounts == nil {
		return ErrEvaluationPending
	}
	// Do not mutate the predecessor's shared bonding state or a cached job.
	bond := *s.common.Bonding
	bond.Ledger = p.accounts
	s.common.Bonding = &bond
	s.epoch = p.epoch
	if s.height == s.window.Canary {
		s.work = &evaluationInputV12{s.window.Final}
		return nil
	}
	s.common.BaselineArchHash, s.common.BaselineWeightRoot = p.arch, p.weights
	s.common.FreeSlotBanUntilEpoch = copyBansV12(s.common.FreeSlotBanUntilEpoch)
	for _, a := range p.summary.SlashedFreeSlotMiners {
		until, ok := addCheckedU64(p.summary.Epoch, s.epoch.Policy().FreeSlotFraudCooldownEpochs)
		if !ok {
			return ErrInvalidEpochSchedule
		}
		if until > s.common.FreeSlotBanUntilEpoch[a] {
			s.common.FreeSlotBanUntilEpoch[a] = until
		}
	}
	s.settlement = p.summary
	s.records = nil
	s.budget = ManifestBudgetV12{}
	s.snapshot = nil
	s.work = nil
	s.decided = false
	return nil
}

func (s *AvailabilityStateV12) Settlement() *protocol.EpochSummary { return s.settlement.Clone() }
