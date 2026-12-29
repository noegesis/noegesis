package protocol

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
)

// ManifestCommitmentV12 reads the already verified, escrowed commitment.
// D6 never takes a commitment hash from a reveal or from a download peer.
func (e *EpochEngine) ManifestCommitmentV12(addr ncrypto.Address) (ncrypto.Hash, bool) {
	rec := e.candidates[addr]
	if !e.wireV11 || e.stage != StageReveal || e.noExamStagnant || rec == nil || rec.Commitment == nil || rec.Reveal != nil {
		return ncrypto.Hash{}, false
	}
	return rec.Commitment.Commitment, true
}

// ScreenEligibleV12 uses only the eligible claims selected by the ledger.
// Work on an isolated copy. Absent candidates follow the existing non-reveal
// path, including free slots. No user of this helper can insert an unsigned
// reveal into the source epoch.
func (e *EpochEngine) ScreenEligibleV12(accounts *Ledger, eligible []*RevealSubmission) (*EpochEngine, error) {
	if !e.wireV11 || e.stage != StageReveal || accounts == nil || e.daStore != nil {
		return nil, ErrWrongStage
	}
	dry := e.CloneForDryRun(accounts)
	for _, addr := range dry.candidateOrder {
		if dry.candidates[addr].Reveal != nil {
			return nil, ErrDuplicateReveal
		}
	}
	for _, sub := range eligible {
		if sub == nil || sub.Brain == nil || sub.Brain.Program == nil || sub.Brain.Weights == nil || sub.Epoch != e.epoch || sub.Tier != e.policy.Tier.TierID {
			return nil, ErrNoMatchingCommitment
		}
		commit, ok := dry.ManifestCommitmentV12(sub.MinerAddr)
		if !ok || !ncrypto.VerifyCommitment(commit, ncrypto.CommitmentPayload{MinerAddr: sub.MinerAddr, Tier: sub.Tier, Epoch: sub.Epoch, ArchHash: sub.Brain.ArchHash(), WeightRoot: sub.Brain.WeightRoot(), Nonce: sub.Nonce}) {
			return nil, ErrNoMatchingCommitment
		}
		rec := dry.candidates[sub.MinerAddr]
		rec.Reveal = sub.Clone()
		rec.Status = StatusRevealed
	}
	if err := dry.RunCanaryScreening(); err != nil {
		return nil, err
	}
	if err := dry.RunDeterministicRanking(); err != nil {
		return nil, err
	}
	return dry, nil
}

// ChargeDistributionV12 applies the normal half burn and the additional
// full availability burn without multiplying a large debit by 10,000.
func (l *Ledger) ChargeDistributionV12(sender, proposer ncrypto.Address, fee, extra uint64) error {
	a, _ := l.accounts.Get(sender)
	if fee > a.Balance || extra > a.Balance-fee {
		return ErrInsufficientBalance
	}
	if fee == 0 && extra == 0 {
		return nil
	}
	a.Balance -= fee + extra
	l.accounts = l.accounts.Set(sender, a)
	l.recordTouched(sender)
	burn := fee/2 + extra
	l.totalBurned += burn
	l.sumBalances -= burn
	if fee != 0 {
		p, _ := l.accounts.Get(proposer)
		p.Balance += fee - fee/2
		l.accounts = l.accounts.Set(proposer, p)
		l.recordTouched(proposer)
	}
	return nil
}
