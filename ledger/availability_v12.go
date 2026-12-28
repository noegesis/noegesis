package ledger

import (
	"bytes"
	"encoding/binary"
	"slices"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// AvailabilityWindowV12 is derived by the caller from the epoch policy.
// D8 sets the policy parameters. Timestamp minima are in seconds.
type AvailabilityWindowV12 struct {
	Exam, Reveal, Avail, Canary, Final                  uint64
	MinReveal, MinAvailability, MinCanary, MinChallenge int64
}

// DistributionBlockV12 carries only the D5/D6 portion of a block. The
// caller supplies the authenticated committee at H_reveal, never a set
// selected by the submitter. Other v12 transactions await integration.
type DistributionBlockV12 struct {
	Height       uint64
	Timestamp    int64
	Proposer     ncrypto.Address
	Reveals      []*ManifestRevealTxV12
	Attestations []*AttestationTxV12
}

type availabilityRecord struct {
	admission ManifestAdmissionV12
	manifest  *BrainManifestV1
	claims    *protocol.RevealSubmission
	attesters []ncrypto.Address
	eligible  bool
}

// AvailabilityStateV12 is a persistent snapshot, separate from v11 execution.
// Once published its fields and the candidate snapshots are immutable.
type AvailabilityStateV12 struct {
	work                  *evaluationInputV12
	settlement            *protocol.EpochSummary
	common                StateRootInputV11
	epoch                 *protocol.EpochEngine
	policy                ManifestPolicyV12
	window                AvailabilityWindowV12
	height                uint64
	timestamp, phaseStart int64
	budget                ManifestBudgetV12
	records               []availabilityRecord
	snapshot              *ValidatorSet
	decided               bool
}

func NewAvailabilityV12(common StateRootInputV11, e *protocol.EpochEngine, p ManifestPolicyV12, w AvailabilityWindowV12, examTime int64) (*AvailabilityStateV12, error) {
	if w.Exam == 0 || w.Exam >= w.Reveal || w.Reveal >= w.Avail ||
		w.Avail >= w.Canary || w.Canary >= w.Final || examTime < 0 ||
		min(w.MinReveal, w.MinAvailability, w.MinCanary, w.MinChallenge) < 0 {
		return nil, ErrInvalidEpochSchedule
	}
	if e == nil || e.Stage() != protocol.StageReveal || e.Epoch() == 0 || e.Epoch() == ^uint64(0) ||
		common.Bonding == nil || common.Bonding.Ledger == nil || common.Committee == nil ||
		p.MaxCandidatesPerEpoch == 0 || p.TierID != e.Policy().Tier.TierID {
		return nil, ErrInvalidBlock
	}
	common.Bonding = common.Bonding.Clone()
	common.Committee = common.Committee.Clone()
	common.FreeSlotBanUntilEpoch = copyBansV12(common.FreeSlotBanUntilEpoch)
	return &AvailabilityStateV12{common: common, epoch: e.CloneForDryRun(common.Bonding.Ledger), policy: p, window: w, height: w.Exam, timestamp: examTime, phaseStart: examTime}, nil
}

func copyBansV12(src map[ncrypto.Address]uint64) map[ncrypto.Address]uint64 {
	out := make(map[ncrypto.Address]uint64, len(src))
	for _, a := range ncrypto.SortedAddressKeys(src) {
		out[a] = src[a]
	}
	return out
}

func (s *AvailabilityStateV12) find(key ncrypto.Hash) *availabilityRecord {
	for i := range s.records {
		if s.records[i].admission.CandidateKey == key {
			return &s.records[i]
		}
	}
	return nil
}

func (s *AvailabilityStateV12) Eligible(key ncrypto.Hash) bool {
	r := s.find(key)
	return s.decided && r != nil && r.eligible
}

func (s *AvailabilityStateV12) Attesters(key ncrypto.Hash) []ncrypto.Address {
	if r := s.find(key); r != nil {
		return slices.Clone(r.attesters)
	}
	return nil
}

func (s *AvailabilityStateV12) charge(e *Tx, proposer ncrypto.Address, burn uint64) error {
	nonce, _ := s.common.Nonces.Get(e.Sender)
	if e.Nonce != nonce || nonce == ^uint64(0) {
		return ErrInvalidNonce
	}
	if err := s.common.Bonding.Ledger.ChargeDistributionV12(e.Sender, proposer, e.Fee, burn); err != nil {
		return ErrInsufficientFunds
	}
	s.common.Nonces = s.common.Nonces.Set(e.Sender, nonce+1)
	return nil
}

func (s *AvailabilityStateV12) applyReveal(tx *ManifestRevealTxV12, proposer ncrypto.Address) error {
	e := &tx.Envelope
	commit, ok := s.epoch.ManifestCommitmentV12(e.Sender)
	if !ok {
		return protocol.ErrNoMatchingCommitment
	}
	for _, r := range s.records {
		if r.claims.MinerAddr == e.Sender {
			return protocol.ErrDuplicateReveal
		}
	}
	a, err := tx.Admit(s.policy, s.epoch.Epoch(), commit, s.budget, s.common.Bonding.Ledger.BalanceOf(e.Sender))
	if err != nil {
		return err
	}
	m, err := DecodeBrainManifestV1(tx.Manifest)
	if err != nil {
		return err
	}
	if err = s.charge(e, proposer, a.AvailabilityBurn); err != nil {
		return err
	}
	s.records = append(s.records, availabilityRecord{admission: a, manifest: m, claims: e.Reveal.Clone()})
	s.budget = a.Next
	return nil
}

func compareAttesters(a, b ncrypto.Address) int { return bytes.Compare(a[:], b[:]) }

func (s *AvailabilityStateV12) applyAttestation(tx *AttestationTxV12, proposer ncrypto.Address) error {
	if err := tx.Verify(s.policy.MaxCandidatesPerEpoch); err != nil {
		return err
	}
	sender := tx.Envelope.Sender
	v, member := s.snapshot.byAddr[sender]
	if !member || !bytes.Equal(v.PubKey, tx.Envelope.SenderPubKey) || tx.Attest.Epoch != s.epoch.Epoch() {
		return ErrInvalidAttestation
	}
	for _, key := range tx.Attest.Candidates {
		rec := s.find(key)
		if rec == nil {
			return ErrInvalidAttestation
		}
		i, dup := slices.BinarySearchFunc(rec.attesters, sender, compareAttesters)
		if dup {
			return ErrInvalidAttestation
		}
		rec.attesters = slices.Insert(rec.attesters, i, sender)
	}
	return s.charge(&tx.Envelope, proposer, 0)
}

// ApplyBlock operates on a private successor. A bad suffix cannot retain
// earlier votes, charges, nonce changes or a partial eligibility decision.
func (s *AvailabilityStateV12) ApplyBlock(b DistributionBlockV12, committee *CommitteeStateV11, ready *PreparedEvaluationV12) (*AvailabilityStateV12, error) {
	if s == nil || s.height >= s.window.Final || b.Height != s.height+1 {
		return nil, ErrChainLinkBroken
	}
	w, h := s.window, b.Height
	if b.Timestamp <= s.timestamp {
		return nil, ErrInvalidTimestamp
	}
	if len(b.Reveals) > MaxBlockTxs || len(b.Attestations) > MaxBlockTxs {
		return nil, ErrBlockTooLarge
	}
	if len(b.Reveals) > 0 && h > w.Reveal || len(b.Attestations) > 0 && (h <= w.Reveal || h >= w.Avail) {
		return nil, ErrTxWindowClosed
	}
	if (h == w.Reveal) != (committee != nil) {
		return nil, ErrInvalidBlock
	}
	next := *s
	next.timestamp, next.height = b.Timestamp, h
	var minDuration int64
	switch h {
	case w.Reveal:
		minDuration = w.MinReveal
	case w.Avail:
		minDuration = w.MinAvailability
	case w.Canary:
		minDuration = w.MinCanary
	case w.Final:
		minDuration = w.MinChallenge
	}
	if b.Timestamp-s.phaseStart < minDuration {
		return nil, ErrPhaseDurationTooShort
	}
	if h == w.Reveal || h == w.Avail || h == w.Canary {
		next.phaseStart = b.Timestamp
	}
	if h == w.Reveal {
		if committee.Tip != h-1 || committee.Validators == nil || len(committee.Validators.Validators) > protocol.MaxActiveValidators {
			return nil, ErrInvalidBlock
		}
		set, err := NewValidatorSet(committee.Validators.Validators)
		if err != nil {
			return nil, err
		}
		if set.TotalPower != committee.Validators.TotalPower || set.Hash() != committee.Validators.Hash() {
			return nil, ErrInvalidBlock
		}
		if set.TotalPower > protocol.MaxTotalVotingPower {
			return nil, ErrTotalVotingPowerExceeded
		}
		next.snapshot = set
	}
	if h == w.Avail {
		next.records = slices.Clone(s.records)
		next.decided = true
		next.work = &evaluationInputV12{w.Canary}
		for i, r := range next.records {
			var power uint64
			for _, a := range r.attesters {
				power += s.snapshot.byAddr[a].VotingPower
			}
			next.records[i].eligible = power >= s.snapshot.QuorumPower()
		}
	}
	if h == w.Canary || h == w.Final {
		if err := next.consume(ready); err != nil {
			return nil, err
		}
	}
	if len(b.Reveals)+len(b.Attestations) == 0 {
		return &next, nil
	}
	next.common.Bonding = s.common.Bonding.Clone()
	next.epoch = s.epoch.CloneForDryRun(next.common.Bonding.Ledger)
	next.records = slices.Clone(s.records)
	for i, r := range next.records {
		next.records[i].attesters = slices.Clone(r.attesters)
	}
	var total uint64
	for _, tx := range b.Reveals {
		size, err := tx.EstimateBytes()
		if err != nil {
			return nil, err
		}
		if size > MaxBlockTxBytes-total {
			return nil, ErrBlockTooLarge
		}
		total += size
		if err := next.applyReveal(tx, b.Proposer); err != nil {
			return nil, err
		}
	}
	for _, tx := range b.Attestations {
		size, err := tx.EstimateBytes(s.policy.MaxCandidatesPerEpoch)
		if err != nil {
			return nil, err
		}
		if size > MaxBlockTxBytes-total {
			return nil, ErrBlockTooLarge
		}
		total += size
		if err := next.applyAttestation(tx, b.Proposer); err != nil {
			return nil, err
		}
	}
	return &next, nil
}

// SPEC-003 §3.9.4. Commit only the canonical snapshot and replayed records.
// Work queues, files, progress and prepared results are never hashed.
func (s *AvailabilityStateV12) extension() []byte {
	if s.height == s.window.Final {
		return []byte{0}
	}
	b := binary.BigEndian.AppendUint64([]byte{1}, s.epoch.Epoch())
	if s.snapshot == nil {
		b = append(b, 0)
	} else {
		root := s.snapshot.Hash()
		b = append(b, 1)
		b = append(b, root[:]...)
	}
	b = append(b, availabilityBool(s.decided))
	b = binary.BigEndian.AppendUint32(b, s.budget.Candidates)
	b = binary.BigEndian.AppendUint64(b, s.budget.WeightBytes)
	for _, r := range s.records {
		b = append(b, r.admission.CandidateKey[:]...)
		b = append(b, r.admission.ManifestHash[:]...)
		b = binary.BigEndian.AppendUint64(b, r.admission.PayloadBytes)
		b = binary.BigEndian.AppendUint32(b, uint32(len(r.attesters)))
		for _, addr := range r.attesters {
			b = append(b, addr[:]...)
		}
		if s.decided {
			b = append(b, availabilityBool(r.eligible))
		}
	}
	return b
}

func availabilityBool(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// StateRoot uses the existing common state in pre-activation trials. The
// policy encoding and its golden are deliberately left for D8.
func (s *AvailabilityStateV12) StateRoot() ncrypto.Hash {
	root := ComputeStateRootV11(s.common)
	return ncrypto.DomainHash("noegesis/v1/state-availability", root[:], s.extension())
}
