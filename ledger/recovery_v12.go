package ledger

import (
	"encoding/binary"
	"github.com/noegesis/noegesis/protocol"
	"slices"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
)

// DistributionViewV12 contains detached descriptors only. Recovery derives
// it from replay, never from a saved worker or the contents of a cache.
type DistributionViewV12 struct {
	Epoch, Height, Due uint64
	Window             AvailabilityWindowV12
	Baseline           ncrypto.Hash
	Candidates         []RecoveryCandidateV12
	Tier               evalvm.TierLimits
}

type RecoveryCandidateV12 struct {
	Key       ncrypto.Hash
	Manifest  BrainManifestV1
	Eligible  bool
	Attesters []ncrypto.Address
}

func (s *AvailabilityStateV12) DistributionViewV12() DistributionViewV12 {
	v := DistributionViewV12{Epoch: s.epoch.Epoch(), Height: s.height, Window: s.window, Baseline: s.common.BaselineWeightRoot, Tier: s.epoch.Policy().Tier}
	if s.work != nil {
		v.Due = s.work.due
	}
	if s.height == s.window.Final {
		v.Epoch--
	}
	for _, r := range s.records {
		m := *r.manifest
		m.Program = slices.Clone(m.Program)
		v.Candidates = append(v.Candidates, RecoveryCandidateV12{r.admission.CandidateKey, m, s.decided && r.eligible, slices.Clone(r.attesters)})
	}
	return v
}

// RetentionOpeningV12 opens the signed pre-settlement commitment. The
// extension disappears one block later. Only eligible manifests are needed.
type RetentionOpeningV12 struct {
	CommonRoot ncrypto.Hash
	Extension  []byte
	Manifests  [][]byte
}

func (s *AvailabilityStateV12) RetentionOpeningV12() (RetentionOpeningV12, error) {
	if s.height != s.window.Final-1 || !s.decided {
		return RetentionOpeningV12{}, ErrInvalidBlock
	}
	o := RetentionOpeningV12{CommonRoot: ComputeStateRootV11(s.common), Extension: s.extension()}
	for _, r := range s.records {
		if !r.eligible {
			continue
		}
		b, err := r.manifest.Encode()
		if err != nil {
			return RetentionOpeningV12{}, err
		}
		o.Manifests = append(o.Manifests, b)
	}
	return o, nil
}

// Open against the root of a previously authenticated header, not a hash
// supplied by the same source as the opening. No archived scores are used.
func (o RetentionOpeningV12) verify(epoch uint64, root ncrypto.Hash, p ManifestPolicyV12) ([]BrainManifestV1, error) {
	b := o.Extension
	// tag, epoch, snapshot tag, validator hash, decided, count, total
	const prefix = 55
	if len(b) < prefix || b[0] != 1 || binary.BigEndian.Uint64(b[1:]) != epoch || b[9] != 1 || b[42] != 1 {
		return nil, ErrInvalidBlock
	}
	count, total := binary.BigEndian.Uint32(b[43:]), binary.BigEndian.Uint64(b[47:])
	if count > p.MaxCandidatesPerEpoch || total > p.MaxEpochWeightBytes || uint64(len(b)-prefix) > uint64(count)*(77+32*protocol.MaxActiveValidators) ||
		ncrypto.DomainHash("noegesis/v1/state-availability", o.CommonRoot[:], b) != root {
		return nil, ErrInvalidBlock
	}
	b = b[prefix:]
	var keep []BrainManifestV1
	for i := uint32(0); i < count; i++ {
		if len(b) < 77 {
			return nil, ErrInvalidBlock
		}
		hash := ncrypto.Hash(b[32:64])
		size, n := binary.BigEndian.Uint64(b[64:]), binary.BigEndian.Uint32(b[72:])
		if n > protocol.MaxActiveValidators || uint64(len(b)) < 77+32*uint64(n) || size > total || size > p.MaxWeightBytes {
			return nil, ErrInvalidBlock
		}
		total -= size
		b = b[76+32*n:]
		eligible := b[0]
		b = b[1:]
		if eligible == 0 {
			continue
		}
		if eligible != 1 || len(keep) >= len(o.Manifests) {
			return nil, ErrInvalidBlock
		}
		raw := o.Manifests[len(keep)]
		m, err := DecodeBrainManifestV1(raw)
		if err != nil || m.TotalPayloadBytes != size || m.TierID != p.TierID || ncrypto.DomainHash(domainManifestV1, raw) != hash {
			return nil, ErrInvalidManifest
		}
		keep = append(keep, *m)
	}
	if len(b) != 0 || total != 0 || len(keep) != len(o.Manifests) {
		return nil, ErrInvalidBlock
	}
	return keep, nil
}

// CheckpointTrustV12 is supplied independently of the archive. Clock values
// are provided by the operator layer, never read during execution.
type CheckpointTrustV12 struct {
	Genesis, Hash                      ncrypto.Hash
	Height, CurrentHeight, EpochBlocks uint64
	Now                                int64
	TrustSeconds, UnbondSeconds        uint64
	Network                            string
	Schedule                           EpochSchedule
	Policy                             ManifestPolicyV12
}

type CertifiedHeaderV12 struct {
	Header  BlockHeaderV11
	Members []Validator
	QC      *QuorumCertificate
}

// CheckpointImageV12 is a decoded, untrusted image. The node streams
// consecutive certified headers, beginning at zero.
type CheckpointImageV12 struct {
	Common   StateRootInputV11
	Baseline []byte
	Openings []RetentionOpeningV12
}

// CheckpointChainV12 checks one header at a time. The accumulator retains
// only the signing-window committees and the last two pre-final roots.
type CheckpointChainV12 struct {
	trust    CheckpointTrustV12
	history  *ncrypto.HistoryMMR
	last     BlockHeaderV11
	recent   map[uint64]*ValidatorSet
	preFinal [2]ncrypto.Hash
}

func NewCheckpointChainV12(t CheckpointTrustV12) (*CheckpointChainV12, error) {
	if t.Genesis == (ncrypto.Hash{}) || t.Hash == (ncrypto.Hash{}) || t.Height == 0 || t.Height == ^uint64(0) || t.EpochBlocks < 2 ||
		t.Height%t.EpochBlocks != 0 || t.CurrentHeight < t.Height || t.CurrentHeight-t.Height > t.EpochBlocks && t.CurrentHeight-t.Height-t.EpochBlocks > t.EpochBlocks ||
		t.TrustSeconds == 0 || t.TrustSeconds >= t.UnbondSeconds || t.Network == "" {
		return nil, ErrInvalidBlock
	}
	return &CheckpointChainV12{trust: t, history: ncrypto.NewHistoryMMR(), recent: make(map[uint64]*ValidatorSet)}, nil
}

func checkedSetV12(v []Validator) (*ValidatorSet, error) {
	if len(v) > protocol.MaxActiveValidators {
		return nil, ErrInvalidBlock
	}
	for _, member := range v {
		if len(member.PubKey) != ncrypto.PublicKeySize {
			return nil, ErrInvalidBlock
		}
	}
	set, err := NewValidatorSet(v)
	if err != nil || set.TotalPower > protocol.MaxTotalVotingPower {
		return nil, ErrInvalidBlock
	}
	return set, nil
}

func (c *CheckpointChainV12) Push(in CertifiedHeaderV12) error {
	h, t := in.Header, c.trust
	if h.Height != c.history.Count() || h.Height > t.Height || h.HistoryRoot != c.history.Root() {
		return ErrChainLinkBroken
	}
	id := h.Hash()
	if h.Height == 0 {
		if id != t.Genesis || in.QC != nil {
			return ErrInvalidBlock
		}
	} else {
		if h.PrevHash != c.last.Hash() || h.ValidatorsHash != c.last.NextValidatorsHash || h.TimestampUnix <= c.last.TimestampUnix ||
			h.Epoch != (h.Height-1)/t.EpochBlocks+1 || in.QC == nil || len(in.QC.Votes) > len(in.Members) {
			return ErrInvalidBlock
		}
		set, err := checkedSetV12(in.Members)
		if err != nil || set.Hash() != h.ValidatorsHash {
			return ErrInvalidBlock
		}
		if err = VerifyQuorumCertificateV11(set, t.Genesis, h, in.QC); err != nil {
			return err
		}
		if h.Height == t.Height && (id != t.Hash || h.TimestampUnix > t.Now || uint64(t.Now)-uint64(h.TimestampUnix) > t.TrustSeconds) {
			return ErrInvalidBlock
		}
		if t.Height-h.Height < t.EpochBlocks {
			c.recent[h.Height] = set
		}
		if (h.Height+1)%t.EpochBlocks == 0 {
			c.preFinal[0], c.preFinal[1] = c.preFinal[1], h.StateRoot
		}
	}
	if err := c.history.Append(id); err != nil {
		return err
	}
	c.last = h
	return nil
}

// CheckedImageV12 does not authorize progress. The node must still fetch
// the entire retained set and validate the baseline before starting replay.
type CheckedImageV12 struct {
	common                        StateRootInputV11
	height, epoch, target, blocks uint64
	baseline                      BrainManifestV1
	retained                      [2][]BrainManifestV1
}

func (s *AvailabilityStateV12) CheckpointCommonV12() (StateRootInputV11, error) {
	if s.height != s.window.Final {
		return StateRootInputV11{}, ErrInvalidBlock
	}
	x := s.common
	x.Bonding = x.Bonding.Clone()
	x.Committee = x.Committee.Clone()
	x.FreeSlotBanUntilEpoch = copyBansV12(x.FreeSlotBanUntilEpoch)
	return x, nil
}

func (c *CheckpointChainV12) CheckImage(x CheckpointImageV12) (*CheckedImageV12, error) {
	t, h := c.trust, c.last
	a := x.Common
	if h.Height != t.Height || h.Hash() != t.Hash || h.BaselineWeightRoot != a.BaselineWeightRoot || h.BaselineArchHash != a.BaselineArchHash || len(x.Openings) != int(min(h.Epoch, 2)) ||
		a.Bonding == nil || a.Bonding.Ledger == nil || a.Committee == nil || a.Committee.Validators == nil || a.Committee.NextValidators == nil {
		return nil, ErrInvalidBlock
	}
	cur, err := checkedSetV12(a.Committee.Validators.Validators)
	if err != nil || cur.Hash() != h.NextValidatorsHash {
		return nil, ErrInvalidBlock
	}
	next, err := checkedSetV12(a.Committee.NextValidators.Validators)
	if err != nil {
		return nil, err
	}
	a.Committee = &CommitteeStateV11{Tip: h.Height, Validators: cur, NextValidators: next, History: c.recent, EpochDuration: t.EpochBlocks}
	// Ignore caller-supplied history, proposer cache, voter index and network.
	a.Bonding = a.Bonding.Clone()
	a.Bonding.Network = t.Network
	a.Bonding.Schedule = t.Schedule
	a.FreeSlotBanUntilEpoch = copyBansV12(a.FreeSlotBanUntilEpoch)
	if a.Bonding.CheckDualConservation() != nil || a.Bonding.CheckSigningInfoInvariantsV11() != nil {
		return nil, ErrInvalidBlock
	}
	// These two sets commit their keys only. A false map entry or a
	// non-canonical key would have different replay semantics.
	for _, addr := range ncrypto.SortedAddressKeys(a.Bonding.TombstonedValidators) {
		if !a.Bonding.TombstonedValidators[addr] {
			return nil, ErrInvalidBlock
		}
	}
	for _, key := range ncrypto.SortedKeys(a.Bonding.SlashedEquivocations) {
		if len(key) != 40 || !a.Bonding.SlashedEquivocations[key] {
			return nil, ErrInvalidBlock
		}
	}
	for _, addr := range ncrypto.SortedAddressKeys(a.Bonding.ValidatorPubKeys) {
		key := a.Bonding.ValidatorPubKeys[addr]
		if len(key) != ncrypto.PublicKeySize || ncrypto.AddressFromPublicKey(key) != addr {
			return nil, ErrInvalidBlock
		}
	}
	selected, err := SelectActiveValidatorsV11(a.Bonding)
	if err != nil || selected.Hash() != next.Hash() {
		return nil, ErrInvalidBlock
	}
	root := ComputeStateRootV11(a)
	if ncrypto.DomainHash("noegesis/v1/state-availability", root[:], []byte{0}) != h.StateRoot {
		return nil, ErrInvalidBlock
	}
	m, err := DecodeBrainManifestV1(x.Baseline)
	if err != nil || m.WeightRoot != a.BaselineWeightRoot || ncrypto.DomainHash(evalvm.DomainArch, m.Program) != a.BaselineArchHash ||
		m.TierID != t.Policy.TierID || m.TotalPayloadBytes > t.Policy.MaxWeightBytes {
		return nil, ErrInvalidManifest
	}
	result := &CheckedImageV12{common: a, epoch: h.Epoch, height: h.Height, target: t.CurrentHeight, blocks: t.EpochBlocks, baseline: *m}
	for i, opening := range x.Openings {
		slot := 2 - len(x.Openings) + i
		records, err := opening.verify(h.Epoch-uint64(1-slot), c.preFinal[slot], t.Policy)
		if err != nil {
			return nil, err
		}
		result.retained[slot] = records
	}
	return result, nil
}

func (x *CheckedImageV12) RecoverySetV12() (uint64, BrainManifestV1, [2][]BrainManifestV1, evalvm.TierLimits) {
	if x == nil || x.common.Bonding == nil {
		return 0, BrainManifestV1{}, [2][]BrainManifestV1{}, evalvm.TierLimits{}
	}
	b := x.baseline
	b.Program = slices.Clone(b.Program)
	var keep [2][]BrainManifestV1
	for i, list := range x.retained {
		for _, m := range list {
			m.Program = slices.Clone(m.Program)
			keep[i] = append(keep[i], m)
		}
	}
	return x.epoch, b, keep, x.common.Bonding.Policy.Tier
}

func (x *CheckedImageV12) BeginEpochV12(b *evalvm.Brain) (StateRootInputV11, *protocol.EpochEngine, error) {
	if x == nil || x.common.Bonding == nil || b == nil || b.Program == nil || b.Weights == nil || b.WeightRoot() != x.common.BaselineWeightRoot || b.ArchHash() != x.common.BaselineArchHash {
		return StateRootInputV11{}, nil, ErrWeightsPending
	}
	if _, err := b.ValidateForV11(x.common.Bonding.Policy.Tier); err != nil {
		return StateRootInputV11{}, nil, err
	}
	a := x.common
	a.Committee = a.Committee.Clone()
	a.Bonding = a.Bonding.Clone()
	a.FreeSlotBanUntilEpoch = copyBansV12(a.FreeSlotBanUntilEpoch)
	e, err := protocol.NewEpochEngineV11(x.epoch+1, a.Bonding.Policy, a.Bonding.Ledger, b)
	if err != nil {
		return StateRootInputV11{}, nil, err
	}
	return a, e, nil
}

// ReplayBoundsV12 carries the trusted catch-up target across restarts.
// No pruning is safe during reconstruction of the retained set.
func (x *CheckedImageV12) ReplayBoundsV12() (uint64, uint64, uint64) {
	return x.height, x.target, x.blocks
}

func (s *AvailabilityStateV12) NextEpochV12() (StateRootInputV11, *protocol.EpochEngine, error) {
	common, err := s.CheckpointCommonV12()
	if err != nil {
		return StateRootInputV11{}, nil, err
	}
	return common, s.epoch.CloneForDryRun(common.Bonding.Ledger), nil
}
