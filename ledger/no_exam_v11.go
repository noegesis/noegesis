package ledger

import (
	"bytes"
	"encoding/binary"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

// SPEC-003 §4.4.1. Reports are independent of the BFT round and never count as votes.
const (
	ContextNoExamV11     = "noegesis/v1/sig/no-exam"
	NoExamStatementSize  = 88
	noExamEntrySize      = 32 + ncrypto.SignatureSize
	NoExamReportSize     = NoExamStatementSize + noExamEntrySize
	noExamPrefixSize     = NoExamStatementSize + 4
	ErrNoExamCertificate = ncrypto.SentinelError("ledger: invalid no-exam certificate")
)

type NoExamStatementV11 [NoExamStatementSize]byte

// NewNetworkExecutionStateV11 binds the exception only at verified genesis.
// Generic execution fixtures and legacy entry points cannot opt in by policy alone.
func NewNetworkExecutionStateV11(id string, header BlockHeaderV11, state StateRootInputV11, epoch *protocol.EpochEngine) (*ExecutionStateV11, error) {
	s, err := NewExecutionStateV11(header, state, epoch)
	if err != nil {
		return nil, err
	}
	if id == protocol.TechTestnetID {
		b := state.Bonding
		if b.Network != "testnet" || b.Schedule != EpochSchedule(protocol.TechTestnetPhaseDurations()) || protocol.PolicyHashV3(b.Policy, b.SunsetParams) != protocol.PolicyHashV3(protocol.TechTestnetEdgePolicy(), protocol.TechTestnetSunsetPolicyParams()) {
			return nil, ErrInvalidBlock
		}
		s.techTestnet = true
	}
	return s, nil
}

func (s *ExecutionStateV11) IsTechTestnetV11() bool { return s.techTestnet }

func (s *ExecutionStateV11) NoExamStatementV11() (NoExamStatementV11, bool) {
	var msg NoExamStatementV11
	if !s.techTestnet || s.commitTimestamp <= 0 {
		return msg, false
	}
	slot := s.NextExamSlot()
	if slot == nil {
		return msg, false
	}
	copy(msg[:], s.genesis[:])
	binary.BigEndian.PutUint64(msg[32:], slot.Epoch)
	binary.BigEndian.PutUint64(msg[40:], s.Height()+1)
	copy(msg[48:], slot.FutureBlockHash[:])
	binary.BigEndian.PutUint64(msg[80:], uint64(s.commitTimestamp))
	return msg, true
}

func (msg NoExamStatementV11) SignReport(key *ncrypto.KeyPair) ([]byte, error) {
	sig, err := key.SignDeterministic(ContextNoExamV11, msg[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, NoExamReportSize)
	out = append(out, msg[:]...)
	out = append(out, key.Address[:]...)
	return append(out, sig...), nil
}

func (msg NoExamStatementV11) VerifyEntry(vs *ValidatorSet, entry []byte) (uint64, error) {
	if vs == nil || len(entry) != noExamEntrySize {
		return 0, ErrNoExamCertificate
	}
	member, ok := vs.byAddr[ncrypto.Address(entry[:32])]
	if !ok {
		return 0, ErrUnknownValidator
	}
	if err := ncrypto.Verify(member.PubKey, ContextNoExamV11, msg[:], entry[32:]); err != nil {
		return 0, ErrNoExamCertificate
	}
	return member.VotingPower, nil
}

// NoExamRootV11 checks only the bounded encoding. A relay cannot induce a
// semantic (Case B) failure by altering bytes outside the QC commitment.
func NoExamRootV11(cert []byte) (ncrypto.Hash, error) {
	if len(cert) >= noExamPrefixSize {
		n := binary.BigEndian.Uint32(cert[NoExamStatementSize:])
		if n >= 1 && n <= protocol.MaxActiveValidators && len(cert) == noExamPrefixSize+noExamEntrySize*int(n) {
			return ncrypto.DomainHash("noegesis/v1/no-exam-root", cert), nil
		}
	}
	return ncrypto.Hash{}, ErrNoExamCertificate
}

func (msg NoExamStatementV11) VerifyCertificate(vs *ValidatorSet, cert []byte) error {
	if _, err := NoExamRootV11(cert); err != nil {
		return err
	}
	if vs == nil || len(vs.Validators) > protocol.MaxActiveValidators || int(binary.BigEndian.Uint32(cert[NoExamStatementSize:])) > len(vs.Validators) || !bytes.Equal(msg[:], cert[:NoExamStatementSize]) {
		return ErrNoExamCertificate
	}
	var prev []byte
	var power uint64
	for entries := cert[noExamPrefixSize:]; len(entries) > 0; entries = entries[noExamEntrySize:] {
		if bytes.Compare(prev, entries[:32]) >= 0 {
			return ErrNoExamCertificate
		}
		prev = entries[:32]
		weight, err := msg.VerifyEntry(vs, entries[:noExamEntrySize])
		if err != nil {
			return err
		}
		if weight > vs.TotalPower-power {
			return ErrNoExamCertificate
		}
		power += weight
	}
	if power < vs.QuorumPower() {
		return ErrInsufficientQuorum
	}
	return nil
}
