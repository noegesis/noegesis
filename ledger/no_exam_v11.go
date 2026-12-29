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
