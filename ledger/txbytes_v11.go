package ledger

import (
	"fmt"
	"math/bits"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/protocol"
)

// txSizeV11 accumulates one canonical section, retaining the first error.
// Nested sections have their own counters because their lengths also need
// to fit the enclosing uint32 prefixes.
type txSizeV11 struct {
	n   uint64
	err error
}

func (s *txSizeV11) add(n uint64) {
	if s.err != nil {
		return
	}
	sum, ok := addCheckedU64(s.n, n)
	if !ok {
		s.err = fmt.Errorf("%w: transaction byte count overflow", ErrInvalidTxPayload)
		return
	}
	s.n = sum
}

func (s *txSizeV11) prefix(count uint64) {
	if s.err != nil {
		return
	}
	if count > maxUint32V11 {
		s.err = fmt.Errorf("%w: count or length %d exceeds uint32", ErrInvalidTxPayload, count)
		return
	}
	s.add(4)
}

// array counts a uint32-prefixed sequence of fixed-width elements.
// With width 1 it implements L(x).
func (s *txSizeV11) array(count, width uint64) {
	s.prefix(count)
	if s.err != nil {
		return
	}
	hi, size := bits.Mul64(count, width)
	if hi != 0 {
		s.err = fmt.Errorf("%w: array byte count overflow", ErrInvalidTxPayload)
		return
	}
	s.add(size)
}

func (s *txSizeV11) commitment(c *ncrypto.SignedCommitment) {
	s.add(1)
	if c != nil {
		s.add(32)
		s.array(uint64(len(c.MinerPubKey)), 1)
		s.add(4 + 8 + 8 + 32)
		s.array(uint64(len(c.Signature)), 1)
	}
}

func (s *txSizeV11) ticket(g *protocol.GenesisTicket) {
	s.add(1)
	if g != nil {
		s.add(32 + 8 + 4 + 32 + 8)
	}
}

func (s *txSizeV11) reveal(r *protocol.RevealSubmission) {
	s.add(1)
	if r == nil || s.err != nil {
		return
	}
	s.add(32)
	s.array(uint64(len(r.MinerPubKey)), 1)
	s.add(4 + 8 + 32 + 8 + 8 + 32)
	s.array(uint64(len(r.ClaimedSteps)), 32)
	s.array(uint64(len(r.Signature)), 1)
	s.brain(r.Brain)
}

func (s *txSizeV11) brain(b *evalvm.Brain) {
	s.add(1)
	if b == nil || s.err != nil {
		return
	}
	if b.Program == nil || b.Weights == nil {
		s.err = fmt.Errorf("%w: missing brain program or weights", ErrInvalidTxPayload)
		return
	}

	// P(p)
	p := b.Program
	var program txSizeV11
	program.add(4)
	program.array(uint64(len(p.RegisterDims)), 4)
	program.array(uint64(len(p.StateRegs)), 2)
	program.add(2)
	program.array(uint64(len(p.Instructions)), 18)
	if program.err != nil {
		s.err = program.err
		return
	}

	// NOE(b). Each stored word occupies four bytes in every tensor format.
	var noe txSizeV11
	noe.add(8 + 4)
	noe.array(uint64(len(b.Name)), 1)
	noe.array(program.n, 1)
	noe.prefix(uint64(len(b.Weights.Tensors)))
	for _, tensor := range b.Weights.Tensors {
		if noe.err != nil {
			break
		}
		noe.add(4 + 4 + 1)
		noe.array(uint64(len(tensor.Values)), 4)
	}
	if noe.err != nil {
		s.err = noe.err
		return
	}
	s.array(noe.n, 1)
}

// EstimateTxBytesV11 counts SPEC-003 §4.5.8 T(tx) without encoding or checking
// content validity. VerifyTxV11 separately checks canonical encodability.
// This is the consensus transaction count in bytes, independent of gob framing.
// EstimateTxBytes returns canonical transaction size or rejects an unencodable transaction.
func EstimateTxBytes(tx *Tx) (uint64, error) { return EstimateTxBytesV11(tx) }

func EstimateTxBytesV11(tx *Tx) (uint64, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	var s txSizeV11
	s.add(1 + 32)
	s.array(uint64(len(tx.SenderPubKey)), 1)
	s.add(8 + 8)
	s.array(uint64(len(tx.Signature)), 1)
	s.add(32 + 8)
	s.commitment(tx.Commitment)
	s.ticket(tx.GenesisTicket)
	s.reveal(tx.Reveal)
	s.add(8 + 4)
	if s.err != nil {
		return 0, s.err
	}
	return s.n, nil
}

// CheckBlockTxBytesV11 returns the canonical transaction total for a block
// within the inclusive SPEC-003 §4.5.8 budget. Test-only until item 22.
func CheckBlockTxBytesV11(txs []*Tx) (uint64, error) {
	return checkBlockTxBytesV11(txs, MaxBlockTxBytes)
}

func checkBlockTxBytesV11(txs []*Tx, budget uint64) (uint64, error) {
	var total uint64
	for _, tx := range txs {
		size, err := EstimateTxBytesV11(tx)
		if err != nil {
			return 0, err
		}
		total, err = addTxBytesV11(total, size, budget)
		if err != nil {
			return 0, err
		}
	}
	return total, nil
}

func addTxBytesV11(total, size, budget uint64) (uint64, error) {
	sum, ok := addCheckedU64(total, size)
	if !ok {
		return 0, fmt.Errorf("%w: block transaction byte count overflow", ErrInvalidTxPayload)
	}
	if sum > budget {
		return 0, ErrBlockTooLarge
	}
	return sum, nil
}
