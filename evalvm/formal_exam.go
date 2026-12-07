package evalvm

import (
	"encoding/binary"
	"strconv"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	DomainFormalExam = "noegesis/v0/formal-exam-seed"
)

// GenerateOracleFreeFormalExam deterministically synthesizes a Layer 2 formal
// verification & algorithmic reasoning byte-level Exam purely from
// futureBlockHash = blockhash(H_commit + k) and epoch (Axiom 2 + Layer 2).
//
// Zero external servers, zero human exam authors, and zero trusted oracles:
// any two air-gapped nodes anywhere on Earth produce the bit-identical byte
// sequence and ExamHash.
func GenerateOracleFreeFormalExam(epoch uint64, futureBlockHash ncrypto.Hash, numTasks int) *Exam {
	if numTasks <= 0 {
		numTasks = 24
	}
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], epoch)
	seed := ncrypto.DomainHash(DomainFormalExam, futureBlockHash[:], epBuf[:])

	// Deterministic SplitMix64 PRNG seeded strictly from SHA256(blockhash || epoch)
	state := binary.BigEndian.Uint64(seed[0:8]) ^ binary.BigEndian.Uint64(seed[8:16])
	nextU64 := func() uint64 {
		state += 0x9E3779B97F4A7C15
		z := state
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
		z = (z ^ (z >> 27)) * 0x94D049BB133111EB
		return z ^ (z >> 31)
	}

	var buf []byte
	for i := 0; i < numTasks; i++ {
		kind := nextU64() % 4
		switch kind {
		case 0:
			// Exact integer arithmetic deduction
			a := int64(nextU64()%900) + 100
			b := int64(nextU64()%900) + 100
			buf = append(buf, "MATH: "...)
			buf = strconv.AppendInt(buf, a, 10)
			buf = append(buf, " + "...)
			buf = strconv.AppendInt(buf, b, 10)
			buf = append(buf, " = "...)
			buf = strconv.AppendInt(buf, a+b, 10)
			buf = append(buf, '\n')

		case 1:
			// Modular linear recurrence prediction: x_{n+1} = (a*x_n + c) mod m
			m := int64(97)
			a := int64(nextU64()%11) + 2
			c := int64(nextU64()%29) + 1
			x := int64(nextU64() % uint64(m))
			buf = append(buf, "SEQ(mod 97): "...)
			for step := 0; step < 5; step++ {
				if step > 0 {
					buf = append(buf, ", "...)
				}
				buf = strconv.AppendInt(buf, x, 10)
				x = (a*x + c) % m
			}
			buf = append(buf, " -> "...)
			buf = strconv.AppendInt(buf, x, 10)
			buf = append(buf, '\n')

		case 2:
			// Bitwise XOR & shift verification
			x := nextU64() & 0xFFFF
			y := nextU64() & 0xFFFF
			buf = append(buf, "BIT: "...)
			buf = strconv.AppendUint(buf, x, 10)
			buf = append(buf, " ^ "...)
			buf = strconv.AppendUint(buf, y, 10)
			buf = append(buf, " = "...)
			buf = strconv.AppendUint(buf, x^y, 10)
			buf = append(buf, '\n')

		case 3:
			// Formal boolean implication truth check: (P && !Q) || R
			p := (nextU64() & 1) == 1
			q := (nextU64() & 1) == 1
			r := (nextU64() & 1) == 1
			ans := (p && !q) || r
			buf = append(buf, "LOGIC: ("...)
			buf = appendBool(buf, p)
			buf = append(buf, " && !"...)
			buf = appendBool(buf, q)
			buf = append(buf, ") || "...)
			buf = appendBool(buf, r)
			buf = append(buf, " => "...)
			buf = appendBool(buf, ans)
			buf = append(buf, '\n')
		}
	}

	tokens := make([]uint32, len(buf))
	for i, b := range buf {
		tokens[i] = uint32(b)
	}
	return &Exam{
		Name:   "layer2-oracle-free-formal-ep" + strconv.FormatUint(epoch, 10),
		Tokens: tokens,
	}
}

func appendBool(dst []byte, v bool) []byte {
	if v {
		return append(dst, "true"...)
	}
	return append(dst, "false"...)
}
