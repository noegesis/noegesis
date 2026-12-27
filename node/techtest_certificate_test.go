package node

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/noegesis/noegesis/ledger"
)

func TestTechtestCertificateVectors(t *testing.T) {
	const ctx = "noegesis/v1/sig/no-exam"
	keys := v11GenTestKeysParallel(t, "offline-certificate-fixture", 256)
	statement := bytes.Repeat([]byte{1}, 32)
	statement = binary.BigEndian.AppendUint64(statement, 1)
	statement = binary.BigEndian.AppendUint64(statement, 217)
	statement = append(statement, bytes.Repeat([]byte{2}, 32)...)
	statement = binary.BigEndian.AppendUint64(statement, 1700000000)
	makeCert := func(context string, members ...int) []byte {
		raw := binary.BigEndian.AppendUint32(bytes.Clone(statement), uint32(len(members)))
		for _, i := range members {
			sig, err := keys[i].SignDeterministic(context, statement)
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, keys[i].Address[:]...)
			raw = append(raw, sig...)
		}
		return raw
	}
	verify := func(raw []byte, powers []uint64) bool {
		vals := make([]ledger.Validator, len(powers))
		for i, w := range powers {
			vals[i] = ledger.Validator{Address: keys[i].Address, PubKey: keys[i].PublicKeyBytes(), VotingPower: w}
		}
		vs, err := ledger.NewValidatorSet(vals)
		if err != nil {
			t.Fatal(err)
		}
		return ledger.NoExamStatementV11(statement).VerifyCertificate(vs, raw) == nil
	}
	eq := []uint64{1, 1, 1, 1}
	dummy := binary.BigEndian.AppendUint32(bytes.Clone(statement), 1)
	dummy = append(dummy, bytes.Repeat([]byte{3}, 32)...)
	dummy = append(dummy, bytes.Repeat([]byte{4}, 3309)...)
	root, err := ledger.NoExamRootV11(dummy)
	if err != nil || len(dummy) != 3433 || root.Hex() != "87084836c19912077ccf391442daf0715a80d971b8ed6673aa2f7c06fa3494bf" || verify(dummy, eq) {
		t.Fatal("SPEC-003 §4.4.1 encoding vector")
	}
	valid := makeCert(ctx, 0, 1, 2)
	check := func(label string, raw []byte, weights []uint64, want bool) {
		t.Helper()
		if verify(raw, weights) != want {
			t.Fatal(label)
		}
		t.Log(label, len(raw), want)
	}
	check("three of four", valid, eq, true)
	check("two of four", makeCert(ctx, 0, 1), eq, false)
	check("exact two thirds", valid, []uint64{2, 1, 1, 2}, false)
	check("minority by count, supermajority by power", makeCert(ctx, 0), []uint64{7, 1, 1, 1}, true)
	check("empty", makeCert(ctx), eq, false)
	check("duplicate", makeCert(ctx, 0, 0, 1, 2), eq, false)
	check("out of order", makeCert(ctx, 2, 1, 0), eq, false)
	check("unknown", makeCert(ctx, 0, 1, 2, 4), eq, false)
	check("wrong signing context", makeCert(ctx+"-fixture", 0, 1, 2), eq, false)
	check("trailing byte", append(bytes.Clone(valid), 0), eq, false)
	check("truncated", valid[:len(valid)-1], eq, false)
	for _, i := range []int{0, 39, 47, 48, 87, 88} {
		bad := bytes.Clone(valid)
		bad[i] ^= 1
		if verify(bad, eq) {
			t.Fatal("statement or count mismatch", i)
		}
	}
	bad := makeCert(ctx, 0, 1, 2, 3)
	bad[len(bad)-1] ^= 1
	check("invalid signature after quorum", bad, eq, false)
	all := make([]int, 256)
	weights := make([]uint64, 256)
	for i := range all {
		all[i] = i
		weights[i] = 1
	}
	maxCert := makeCert(ctx, all...)
	if len(maxCert) != 855388 {
		t.Fatal(len(maxCert))
	}
	check("maximum", maxCert, weights, true)
	check("over maximum", append(maxCert, 0), weights, false)
}
