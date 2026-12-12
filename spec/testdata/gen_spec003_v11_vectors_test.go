package main

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestCanonicalGenesisGolden(t *testing.T) {
	want, err := os.ReadFile("spec003_v11_genesis_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := buildCanonicalGenesisGolden()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.raw, want) {
		t.Fatal("canonical Wire v11 genesis bytes changed")
	}
	if err := verifyGenesisGolden(want, testnetSunsetDefaults); err != nil {
		t.Fatal(err)
	}
}

func TestGenesisCommitteeLimit(t *testing.T) {
	// Default testnet power covers only 10 validators. Raise the fixture's
	// handover limit so even 257 valid gentxs fit the independent power budget.
	sunset := testnetSunsetDefaults
	sunset.SunsetHandoverStakeNoets = maxBootstrapPower
	powers := make([]uint64, 257)
	for i := range powers {
		powers[i] = minValidatorStake
	}
	if uint64(len(powers))*minValidatorStake > sunset.SunsetHandoverStakeNoets {
		t.Fatal("fixture would hit the handover limit before the committee limit")
	}
	for _, n := range []int{256, 257} {
		fixture, err := buildGenesisFixture(sunset, powers[:n])
		if err != nil {
			t.Fatal(err)
		}
		err = verifyGenesisGolden(fixture.raw, sunset)
		if n == 256 && err != nil {
			t.Fatalf("256 valid validators: %v", err)
		}
		if n == 257 && !errors.Is(err, errCommitteeTooLarge) {
			t.Fatalf("257 valid validators: got %v, want ErrCommitteeTooLarge", err)
		}
	}
}
