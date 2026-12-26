package miner

import (
	"path/filepath"
	"testing"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/testfixtures"
)

func TestV11_01b_RepositoryBrains(t *testing.T) {
	fixtures := []*evalvm.Brain{
		testfixtures.NewGenesisUniformBrain(),
		testfixtures.NewBigramBrain(),
		testfixtures.NewRecurrentGatedBrain(),
		testfixtures.NewSpamGarbageBrain(),
		testfixtures.NewTrivialTweakBrain(),
	}
	for _, brain := range fixtures {
		t.Run(brain.Name, func(t *testing.T) {
			if _, err := brain.ValidateForV11(evalvm.TierEdge()); err != nil {
				t.Fatal(err)
			}
		})
	}
	paths, err := filepath.Glob(filepath.Join("..", "site", "brains", "*.noe"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("site model fixtures: %v, paths=%v", err, paths)
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			brain, err := LoadBrain(path)
			if err != nil {
				t.Fatal(err)
			}
			old, err := brain.Validate(evalvm.TierDesktop())
			if err != nil {
				t.Fatal(err)
			}
			got, err := brain.ValidateForV11(evalvm.TierDesktop())
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("gas/token: %d -> %d", old, got)
			if filepath.Base(path) == "gen2.noe" && (old != 9088 || got != 9632) {
				t.Fatal("gen2 gas differs from SPEC-001 §4")
			}
		})
	}
}
