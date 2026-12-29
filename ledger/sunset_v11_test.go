package ledger

import (
	"fmt"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

func sunsetFixture(t *testing.T, genesisCount, stakerCount int, stake uint64) (*BondingStateV11, []ncrypto.Address) {
	t.Helper()
	sched, policy, params := v11BondMainnetPolicies()
	sched = DefaultTestnetSchedule()
	sched.CommitBlocks += 10
	policy = policy.WithPhaseDurations(sched.ToPhaseDurations())
	params.SunsetMinEpoch = 2
	params.SignedBlocksWindow = 10
	keys := v11CommGetKeys(t, stakerCount)
	genesis := make([]BootstrapGenesisValidatorV11, genesisCount)
	for i := range genesis {
		key := v11BondKey(t, fmt.Sprintf("sunset-genesis-%d", i))
		weight := protocol.MaxBootstrapVotingPower / uint64(genesisCount)
		if i == 0 {
			weight += protocol.MaxBootstrapVotingPower % uint64(genesisCount)
		}
		genesis[i] = BootstrapGenesisValidatorV11{Address: key.Address, PubKey: key.PublicKeyBytes(), VotingPower: weight}
	}
	s, err := NewBondingStateV11("mainnet", sched, policy, params, genesis, nil)
	if err != nil {
		t.Fatal(err)
	}
	addrs := make([]ncrypto.Address, len(keys))
	for i, key := range keys {
		addrs[i] = key.Address
		s.Ledger.Mint(key.Address, stake)
		if err := s.ApplyValidatorStake(key.Address, key.PublicKeyBytes(), stake, 0, key.Address); err != nil {
			t.Fatal(err)
		}
	}
	return s, addrs
}

func qualifySunsetV11(s *BondingStateV11, addr ncrypto.Address) {
	s.ValidatorSigningInfo[addr] = SigningInfoV11{ObservedBlocks: 10, SignedCount: 10, WindowBitmap: []byte{255, 3}}
}

func TestV11_13_HandoverConditions(t *testing.T) {
	const unit = protocol.NoetsPerNOE
	baseline, addrs := sunsetFixture(t, 4, 5, 25_000*unit)
	for _, addr := range addrs[:4] {
		qualifySunsetV11(baseline, addr)
	}
	for _, addr := range ncrypto.SortedAddressKeys(baseline.BootstrapValidatorStakes) {
		qualifySunsetV11(baseline, addr)
	}
	// Four qualifying validators hold exactly 100,000 NOE. The fifth
	// never signs. The online bootstrap weight gives a quorum margin.
	for _, tc := range []struct {
		name   string
		change func(*BondingStateV11)
	}{
		{"epoch", func(s *BondingStateV11) { s.SunsetParams.SunsetMinEpoch++ }},
		{"stake", func(s *BondingStateV11) { s.SunsetParams.SunsetHandoverStakeNoets++ }},
		{"count", func(s *BondingStateV11) { s.SunsetParams.SunsetMinValidators++ }},
		{"concentration", func(s *BondingStateV11) {
			// The offline validator exceeds one third by one noet.
			addr := addrs[4]
			s.Ledger.Mint(addr, 25_000*unit+1)
			if err := s.ApplyValidatorStake(addr, s.ValidatorPubKeys[addr], 25_000*unit+1, 0, addr); err != nil {
				t.Fatal(err)
			}
		}},
		{"quorum", func(s *BondingStateV11) {
			// With no online bootstrap power, 100,000 / 150,000 is
			// exactly two thirds. Concentration is exactly one third.
			addr := addrs[4]
			s.Ledger.Mint(addr, 25_000*unit)
			if err := s.ApplyValidatorStake(addr, s.ValidatorPubKeys[addr], 25_000*unit, 0, addr); err != nil {
				t.Fatal(err)
			}
			s.BootstrapDecayStep = s.SunsetParams.SunsetDecayEpochs - 1
			for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes) {
				remaining := s.BootstrapInitialStakes[addr] / uint64(s.SunsetParams.SunsetDecayEpochs)
				s.TotalBootstrapBurned += s.BootstrapValidatorStakes[addr] - remaining
				s.BootstrapValidatorStakes[addr] = remaining
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := baseline.Clone()
			tc.change(s)
			before := s.Clone()
			if err := s.advanceBootstrapSunset(2); err != nil {
				t.Fatal(err)
			}
			assertBondingStateV11Equal(t, s, before)
			if s.BootstrapDecayStep != before.BootstrapDecayStep || s.BootstrapSunsetCompleted {
				t.Fatal("failed condition advanced decay")
			}
			// Restore the missing condition and retry at the next epoch.
			switch tc.name {
			case "count":
				qualifySunsetV11(s, addrs[4])
			case "stake", "quorum":
				addr := addrs[0]
				s.Ledger.Mint(addr, 1)
				if err := s.ApplyValidatorStake(addr, s.ValidatorPubKeys[addr], 1, 0, addr); err != nil {
					t.Fatal(err)
				}
			case "concentration":
				if err := s.ApplyValidatorUnstake(addrs[4], 1, 0, addrs[0], 41); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.advanceBootstrapSunset(3); err != nil || s.BootstrapDecayStep != before.BootstrapDecayStep+1 {
				t.Fatalf("restored committee: step=%d err=%v", s.BootstrapDecayStep, err)
			}
			if err := s.CheckDualConservation(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Apply full blocks using the exact committee that governed H-1. All
// members sign, but the projected replacements still need a full window.
func runSunsetBlocks(t *testing.T, s *BondingStateV11, c *CommitteeStateV11, end uint64, txs ...*Tx) {
	t.Helper()
	for h := c.Tip + 1; h <= end; h++ {
		last := v11EmptyLastCommitForHeight(h)
		if h > 1 {
			prev, ok := c.ValidatorSetAtHeight(h - 1)
			if !ok {
				t.Fatalf("missing committee at %d", h-1)
			}
			for _, v := range prev.Validators {
				last.Votes = append(last.Votes, CommitVote{ValidatorAddr: v.Address})
			}
		}
		if _, err := ExecuteBlockV11(s, c, h, c.Validators.Validators[0].Address, last, nil, txs); err != nil {
			t.Fatalf("H=%d: %v", h, err)
		}
		txs = nil
	}
	if err := s.CheckDualConservation(); err != nil {
		t.Fatal(err)
	}
}

func TestV11_13_ProjectedCommitteeAndStagedExit(t *testing.T) {
	for _, count := range []int{4, 21, 64, 80, 100} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			s, _ := sunsetFixture(t, count, 300, 900*protocol.NoetsPerNOE)
			c, err := NewCommitteeStateV11(s)
			if err != nil {
				t.Fatal(err)
			}
			runSunsetBlocks(t, s, c, 39)
			if s.BootstrapDecayStep != 0 {
				t.Fatal("decay before H_final")
			}
			prior := c.NextValidators.Hash()
			runSunsetBlocks(t, s, c, 40)
			if s.BootstrapDecayStep != 1 || c.Validators.Hash() != prior || c.NextValidators.Hash() == prior {
				t.Fatal("first decay did not activate at H+2")
			}
			runSunsetBlocks(t, s, c, 300)
			if count == 100 {
				if s.BootstrapDecayStep != 1 || s.BootstrapSunsetCompleted {
					t.Fatalf("expected stall at 1/13, got %d", s.BootstrapDecayStep)
				}
				// The projected committee has 156 proven stakers out of
				// 256. Eight exits are insufficient. Sixteen give 172.
				for batch := 1; batch <= 2; batch++ {
					var exits []*Tx
					for i := (batch - 1) * 8; i < batch*8; i++ {
						key := v11BondKey(t, fmt.Sprintf("sunset-genesis-%d", i))
						tx, err := NewValidatorUnstakeTx(key, s.BootstrapValidatorStakes[key.Address], 0, 0)
						if err != nil {
							t.Fatal(err)
						}
						exits = append(exits, tx)
					}
					runSunsetBlocks(t, s, c, c.Tip+20, exits...)
					if s.BootstrapDecayStep != uint32(batch) || len(s.BootstrapUnbondingQueue) != 8 {
						t.Fatalf("batch %d: step %d, queued %d", batch, s.BootstrapDecayStep, len(s.BootstrapUnbondingQueue))
					}
				}
				runSunsetBlocks(t, s, c, 600)
			}
			if s.BootstrapDecayStep != 13 || !s.BootstrapSunsetCompleted || len(s.BootstrapValidatorStakes) != 0 ||
				s.TotalBootstrapBurned != s.InitialBootstrapWeight || len(s.BootstrapUnbondingQueue) != 0 {
				t.Fatalf("incomplete sunset: step %d, burned %d", s.BootstrapDecayStep, s.TotalBootstrapBurned)
			}
			wantEpoch := uint64(14)
			if count == 100 {
				wantEpoch = 28
			}
			if s.BootstrapSunsetEpoch != wantEpoch || s.Clone().BootstrapSunsetEpoch != wantEpoch {
				t.Fatalf("sunset epoch %d, want %d", s.BootstrapSunsetEpoch, wantEpoch)
			}
			t.Logf("%d bootstrap members: completed at epoch %d", count, s.BootstrapSunsetEpoch)
		})
	}
}

func TestV11_13_EmptyProjectionAndPartialExit(t *testing.T) {
	s, addrs := sunsetFixture(t, 4, 4, 25_000*protocol.NoetsPerNOE)
	for _, addr := range addrs {
		qualifySunsetV11(s, addr)
	}
	boot := ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes)
	for _, addr := range boot {
		qualifySunsetV11(s, addr)
	}
	// A prior partial exit below the projected cap cannot be reversed.
	addr := boot[0]
	amount := s.BootstrapValidatorStakes[addr] / 2
	if err := s.ApplyValidatorUnstake(addr, amount, 0, addr, 40); err != nil {
		t.Fatal(err)
	}
	if err := s.advanceBootstrapSunset(2); err != nil {
		t.Fatal(err)
	}
	if s.BootstrapValidatorStakes[addr] != amount || len(s.BootstrapUnbondingQueue) != 1 {
		t.Fatal("decay restored exited power or burned pending weight")
	}
	if err := s.CheckDualConservation(); err != nil {
		t.Fatal(err)
	}
	// An empty hypothetical final set pauses while the actual committee
	// still has power. The whole-block empty-set check uses actual power.
	s, _ = sunsetFixture(t, 4, 0, 0)
	s.SunsetParams.SunsetDecayEpochs = 1
	c, err := NewCommitteeStateV11(s)
	if err != nil {
		t.Fatal(err)
	}
	runSunsetBlocks(t, s, c, 40)
	if s.BootstrapDecayStep != 0 || s.TotalBootstrapBurned != 0 || c.NextValidators.TotalPower != s.InitialBootstrapWeight {
		t.Fatal("empty projection mutated the actual committee")
	}
}

// Recompute the final-step veto boundary with full signing windows for
// all 256 incumbents. Each newcomer bids one NOE more than the incumbent
// stake, so address tie-breaking cannot change the number displaced.
func TestV11_13_FullCommitteeVeto(t *testing.T) {
	const unit = protocol.NoetsPerNOE
	for _, tc := range []struct {
		stake, reported uint64
		wantEntrants    int
	}{
		{781, 65_688, 86},
		{400, 2_406, 7},
	} {
		t.Run(fmt.Sprint(tc.stake), func(t *testing.T) {
			s, incumbents := sunsetFixture(t, 8, 248, tc.stake*unit)
			for _, addr := range ncrypto.SortedAddressKeys(s.BootstrapValidatorStakes) {
				s.Ledger.Mint(addr, tc.stake*unit)
				if err := s.ApplyValidatorStake(addr, s.ValidatorPubKeys[addr], tc.stake*unit, 0, addr); err != nil {
					t.Fatal(err)
				}
				incumbents = append(incumbents, addr)
			}
			for _, addr := range incumbents {
				qualifySunsetV11(s, addr)
			}
			for epoch := uint64(2); epoch <= 13; epoch++ {
				if err := s.advanceBootstrapSunset(epoch); err != nil {
					t.Fatal(err)
				}
			}
			if s.BootstrapDecayStep != 12 {
				t.Fatalf("step before final projection: %d", s.BootstrapDecayStep)
			}
			bid := tc.stake + 1
			for n := 0; n <= tc.wantEntrants; n++ {
				if n > 0 {
					key := v11BondKey(t, fmt.Sprintf("sunset-newcomer-%d", n))
					s.Ledger.Mint(key.Address, bid*unit)
					if err := s.ApplyValidatorStake(key.Address, key.PublicKeyBytes(), bid*unit, 0, key.Address); err != nil {
						t.Fatal(err)
					}
				}
				trial := s.Clone()
				if err := trial.advanceBootstrapSunset(14); err != nil {
					t.Fatal(err)
				}
				online := uint64(256-n) * tc.stake
				offline := uint64(n) * bid
				want := online >= 100_000 && online > 2*offline
				if trial.BootstrapSunsetCompleted != want || want != (n < tc.wantEntrants) {
					t.Fatalf("entrants=%d online=%d offline=%d completed=%v", n, online, offline, trial.BootstrapSunsetCompleted)
				}
				if offline == tc.reported || !want {
					t.Logf("newcomers=%d cost=%d NOE online=%d NOE veto=%v", n, offline, online, !want)
				}
			}
		})
	}
}
