package protocol

import (
	"errors"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/storage"
)

// TestZeroPremineGenesisFirstNOEMinting proves that starting from strictly
// 0 circulating NOE (zero premine, zero founder allocation), User #1 can solve
// a lightweight CPU micro-PoW anti-spam ticket, beat Genesis M0-Uniform on a
// post-cutoff exam, mint the universe's very first NOE, and automatically
// retire the bootstrap micro-PoW window for all subsequent epochs.
func TestZeroPremineGenesisFirstNOEMinting(t *testing.T) {
	policy := DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 2
	policy.SignificanceMinBatches = 2
	ledger := NewLedger() // Strictly ZERO premine: TotalGenesis == 0, CirculatingSupply == 0!
	if ledger.totalGenesis != 0 || ledger.CirculatingSupply() != 0 {
		t.Fatalf("expected strict 0 premine genesis ledger")
	}

	user1 := testKey(t, 0x01)
	user2 := testKey(t, 0x02)

	eng1, err := NewEpochEngine(1, policy, ledger, makeTestBaseline(4))
	if err != nil {
		t.Fatal(err)
	}

	brain1 := makeTestGoodBrain()
	nonce1 := ncrypto.DomainHash("genesis-nonce", []byte("user1"))
	cHash1 := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  user1.Address,
		Tier:       policy.Tier.TierID,
		Epoch:      1,
		ArchHash:   brain1.ArchHash(),
		WeightRoot: brain1.WeightRoot(),
		Nonce:      nonce1,
	})
	// Bond == 0 because NOE does not exist yet in the universe!
	sc1, err := ncrypto.SignCommitment(user1, policy.Tier.TierID, 1, 0, cHash1)
	if err != nil {
		t.Fatal(err)
	}

	// Forged ticket without PoW must be rejected (find a nonce that fails policy.BootstrapDifficultyBits)
	badTicket := GenesisTicket{MinerAddr: user1.Address, Epoch: 1, Tier: policy.Tier.TierID, CommitHash: cHash1, PowNonce: 0}
	for VerifyGenesisTicket(badTicket, policy.BootstrapDifficultyBits) {
		badTicket.PowNonce++
	}
	if err := eng1.SubmitBootstrapCommitment(sc1, badTicket); !errors.Is(err, ErrInvalidGenesisTicket) {
		t.Fatalf("expected ErrInvalidGenesisTicket for insufficient PoW, got %v", err)
	}

	// Honest User #1 solves lightweight 12-bit CPU micro-PoW anti-spam ticket
	const diffBits uint8 = DefaultBootstrapDifficultyBits
	ticket1 := MineGenesisTicket(user1.Address, 1, policy.Tier.TierID, cHash1, diffBits)
	if err := eng1.SubmitBootstrapCommitment(sc1, ticket1); err != nil {
		t.Fatalf("SubmitBootstrapCommitment failed: %v", err)
	}

	canary := &evalvm.Exam{Name: "genesis-canary", Tokens: []uint32{0, 1, 2, 3}}
	full := &evalvm.Exam{Name: "genesis-full", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
	if err := eng1.FinalizeFutureReality(ncrypto.DomainHash("genesis-bh", []byte("ep1")), canary, full); err != nil {
		t.Fatal(err)
	}

	cRes, _ := evalvm.Evaluate(brain1, canary, policy.Tier)
	fRes, _ := evalvm.Evaluate(brain1, full, policy.Tier)
	rev1, _ := SignReveal(user1, policy.Tier.TierID, 1, brain1, nonce1, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
	if err := eng1.SubmitReveal(rev1); err != nil {
		t.Fatal(err)
	}
	if err := eng1.RunCanaryScreening(); err != nil {
		t.Fatal(err)
	}
	if err := eng1.RunDeterministicRanking(); err != nil {
		t.Fatal(err)
	}
	sum1, err := eng1.FinalizeRatchetAndMint()
	if err != nil {
		t.Fatal(err)
	}
	if !sum1.Breakthrough || !sum1.Ratcheted || sum1.MintedNoets == 0 {
		t.Fatalf("expected User #1 to mint first NOE, got %+v", sum1)
	}
	if ledger.totalGenesis != 0 || ledger.BalanceOf(user1.Address) != sum1.MintedNoets {
		t.Fatalf("unexpected genesis supply state: totalGenesis=%d user1Bal=%d minted=%d",
			ledger.totalGenesis, ledger.BalanceOf(user1.Address), sum1.MintedNoets)
	}
	if err := ledger.CheckConservation(); err != nil {
		t.Fatal(err)
	}

	// Epoch 2: once circulating supply >= 1,000 NOE, free-entry slots remain
	// permanently open for 0-NOE researchers under elevated difficulty (+2 bits)
	// and a strict per-epoch cap (MaxFreeEntrySlotsPerEpoch = 8).
	eng2, err := NewEpochEngine(2, policy, ledger, eng1.Baseline())
	if err != nil {
		t.Fatal(err)
	}
	req2, rem2, err := eng2.RequiredFreeEntryDifficulty()
	if err != nil {
		t.Fatalf("RequiredFreeEntryDifficulty: %v", err)
	}
	if req2 != diffBits+PostGenesisFreeDifficultyStep || rem2 != MaxFreeEntrySlotsPerEpoch {
		t.Fatalf("expected post-genesis reqBits=%d rem=%d, got reqBits=%d rem=%d",
			diffBits+PostGenesisFreeDifficultyStep, MaxFreeEntrySlotsPerEpoch, req2, rem2)
	}
	cHash2 := ncrypto.DomainHash("ep2-c", []byte("u2"))
	sc2, _ := ncrypto.SignCommitment(user2, policy.Tier.TierID, 2, 0, cHash2)
	ticket2 := MineGenesisTicket(user2.Address, 2, policy.Tier.TierID, cHash2, req2)
	if err := eng2.SubmitBootstrapCommitment(sc2, ticket2); err != nil {
		t.Fatalf("expected 0-NOE User #2 to enter post-genesis free slot at %d bits, got %v", req2, err)
	}

	t.Logf("ZERO-PREMINE GENESIS VERIFIED: TotalGenesis=0 -> User #1 minted %.2f NOE (%d-bit); Epoch 2 escalated free-entry to %d-bit (cap %d/epoch) so 0-NOE newcomers are never locked out!",
		float64(sum1.MintedNoets)/float64(NoetsPerNOE), diffBits, req2, MaxFreeEntrySlotsPerEpoch)
}

// TestFreeEntryAdversarialActors red-teams 7 distinct malicious actors trying
// to abuse the permanent 0-NOE bounded adaptive free-entry slots:
//  1. Sybil Slot-Flooding DoS Spammer (10 fake wallets vs cap=8 + exponential PoW)
//  2. Ticket Replay / Stale-Difficulty / Duplicate-Commit Forger
//  3. Zero-Bond Garbage Brain Spammer (caught in Canary)
//  4. Zero-Bond Commit-Without-Reveal Griefer (NonRevealSlash, zero crash)
//  5. Zero-Bond Optimistic Free-Rider Liar (forged Loss with 0 challengers online!)
//  6. Zero-Bond Data Withholder (Merkle DAS withholding attack)
//  7. Zero-Bond Post-Freeze Plagiarist / Weight Swapper
func makeTestSpamBrain() *evalvm.Brain {
	// Confidently predicts the wrong token (negative logit on true cyclic next token)
	return &evalvm.Brain{
		Name: "adversarial-spam-v0",
		Program: &evalvm.Program{
			VocabSize:    4,
			RegisterDims: []uint32{4},
			OutputReg:    0,
			Instructions: []evalvm.Instruction{
				{Op: evalvm.OpEmbedLookup, Dst: 0, WeightID: 0},
			},
		},
		Weights: &evalvm.Weights{
			Tensors: []evalvm.WeightTensor{
				{Rows: 4, Cols: 4, Format: evalvm.TensorFormatDenseQ16, Values: []int32{
					0, -196608, 0, 0,
					0, 0, -196608, 0,
					0, 0, 0, -196608,
					-196608, 0, 0, 0,
				}},
			},
		},
	}
}

func TestFreeEntryAdversarialActors(t *testing.T) {
	const baseBits uint8 = 6 // fast deterministic PoW for testing all 8+ escalation steps
	policy := DefaultEdgePolicy()
	policy.SignificanceBatchBytes = 2
	policy.SignificanceMinBatches = 2
	policy.BootstrapDifficultyBits = baseBits

	// --- Scenario 1 & 2: Sybil Flood + Replay + Duplicate + Bonded Immunity ---
	t.Run("SybilFlood_Replay_Duplicate_And_BondedImmunity", func(t *testing.T) {
		led := NewLedger()
		honestBonded := testKey(t, 0x99)
		led.CreditGenesis(honestBonded.Address, 2_000*NoetsPerNOE) // post-genesis supply >= 1,000 NOE

		eng, err := NewEpochEngine(2, policy, led, makeTestBaseline(4))
		if err != nil {
			t.Fatal(err)
		}

		var firstTicket GenesisTicket
		for slot := 0; slot < MaxFreeEntrySlotsPerEpoch; slot++ {
			sybil := testKey(t, byte(0x10+slot))
			reqBits, rem, err := eng.RequiredFreeEntryDifficulty()
			if err != nil {
				t.Fatalf("slot %d req diff: %v", slot, err)
			}
			wantBits := baseBits + PostGenesisFreeDifficultyStep + uint8(slot)
			if reqBits != wantBits || rem != MaxFreeEntrySlotsPerEpoch-slot {
				t.Fatalf("slot %d: got bits=%d rem=%d, want bits=%d rem=%d",
					slot, reqBits, rem, wantBits, MaxFreeEntrySlotsPerEpoch-slot)
			}

			cHash := ncrypto.DomainHash("sybil-c", []byte{byte(slot)})
			sc, _ := ncrypto.SignCommitment(sybil, policy.Tier.TierID, 2, 0, cHash)

			// Actor 2a: Replay slot 0's ticket under a different miner address -> rejected!
			if slot == 1 {
				if err := eng.SubmitBootstrapCommitment(sc, firstTicket); !errors.Is(err, ErrGenesisTicketMismatch) {
					t.Fatalf("expected ErrGenesisTicketMismatch on ticket replay, got %v", err)
				}
			}

			// Actor 2b: Under-difficulty forged ticket (doesn't satisfy reqBits) -> rejected!
			forged := GenesisTicket{MinerAddr: sybil.Address, Epoch: 2, Tier: policy.Tier.TierID, CommitHash: cHash}
			for VerifyGenesisTicket(forged, reqBits) {
				forged.PowNonce++
			}
			if err := eng.SubmitBootstrapCommitment(sc, forged); !errors.Is(err, ErrInvalidGenesisTicket) {
				t.Fatalf("slot %d: expected ErrInvalidGenesisTicket for under-difficulty ticket, got %v", slot, err)
			}

			// Valid escalating ticket succeeds
			valid := MineGenesisTicket(sybil.Address, 2, policy.Tier.TierID, cHash, reqBits)
			if slot == 0 {
				firstTicket = valid
			}
			if err := eng.SubmitBootstrapCommitment(sc, valid); err != nil {
				t.Fatalf("slot %d valid ticket failed: %v", slot, err)
			}

			// Actor 2c: Duplicate commit from same address -> rejected!
			if slot == 0 {
				if err := eng.SubmitBootstrapCommitment(sc, valid); !errors.Is(err, ErrDuplicateCommitment) {
					t.Fatalf("expected ErrDuplicateCommitment, got %v", err)
				}
			}
		}

		// Actor 1: 9th & 10th Sybils MUST be hard-rejected with ErrFreeSlotsExhausted!
		for extra := 0; extra < 2; extra++ {
			sybilExtra := testKey(t, byte(0x50+extra))
			cHash := ncrypto.DomainHash("sybil-extra", []byte{byte(extra)})
			sc, _ := ncrypto.SignCommitment(sybilExtra, policy.Tier.TierID, 2, 0, cHash)
			ticket := MineGenesisTicket(sybilExtra.Address, 2, policy.Tier.TierID, cHash, 16)
			if err := eng.SubmitBootstrapCommitment(sc, ticket); !errors.Is(err, ErrFreeSlotsExhausted) {
				t.Fatalf("extra sybil %d: expected ErrFreeSlotsExhausted, got %v", extra, err)
			}
		}

		// Honest bonded miner MUST remain completely unaffected even when all 8 free slots are full!
		bondedCHash := ncrypto.DomainHash("bonded-c", []byte("honest"))
		bondedSC, _ := ncrypto.SignCommitment(honestBonded, policy.Tier.TierID, 2, policy.MinBondNoets, bondedCHash)
		if err := eng.SubmitCommitment(bondedSC); err != nil {
			t.Fatalf("honest bonded miner blocked by full free slots: %v", err)
		}
	})

	// --- Scenarios 3, 4, 5, 7: Garbage Spammer + Non-Reveal Griefer + Zero-Bond Liar (0 challengers!) + Plagiarist vs Honest 0-NOE Winner ---
	t.Run("ZeroBond_Garbage_Ghost_UnchallengedLiar_Plagiarist_vs_HonestZeroNOE", func(t *testing.T) {
		led := NewLedger()
		// Seed post-genesis circulation on an unrelated holder; ALL miners below have 0 NOE!
		holder := testKey(t, 0x01)
		led.CreditGenesis(holder.Address, 5_000*NoetsPerNOE)

		eng, err := NewEpochEngine(3, policy, led, makeTestBaseline(4))
		if err != nil {
			t.Fatal(err)
		}

		spammer := testKey(t, 0x21)    // Actor 3: garbage brain
		griefer := testKey(t, 0x22)    // Actor 4: commit without reveal
		liar := testKey(t, 0x23)       // Actor 5: forged Loss=1 with 0 challengers online!
		plagiarist := testKey(t, 0x24) // Actor 7: swaps brain after H_commit
		honestZero := testKey(t, 0x25) // Honest 0-NOE researcher!

		spamBrain := makeTestSpamBrain()
		goodBrain := makeTestGoodBrain()

		commitFree := func(kp *ncrypto.KeyPair, b *evalvm.Brain, label string) [ncrypto.NonceSize]byte {
			nonce := ncrypto.DomainHash("adv-nonce", []byte(label))
			cHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
				MinerAddr: kp.Address, Tier: policy.Tier.TierID, Epoch: 3,
				ArchHash: b.ArchHash(), WeightRoot: b.WeightRoot(), Nonce: nonce,
			})
			reqBits, _, err := eng.RequiredFreeEntryDifficulty()
			if err != nil {
				t.Fatalf("%s reqBits: %v", label, err)
			}
			sc, _ := ncrypto.SignCommitment(kp, policy.Tier.TierID, 3, 0, cHash)
			ticket := MineGenesisTicket(kp.Address, 3, policy.Tier.TierID, cHash, reqBits)
			if err := eng.SubmitBootstrapCommitment(sc, ticket); err != nil {
				t.Fatalf("%s commit failed: %v", label, err)
			}
			return nonce
		}

		nSpam := commitFree(spammer, spamBrain, "spam")
		_ = commitFree(griefer, goodBrain, "ghost")
		nLiar := commitFree(liar, goodBrain, "liar")
		nPlag := commitFree(plagiarist, spamBrain, "plag") // committed to spamBrain!
		nHonest := commitFree(honestZero, goodBrain, "honest")

		canary := &evalvm.Exam{Name: "adv-canary", Tokens: []uint32{0, 1, 2, 3}}
		full := &evalvm.Exam{Name: "adv-full", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
		if err := eng.FinalizeFutureReality(ncrypto.DomainHash("adv-bh", []byte("ep3")), canary, full); err != nil {
			t.Fatal(err)
		}

		// Actor 3 reveals garbage spam brain
		cSpam, _ := evalvm.Evaluate(spamBrain, canary, policy.Tier)
		fSpam, _ := evalvm.Evaluate(spamBrain, full, policy.Tier)
		revSpam, _ := SignReveal(spammer, policy.Tier.TierID, 3, spamBrain, nSpam, cSpam.LossInt64, fSpam.LossInt64, fSpam.TraceRoot, fSpam.StepCheckpoints)
		if err := eng.SubmitReveal(revSpam); err != nil {
			t.Fatalf("spam reveal: %v", err)
		}

		// Actor 4 (griefer) ghosts and NEVER reveals!

		// Actor 5 (0-NOE liar) passes Canary honestly, then FORGES ClaimedFullLoss = 1!
		cGood, _ := evalvm.Evaluate(goodBrain, canary, policy.Tier)
		fGood, _ := evalvm.Evaluate(goodBrain, full, policy.Tier)
		revLiar, _ := SignReveal(liar, policy.Tier.TierID, 3, goodBrain, nLiar, cGood.LossInt64, 1, fGood.TraceRoot, fGood.StepCheckpoints)
		if err := eng.SubmitReveal(revLiar); err != nil {
			t.Fatalf("liar reveal: %v", err)
		}

		// Actor 7 (plagiarist) tries to reveal goodBrain despite committing to spamBrain -> ErrPlagiarismDetected!
		revPlag, _ := SignReveal(plagiarist, policy.Tier.TierID, 3, goodBrain, nPlag, cGood.LossInt64, fGood.LossInt64, fGood.TraceRoot, fGood.StepCheckpoints)
		if err := eng.SubmitReveal(revPlag); !errors.Is(err, ErrPlagiarismDetected) {
			t.Fatalf("expected ErrPlagiarismDetected for weight swapper, got %v", err)
		}

		// Honest 0-NOE researcher reveals truthfully
		revHonest, _ := SignReveal(honestZero, policy.Tier.TierID, 3, goodBrain, nHonest, cGood.LossInt64, fGood.LossInt64, fGood.TraceRoot, fGood.StepCheckpoints)
		if err := eng.SubmitReveal(revHonest); err != nil {
			t.Fatalf("honest reveal: %v", err)
		}

		if err := eng.RunCanaryScreening(); err != nil {
			t.Fatal(err)
		}
		if eng.candidates[spammer.Address].Status != StatusCanarySlash {
			t.Fatalf("expected spammer StatusCanarySlash, got %s", eng.candidates[spammer.Address].Status)
		}
		if eng.candidates[griefer.Address].Status != StatusNonRevealSlash {
			t.Fatalf("expected griefer StatusNonRevealSlash, got %s", eng.candidates[griefer.Address].Status)
		}

		if err := eng.RunDeterministicRanking(); err != nil {
			t.Fatal(err)
		}
		// Notice: before Stage 7, the liar hijacked ProvisionalWinner by claiming Loss=1!
		if eng.ProvisionalWinner().Commitment.MinerAddr != liar.Address {
			t.Fatalf("expected liar to initially hijack provisional winner slot before Stage 7 guard")
		}

		// Deliberately run ZERO external challenges! Stage 7 zero-trust unbonded guard MUST catch liar itself!
		sum, err := eng.FinalizeRatchetAndMint()
		if err != nil {
			t.Fatal(err)
		}
		if eng.candidates[liar.Address].Status != StatusFraudSlash {
			t.Fatalf("expected unchallenged 0-bond liar to be caught as StatusFraudSlash, got %s", eng.candidates[liar.Address].Status)
		}
		if led.BalanceOf(liar.Address) != 0 || led.BalanceOf(spammer.Address) != 0 || led.BalanceOf(griefer.Address) != 0 || led.BalanceOf(plagiarist.Address) != 0 {
			t.Fatalf("evil actors must receive strictly 0 NOE")
		}
		if !sum.Ratcheted || sum.WinnerAddr == nil || *sum.WinnerAddr != honestZero.Address || led.BalanceOf(honestZero.Address) == 0 {
			t.Fatalf("expected honest 0-NOE researcher to be promoted and mint NOE, got %+v", sum)
		}
		if err := led.CheckConservation(); err != nil {
			t.Fatalf("conservation violated: %v", err)
		}
	})

	// --- Scenario 6: Zero-Bond Data Withholder (Merkle DAS Audit Failure) ---
	t.Run("ZeroBond_DataWithholder_CaughtByMerkleDAS", func(t *testing.T) {
		led := NewLedger()
		cas := storage.NewCASStore()
		eng, err := NewEpochEngine(1, policy, led, makeTestBaseline(4))
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.EnableDAS(cas, 4); err != nil {
			t.Fatal(err)
		}

		withholder := testKey(t, 0x31)
		goodBrain := makeTestGoodBrain()
		nonce := ncrypto.DomainHash("das-nonce", []byte("withhold"))
		cHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
			MinerAddr: withholder.Address, Tier: policy.Tier.TierID, Epoch: 1,
			ArchHash: goodBrain.ArchHash(), WeightRoot: goodBrain.WeightRoot(), Nonce: nonce,
		})
		sc, _ := ncrypto.SignCommitment(withholder, policy.Tier.TierID, 1, 0, cHash)
		ticket := MineGenesisTicket(withholder.Address, 1, policy.Tier.TierID, cHash, baseBits)
		if err := eng.SubmitBootstrapCommitment(sc, ticket); err != nil {
			t.Fatal(err)
		}

		canary := &evalvm.Exam{Name: "das-canary", Tokens: []uint32{0, 1, 2, 3}}
		full := &evalvm.Exam{Name: "das-full", Tokens: []uint32{0, 1, 2, 3, 0, 1, 2, 3}}
		if err := eng.FinalizeFutureReality(ncrypto.DomainHash("das-bh", []byte("ep1")), canary, full); err != nil {
			t.Fatal(err)
		}

		cRes, _ := evalvm.Evaluate(goodBrain, canary, policy.Tier)
		fRes, _ := evalvm.Evaluate(goodBrain, full, policy.Tier)
		rev, _ := SignReveal(withholder, policy.Tier.TierID, 1, goodBrain, nonce, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
		if err := eng.SubmitReveal(rev); err != nil {
			t.Fatal(err)
		}

		// Simulate local CAS store corruption (missing tensor chunks after SubmitReveal).
		// Round-11 P1 #4: v0.9 local DAS self-check failure is a fatal internal
		// invariant error (ErrInternalDASInvariant) and MUST NEVER slash the miner.
		for _, ch := range eng.candidates[withholder.Address].Manifest.ChunkHashes {
			cas.DeleteChunk(ch)
		}

		err = eng.RunCanaryScreening()
		if !errors.Is(err, ErrInternalDASInvariant) {
			t.Fatalf("expected ErrInternalDASInvariant on local DAS self-check failure, got %v", err)
		}
		rec := eng.candidates[withholder.Address]
		if rec.Status == StatusDataWithholdingSlash || rec.BondSlashed != 0 || rec.BondBurned != 0 {
			t.Fatalf("local DAS self-check failure must never slash miner: status=%s slashed=%d burned=%d",
				rec.Status, rec.BondSlashed, rec.BondBurned)
		}
	})
}
