package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/internal/testfixtures"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

func v11PersistTestKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("noegesis/v11-05b-node-test/" + label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

func v11PersistProduceBlock(t *testing.T, ch *ledger.Chain, keyMap map[ncrypto.Address]*ncrypto.KeyPair, ts int64) *ledger.Block {
	t.Helper()
	vs := ch.Validators()
	prop, err := vs.ProposerForRound(ch.Height()+1, 0, ch.TipHash())
	if err != nil {
		t.Fatalf("ProposerForRound: %v", err)
	}
	proposerKP := keyMap[prop.Address]
	blk, err := ch.BuildCandidateBlockForRound(proposerKP, 0, ts)
	if err != nil {
		t.Fatalf("BuildCandidateBlockForRound: %v", err)
	}
	bh := blk.Hash()
	gen := ch.GenesisHash()
	var votes []ledger.CommitVote
	for _, v := range vs.Validators {
		kp := keyMap[v.Address]
		vote, err := ledger.SignBFTVote(kp, gen, blk.Header.Height, 0, ledger.VoteTypeCommit, bh)
		if err != nil {
			t.Fatal(err)
		}
		votes = append(votes, vote)
	}
	blk.QC = &ledger.QuorumCertificate{
		Height:    blk.Header.Height,
		Round:     0,
		BlockHash: bh,
		Votes:     votes,
	}
	if err := ch.ApplyBlock(blk); err != nil {
		t.Fatalf("ApplyBlock h=%d: %v", blk.Header.Height, err)
	}
	return blk
}

func v11PersistMakeEvidence(t *testing.T, gen ncrypto.Hash, kp *ncrypto.KeyPair, height uint64, round uint32, tag string) *ledger.EquivocationEvidence {
	t.Helper()
	hashA := sha256.Sum256([]byte(fmt.Sprintf("A:%s:%d:%d:%s", kp.Address.Short(), height, round, tag)))
	hashB := sha256.Sum256([]byte(fmt.Sprintf("B:%s:%d:%d:%s", kp.Address.Short(), height, round, tag)))
	voteA, err := ledger.SignBFTVote(kp, gen, height, round, ledger.VoteTypeCommit, hashA)
	if err != nil {
		t.Fatal(err)
	}
	voteB, err := ledger.SignBFTVote(kp, gen, height, round, ledger.VoteTypeCommit, hashB)
	if err != nil {
		t.Fatal(err)
	}
	return &ledger.EquivocationEvidence{
		GenesisHash:    gen,
		Height:         height,
		Round:          round,
		RoundB:         round,
		VoteType:       ledger.VoteTypeCommit,
		BlockHashA:     hashA,
		BlockHashB:     hashB,
		OffenderPubKey: kp.PublicKeyBytes(),
		VoteA:          voteA,
		VoteB:          voteB,
	}
}

func v11PersistSetupDynamicChain(t *testing.T, tag string) (*ledger.Chain, []*ncrypto.KeyPair, map[ncrypto.Address]*ncrypto.KeyPair, int64) {
	t.Helper()
	kps := []*ncrypto.KeyPair{
		v11PersistTestKey(t, tag+"-v0"),
		v11PersistTestKey(t, tag+"-v1"),
		v11PersistTestKey(t, tag+"-v2"),
		v11PersistTestKey(t, tag+"-v3"),
	}
	sched := ledger.DefaultTestnetSchedule() // EpochDuration = 10
	policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
	alloc := make(map[ncrypto.Address]uint64, len(kps))
	keyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, len(kps))
	for _, kp := range kps {
		alloc[kp.Address] = 500 * protocol.NoetsPerNOE
		keyMap[kp.Address] = kp
	}
	bootVS, err := ledger.NewValidatorSet([]ledger.Validator{
		{Address: kps[0].Address, PubKey: kps[0].PublicKeyBytes(), VotingPower: 100 * protocol.NoetsPerNOE},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ledger.NewChainWithCommittee(sched, policy, kps[0], alloc, testfixtures.NewBigramBrain(), bootVS)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.EnableDynamicStakedBFT(); err != nil {
		t.Fatal(err)
	}
	for _, kp := range kps {
		tx, err := ledger.NewValidatorStakeTx(kp, 100*protocol.NoetsPerNOE, 1_000, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := ch.SubmitTx(tx); err != nil {
			t.Fatal(err)
		}
	}
	ts := ch.Tip().Header.TimestampUnix
	for i := 0; i < 4; i++ {
		ts += 10
		v11PersistProduceBlock(t, ch, keyMap, ts)
	}
	return ch, kps, keyMap, ts
}

// TestV11_05b_PersistenceRoundTripDeterminismLoadAndCorruption covers every
// item of requirement (f).
func TestV11_05b_PersistenceRoundTripDeterminismLoadAndCorruption(t *testing.T) {
	ch, kps, _, ts := v11PersistSetupDynamicChain(t, "f")
	gen := ch.GenesisHash()

	// 1. Write -> reload byte-identical with source tags preserved; writing twice yields identical bytes.
	t.Run("RoundTripAndByteIdentical", func(t *testing.T) {
		dir := t.TempDir()
		pool := ledger.NewEvidencePoolV11()
		evLocal := v11PersistMakeEvidence(t, gen, kps[1], 4, 0, "local-v1")
		evRemote := v11PersistMakeEvidence(t, gen, kps[2], 3, 1, "remote-v2")
		if admitted, err := pool.Submit(ch, evLocal, ledger.EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("submit local: admitted=%v err=%v", admitted, err)
		}
		if admitted, err := pool.Submit(ch, evRemote, ledger.EvidenceSourceRemote); err != nil || !admitted {
			t.Fatalf("submit remote: admitted=%v err=%v", admitted, err)
		}

		if err := SaveEvidencePoolV11(dir, pool); err != nil {
			t.Fatalf("first save failed: %v", err)
		}
		raw1, err := os.ReadFile(EvidencePoolPathV11(dir))
		if err != nil {
			t.Fatal(err)
		}
		// Write same pool a second time: bytes MUST be identical.
		if err := SaveEvidencePoolV11(dir, pool); err != nil {
			t.Fatalf("second save failed: %v", err)
		}
		raw2, err := os.ReadFile(EvidencePoolPathV11(dir))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw1, raw2) {
			t.Fatalf("writing identical pool twice produced different bytes")
		}

		// Reload and verify byte-identical re-encoding and preserved source tags.
		var logBuf bytes.Buffer
		reloaded, rep, err := LoadEvidencePoolV11WithLogger(dir, ch, &logBuf)
		if err != nil {
			t.Fatalf("reload failed: %v", err)
		}
		if rep.TotalInFile != 2 || rep.Loaded != 2 || rep.DroppedExpired != 0 || rep.DroppedExecuted != 0 {
			t.Fatalf("unexpected load report: %+v", rep)
		}
		gotLocal, ok := reloaded.Get(kps[1].Address)
		if !ok || gotLocal.Source != ledger.EvidenceSourceLocal || gotLocal.Evidence.HashV11() != evLocal.HashV11() {
			t.Fatalf("local entry mismatch after reload: ok=%v src=%s", ok, gotLocal.Source)
		}
		gotRemote, ok := reloaded.Get(kps[2].Address)
		if !ok || gotRemote.Source != ledger.EvidenceSourceRemote || gotRemote.Evidence.HashV11() != evRemote.HashV11() {
			t.Fatalf("remote entry mismatch after reload: ok=%v src=%s", ok, gotRemote.Source)
		}
		reEncoded, err := reloaded.EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw1, reEncoded) {
			t.Fatalf("reloaded pool re-encoded differently from original on-disk file")
		}
	})

	// 2. Load drops expired and already-executed entries with accurate report & log counts.
	t.Run("LoadDropsExpiredAndExecutedWithLogCounts", func(t *testing.T) {
		ch2, kps2, km2, ts2 := v11PersistSetupDynamicChain(t, "f-drop")
		gen2 := ch2.GenesisHash()
		dir := t.TempDir()

		pool := ledger.NewEvidencePoolV11()
		evWillExpire := v11PersistMakeEvidence(t, gen2, kps2[1], 3, 0, "exp-v1")
		evWillExecute := v11PersistMakeEvidence(t, gen2, kps2[2], 4, 0, "exec-v2-h4")
		if admitted, err := pool.Submit(ch2, evWillExpire, ledger.EvidenceSourceRemote); err != nil || !admitted {
			t.Fatalf("submit evWillExpire: admitted=%v err=%v", admitted, err)
		}
		if admitted, err := pool.Submit(ch2, evWillExecute, ledger.EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("submit evWillExecute: admitted=%v err=%v", admitted, err)
		}
		// Advance to height 7 so we can also add a still-fresh entry at height 7 for kps2[3].
		for ch2.Height() < 7 {
			ts2 += 10
			v11PersistProduceBlock(t, ch2, km2, ts2)
		}
		evStillValid := v11PersistMakeEvidence(t, gen2, kps2[3], 7, 0, "valid-v3")
		if admitted, err := pool.Submit(ch2, evStillValid, ledger.EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("submit evStillValid: admitted=%v err=%v", admitted, err)
		}
		if err := SaveEvidencePoolV11(dir, pool); err != nil {
			t.Fatal(err)
		}

		// Execute kps2[2] at height 3 in block 8 (different height from persisted h=4!).
		evExecH3 := v11PersistMakeEvidence(t, gen2, kps2[2], 3, 0, "exec-v2-h3")
		if err := ch2.SubmitEvidence(evExecH3); err != nil {
			t.Fatalf("submit exec evidence: %v", err)
		}
		ts2 += 10
		v11PersistProduceBlock(t, ch2, km2, ts2) // height 8 executes kps2[2]@3

		// Advance to tip = 12 -> nextHeight = 13:
		//   evWillExpire (h=3): age = 13 - 3 = 10 == EpochDuration -> expired!
		//   evWillExecute (h=4, kps2[2]): offender already executed at h=3 -> executed!
		//   evStillValid (h=7, kps2[3]): age = 13 - 7 = 6 < 10 -> kept!
		for ch2.Height() < 12 {
			ts2 += 10
			v11PersistProduceBlock(t, ch2, km2, ts2)
		}

		var logBuf bytes.Buffer
		reloaded, rep, err := LoadEvidencePoolV11WithLogger(dir, ch2, &logBuf)
		if err != nil {
			t.Fatalf("load with expired+executed entries failed: %v", err)
		}
		if rep.TotalInFile != 3 || rep.Loaded != 1 || rep.DroppedExpired != 1 || rep.DroppedExecuted != 1 {
			t.Fatalf("unexpected drop report: %+v (want Total=3 Loaded=1 Expired=1 Executed=1)", rep)
		}
		if !strings.Contains(logBuf.String(), "dropped expired=1 executed=1") {
			t.Fatalf("expected drop count log line, got %q", logBuf.String())
		}
		if _, ok := reloaded.Get(kps2[3].Address); !ok || reloaded.Len() != 1 {
			t.Fatalf("expected only kps2[3] retained; len=%d", reloaded.Len())
		}
	})

	// 3. Corruption cases: tamper signature, genesis hash, unknown field,
	//    schema_version, truncated file, future height, uppercase hex.
	//    Every case MUST return ErrEvidencePoolCorrupt and leave file bytes UNCHANGED.
	t.Run("CorruptionRefusesLoadWithoutModifyingFile", func(t *testing.T) {
		pool := ledger.NewEvidencePoolV11()
		ev := v11PersistMakeEvidence(t, gen, kps[1], 4, 0, "corrupt-base")
		if admitted, err := pool.Submit(ch, ev, ledger.EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("seed: admitted=%v err=%v", admitted, err)
		}
		baseRaw, err := pool.EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}

		flipHexChar := func(s string) string {
			b := []byte(s)
			if b[0] == 'a' {
				b[0] = 'b'
			} else {
				b[0] = 'a'
			}
			return string(b)
		}

		cases := []struct {
			name       string
			wantErrSub string
			mutate     func([]byte) []byte
		}{
			{
				name: "tampered_signature",
				mutate: func(raw []byte) []byte {
					var doc ledger.PersistedEvidencePoolV11
					if err := json.Unmarshal(raw, &doc); err != nil {
						t.Fatal(err)
					}
					doc.Entries[0].VoteASigHex = flipHexChar(doc.Entries[0].VoteASigHex)
					out, _ := ledger.EncodePersistedEvidencePoolV11(doc)
					return out
				},
			},
			{
				name: "tampered_genesis_hash",
				mutate: func(raw []byte) []byte {
					var doc ledger.PersistedEvidencePoolV11
					if err := json.Unmarshal(raw, &doc); err != nil {
						t.Fatal(err)
					}
					doc.Entries[0].GenesisHash = flipHexChar(doc.Entries[0].GenesisHash)
					out, _ := ledger.EncodePersistedEvidencePoolV11(doc)
					return out
				},
			},
			{
				name: "unknown_field",
				mutate: func(raw []byte) []byte {
					return bytes.Replace(raw, []byte(`"schema_version": 1,`), []byte(`"schema_version": 1, "unexpected_field": true,`), 1)
				},
			},
			{
				name: "unknown_schema_version",
				mutate: func(raw []byte) []byte {
					return bytes.Replace(raw, []byte(`"schema_version": 1,`), []byte(`"schema_version": 99,`), 1)
				},
			},
			{
				name: "truncated_file",
				mutate: func(raw []byte) []byte {
					return raw[:len(raw)/2]
				},
			},
			{
				name:       "trailing_data",
				wantErrSub: "trailing data",
				mutate: func(raw []byte) []byte {
					out := append([]byte(nil), raw...)
					return append(out, []byte("{}\n")...)
				},
			},
			{
				name:       "case_variant_top_level_key",
				wantErrSub: "non-canonical",
				mutate: func(raw []byte) []byte {
					return bytes.Replace(raw, []byte(`"schema_version": 1,`), []byte(`"Schema_Version": 1,`), 1)
				},
			},
			{
				name:       "case_variant_entry_key",
				wantErrSub: "non-canonical",
				mutate: func(raw []byte) []byte {
					return bytes.Replace(raw, []byte(`"source": "local",`), []byte(`"SOURCE": "local",`), 1)
				},
			},
			{
				name:       "duplicate_source_remote_then_local",
				wantErrSub: "non-canonical",
				mutate: func(raw []byte) []byte {
					return bytes.Replace(raw, []byte(`"source": "local",`), []byte("\"source\": \"remote\",\n      \"source\": \"local\","), 1)
				},
			},
			{
				name:       "non_canonical_whitespace_and_indent",
				wantErrSub: "non-canonical",
				mutate: func(raw []byte) []byte {
					var doc ledger.PersistedEvidencePoolV11
					if err := json.Unmarshal(raw, &doc); err != nil {
						t.Fatal(err)
					}
					out, _ := json.MarshalIndent(doc, "", "    ")
					return append(out, '\n')
				},
			},
			{
				name: "duplicate_height_and_offender",
				mutate: func(raw []byte) []byte {
					var doc ledger.PersistedEvidencePoolV11
					if err := json.Unmarshal(raw, &doc); err != nil {
						t.Fatal(err)
					}
					doc.Entries = append(doc.Entries, doc.Entries[0])
					out, err := ledger.EncodePersistedEvidencePoolV11(doc)
					if err != nil {
						t.Fatal(err)
					}
					return out
				},
			},
			{
				name:       "reversed_entries_order",
				wantErrSub: "not strictly ascending",
				mutate: func(_ []byte) []byte {
					pTwo := ledger.NewEvidencePoolV11()
					evA := v11PersistMakeEvidence(t, gen, kps[1], 3, 0, "rev-a")
					evB := v11PersistMakeEvidence(t, gen, kps[2], 4, 0, "rev-b")
					if admitted, err := pTwo.Submit(ch, evA, ledger.EvidenceSourceLocal); err != nil || !admitted {
						t.Fatalf("seed rev-a: admitted=%v err=%v", admitted, err)
					}
					if admitted, err := pTwo.Submit(ch, evB, ledger.EvidenceSourceRemote); err != nil || !admitted {
						t.Fatalf("seed rev-b: admitted=%v err=%v", admitted, err)
					}
					twoRaw, err := pTwo.EncodeJSON()
					if err != nil {
						t.Fatal(err)
					}
					var doc ledger.PersistedEvidencePoolV11
					if err := json.Unmarshal(twoRaw, &doc); err != nil {
						t.Fatal(err)
					}
					// Reverse the two entries (h=4 before h=3) and re-encode canonically
					// so bytes.Equal passes and ONLY the strict ascending order check rejects it.
					doc.Entries[0], doc.Entries[1] = doc.Entries[1], doc.Entries[0]
					out, err := ledger.EncodePersistedEvidencePoolV11(doc)
					if err != nil {
						t.Fatal(err)
					}
					return out
				},
			},
			{
				name: "future_height",
				mutate: func(raw []byte) []byte {
					var doc ledger.PersistedEvidencePoolV11
					if err := json.Unmarshal(raw, &doc); err != nil {
						t.Fatal(err)
					}
					doc.Entries[0].Height = ch.Height() + 99
					out, _ := ledger.EncodePersistedEvidencePoolV11(doc)
					return out
				},
			},
			{
				name: "non_committee_validator",
				mutate: func(raw []byte) []byte {
					outsider := v11PersistTestKey(t, "f-outsider-not-in-committee")
					evOut := v11PersistMakeEvidence(t, gen, outsider, 4, 0, "outsider")
					doc := ledger.PersistedEvidencePoolV11{
						SchemaVersion: ledger.EvidencePoolV11SchemaVersion,
						Entries: []ledger.PersistedEvidenceEntryV11{
							{
								Source:            "remote",
								GenesisHash:       hex.EncodeToString(evOut.GenesisHash[:]),
								Height:            evOut.Height,
								Round:             evOut.Round,
								RoundB:            evOut.RoundB,
								VoteType:          uint8(evOut.VoteType),
								BlockHashA:        hex.EncodeToString(evOut.BlockHashA[:]),
								BlockHashB:        hex.EncodeToString(evOut.BlockHashB[:]),
								OffenderPubKeyHex: hex.EncodeToString(evOut.OffenderPubKey),
								VoteAValidator:    hex.EncodeToString(evOut.VoteA.ValidatorAddr[:]),
								VoteASigHex:       hex.EncodeToString(evOut.VoteA.Signature),
								VoteBValidator:    hex.EncodeToString(evOut.VoteB.ValidatorAddr[:]),
								VoteBSigHex:       hex.EncodeToString(evOut.VoteB.Signature),
							},
						},
					}
					out, _ := ledger.EncodePersistedEvidencePoolV11(doc)
					return out
				},
			},
			{
				name: "uppercase_hex",
				mutate: func(raw []byte) []byte {
					var doc ledger.PersistedEvidencePoolV11
					if err := json.Unmarshal(raw, &doc); err != nil {
						t.Fatal(err)
					}
					doc.Entries[0].GenesisHash = strings.ToUpper(doc.Entries[0].GenesisHash)
					out, _ := ledger.EncodePersistedEvidencePoolV11(doc)
					return out
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				mutated := tc.mutate(baseRaw)
				path := EvidencePoolPathV11(dir)
				if err := os.WriteFile(path, mutated, 0o600); err != nil {
					t.Fatal(err)
				}
				loaded, _, err := LoadEvidencePoolV11WithLogger(dir, ch, nil)
				if !errors.Is(err, ErrEvidencePoolCorrupt) {
					t.Fatalf("case %s: got err=%v, want ErrEvidencePoolCorrupt", tc.name, err)
				}
				if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("case %s: err=%q does not contain %q", tc.name, err.Error(), tc.wantErrSub)
				}
				if loaded != nil {
					t.Fatalf("case %s: expected nil pool on corruption", tc.name)
				}
				afterBytes, rerr := os.ReadFile(path)
				if rerr != nil {
					t.Fatal(rerr)
				}
				if !bytes.Equal(mutated, afterBytes) {
					t.Fatalf("case %s: corrupt file was modified or cleared during failed load!", tc.name)
				}
			})
		}
	})

	// 4. Rules 2 & 3 applied on load (same-offender entries in canonical ascending height order keep local over higher-height remote).
	t.Run("LoadAppliesRule2Deduplication", func(t *testing.T) {
		dir := t.TempDir()
		evLocalH3 := v11PersistMakeEvidence(t, gen, kps[1], 3, 0, "load-l3")
		evRemoteH4 := v11PersistMakeEvidence(t, gen, kps[1], 4, 0, "load-r4")
		// Build a canonical strictly-ascending JSON file containing BOTH entries for kps[1] (h=3 local, then h=4 remote).
		p1 := ledger.NewEvidencePoolV11()
		_, _ = p1.Submit(ch, evLocalH3, ledger.EvidenceSourceLocal)
		raw1, _ := p1.EncodeJSON()
		p2 := ledger.NewEvidencePoolV11()
		_, _ = p2.Submit(ch, evRemoteH4, ledger.EvidenceSourceRemote)
		raw2, _ := p2.EncodeJSON()

		var doc1, doc2 ledger.PersistedEvidencePoolV11
		_ = json.Unmarshal(raw1, &doc1)
		_ = json.Unmarshal(raw2, &doc2)
		doc1.Entries = append(doc1.Entries, doc2.Entries...)
		combined, err := ledger.EncodePersistedEvidencePoolV11(doc1)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(EvidencePoolPathV11(dir), combined, 0o600); err != nil {
			t.Fatal(err)
		}

		reloaded, rep, err := LoadEvidencePoolV11WithLogger(dir, ch, nil)
		if err != nil {
			t.Fatalf("load with duplicate offender failed: %v", err)
		}
		if reloaded.Len() != 1 || rep.TotalInFile != 2 || rep.Loaded != 1 {
			t.Fatalf("expected 1 deduplicated entry, len=%d report=%+v", reloaded.Len(), rep)
		}
		got, ok := reloaded.Get(kps[1].Address)
		if !ok || got.Source != ledger.EvidenceSourceLocal || got.Evidence.Height != 3 {
			t.Fatalf("expected local h=3 to win on load, got ok=%v src=%s h=%d", ok, got.Source, got.Evidence.Height)
		}
	})

	// 4b. Rule 3 applied on load: a JSON file with 257 valid remote entries
	//     evicts the oldest remote entry on load and retains the 256 newest.
	t.Run("LoadAppliesRule3Capacity", func(t *testing.T) {
		const totalVals = ledger.DefaultMaxEvidencePoolSize + 1 // 257
		r3KPs := make([]*ncrypto.KeyPair, totalVals)
		var r3KeyWG sync.WaitGroup
		for i := 0; i < totalVals; i++ {
			r3KeyWG.Add(1)
			go func(idx int) {
				defer r3KeyWG.Done()
				r3KPs[idx] = v11PersistTestKey(t, fmt.Sprintf("f-r3-v%03d", idx))
			}(i)
		}
		r3KeyWG.Wait()
		r3Vals := make([]ledger.Validator, totalVals)
		r3Alloc := make(map[ncrypto.Address]uint64, totalVals)
		r3KeyMap := make(map[ncrypto.Address]*ncrypto.KeyPair, totalVals)
		for i, kp := range r3KPs {
			power := ledger.MinValidatorStakeNoets
			if i == 0 {
				power = 1_000_000 * protocol.NoetsPerNOE
			}
			r3Vals[i] = ledger.Validator{Address: kp.Address, PubKey: kp.PublicKeyBytes(), VotingPower: power}
			r3Alloc[kp.Address] = 200 * protocol.NoetsPerNOE
			r3KeyMap[kp.Address] = kp
		}
		vs, err := ledger.NewValidatorSet(r3Vals)
		if err != nil {
			t.Fatal(err)
		}
		sched := ledger.DefaultTestnetSchedule()
		policy := protocol.DefaultEdgePolicy().WithPhaseDurations(sched.ToPhaseDurations())
		ch3, err := ledger.NewChainWithCommittee(sched, policy, r3KPs[0], r3Alloc, testfixtures.NewBigramBrain(), vs)
		if err != nil {
			t.Fatal(err)
		}
		// Produce 2 blocks with 1 supermajority vote each so heights 1 and 2 exist.
		ts3 := ch3.Tip().Header.TimestampUnix
		for h := 1; h <= 2; h++ {
			ts3 += 10
			prop, err := ch3.Validators().ProposerForRound(uint64(h), 0, ch3.TipHash())
			if err != nil {
				t.Fatal(err)
			}
			blk, err := ch3.BuildCandidateBlockForRound(r3KeyMap[prop.Address], 0, ts3)
			if err != nil {
				t.Fatal(err)
			}
			bh := blk.Hash()
			vote0, err := ledger.SignBFTVote(r3KPs[0], ch3.GenesisHash(), uint64(h), 0, ledger.VoteTypeCommit, bh)
			if err != nil {
				t.Fatal(err)
			}
			blk.QC = &ledger.QuorumCertificate{Height: uint64(h), Round: 0, BlockHash: bh, Votes: []ledger.CommitVote{vote0}}
			if err := ch3.ApplyBlock(blk); err != nil {
				t.Fatal(err)
			}
		}

		// Build a JSON file with 257 valid remote entries: entry 0 at height 1 (oldest),
		// entries 1..256 at height 2 (newer). Sign in parallel for fast CI execution.
		gen3 := ch3.GenesisHash()
		r3Entries := make([]ledger.PersistedEvidenceEntryV11, totalVals)
		var r3SignWG sync.WaitGroup
		for i := 0; i < totalVals; i++ {
			r3SignWG.Add(1)
			go func(idx int) {
				defer r3SignWG.Done()
				h := uint64(2)
				if idx == 0 {
					h = 1
				}
				ev := v11PersistMakeEvidence(t, gen3, r3KPs[idx], h, 0, "r3")
				r3Entries[idx] = ledger.PersistedEvidenceEntryV11{
					Source:            "remote",
					GenesisHash:       hex.EncodeToString(ev.GenesisHash[:]),
					Height:            ev.Height,
					Round:             ev.Round,
					RoundB:            ev.RoundB,
					VoteType:          uint8(ev.VoteType),
					BlockHashA:        hex.EncodeToString(ev.BlockHashA[:]),
					BlockHashB:        hex.EncodeToString(ev.BlockHashB[:]),
					OffenderPubKeyHex: hex.EncodeToString(ev.OffenderPubKey),
					VoteAValidator:    hex.EncodeToString(ev.VoteA.ValidatorAddr[:]),
					VoteASigHex:       hex.EncodeToString(ev.VoteA.Signature),
					VoteBValidator:    hex.EncodeToString(ev.VoteB.ValidatorAddr[:]),
					VoteBSigHex:       hex.EncodeToString(ev.VoteB.Signature),
				}
			}(i)
		}
		r3SignWG.Wait()
		sort.Slice(r3Entries, func(i, j int) bool {
			if r3Entries[i].Height != r3Entries[j].Height {
				return r3Entries[i].Height < r3Entries[j].Height
			}
			return r3Entries[i].VoteAValidator < r3Entries[j].VoteAValidator
		})
		doc := ledger.PersistedEvidencePoolV11{
			SchemaVersion: ledger.EvidencePoolV11SchemaVersion,
			Entries:       r3Entries,
		}
		raw, err := ledger.EncodePersistedEvidencePoolV11(doc)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.WriteFile(EvidencePoolPathV11(dir), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		reloaded, rep, err := LoadEvidencePoolV11WithLogger(dir, ch3, nil)
		if err != nil {
			t.Fatalf("load with 257 valid remote entries failed: %v", err)
		}
		if reloaded.Len() != ledger.DefaultMaxEvidencePoolSize || rep.TotalInFile != totalVals || rep.Loaded != ledger.DefaultMaxEvidencePoolSize {
			t.Fatalf("expected 256 loaded entries, got len=%d report=%+v", reloaded.Len(), rep)
		}
		if _, ok := reloaded.Get(r3KPs[0].Address); ok {
			t.Fatalf("oldest remote entry (h=1) should have been evicted on load under Rule 3")
		}
		if _, ok := reloaded.Get(r3KPs[totalVals-1].Address); !ok {
			t.Fatalf("newer remote entry (h=2) should be retained on load under Rule 3")
		}
	})

	// 5. Simulated crash after temp write before rename: old intact file survives and reloads cleanly.
	t.Run("CrashAfterTempWriteBeforeRenamePreservesOldFile", func(t *testing.T) {
		dir := t.TempDir()
		poolOld := ledger.NewEvidencePoolV11()
		evOld := v11PersistMakeEvidence(t, gen, kps[1], 3, 0, "old-v1")
		if admitted, err := poolOld.Submit(ch, evOld, ledger.EvidenceSourceLocal); err != nil || !admitted {
			t.Fatal(err)
		}
		if err := SaveEvidencePoolV11(dir, poolOld); err != nil {
			t.Fatal(err)
		}
		oldBytes, err := os.ReadFile(EvidencePoolPathV11(dir))
		if err != nil {
			t.Fatal(err)
		}

		poolNew := poolOld.Clone()
		evNew := v11PersistMakeEvidence(t, gen, kps[2], 4, 0, "new-v2")
		if admitted, err := poolNew.Submit(ch, evNew, ledger.EvidenceSourceRemote); err != nil || !admitted {
			t.Fatal(err)
		}
		newBytes, err := poolNew.EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}

		errSimulatedCrash := errors.New("simulated power loss before rename")
		beforeRenameCalled := false
		err = saveEvidencePoolV11File(dir, newBytes, func(tmpPath, finalPath string) error {
			beforeRenameCalled = true
			if tmpPath == finalPath {
				return fmt.Errorf("expected separate tmp path, got same path %s", finalPath)
			}
			tmpBytes, rerr := os.ReadFile(tmpPath)
			if rerr != nil {
				return fmt.Errorf("tmp file missing before rename: %w", rerr)
			}
			if !bytes.Equal(tmpBytes, newBytes) {
				return fmt.Errorf("tmp file content mismatch before rename")
			}
			curFinal, rerr := os.ReadFile(finalPath)
			if rerr != nil {
				return fmt.Errorf("final file unreadable before rename: %w", rerr)
			}
			if !bytes.Equal(curFinal, oldBytes) {
				return fmt.Errorf("final file was already overwritten before rename!")
			}
			return errSimulatedCrash
		}, syncPersistDir)
		if !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected simulated crash error, got %v", err)
		}
		if !beforeRenameCalled {
			t.Fatalf("beforeRename hook was never invoked (atomic temp+rename path bypassed!)")
		}

		// Old file MUST still be intact byte-for-byte and reload cleanly.
		afterCrashBytes, err := os.ReadFile(EvidencePoolPathV11(dir))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(oldBytes, afterCrashBytes) {
			t.Fatalf("evidence_pool.json was corrupted/overwritten on crash before rename")
		}
		reloaded, _, err := LoadEvidencePoolV11WithLogger(dir, ch, nil)
		if err != nil {
			t.Fatalf("reload after crash failed: %v", err)
		}
		if reloaded.Len() != 1 {
			t.Fatalf("expected old pool (1 entry) after crash, got %d", reloaded.Len())
		}
		if _, ok := reloaded.Get(kps[1].Address); !ok {
			t.Fatalf("expected kps[1] from old file")
		}

		// Subsequent save cleans stale .tmp and completes cleanly.
		if err := SaveEvidencePoolV11(dir, poolNew); err != nil {
			t.Fatalf("save after prior interrupted write failed: %v", err)
		}
		reloadedNew, _, err := LoadEvidencePoolV11WithLogger(dir, ch, nil)
		if err != nil {
			t.Fatalf("reload after recovery save failed: %v", err)
		}
		if reloadedNew.Len() != 2 {
			t.Fatalf("expected 2 entries after recovery save, got %d", reloadedNew.Len())
		}
	})

	_ = ts
}

// TestV11_05b_DryRunIsolationRealPoolAndDiskUnchanged covers requirement (h):
// adding, removing, and pruning entries in a dry-run clone leaves both the
// real pool and <DataDir>/evidence_pool.json completely unchanged.
func TestV11_05b_DryRunIsolationRealPoolAndDiskUnchanged(t *testing.T) {
	ch, kps, keyMap, ts := v11PersistSetupDynamicChain(t, "h")
	gen := ch.GenesisHash()
	dir := t.TempDir()

	realStore := NewPersistentEvidencePoolV11(dir, ledger.NewEvidencePoolV11())
	ev1 := v11PersistMakeEvidence(t, gen, kps[1], 3, 0, "real-v1")
	if admitted, err := realStore.Submit(ch, ev1, ledger.EvidenceSourceRemote); err != nil || !admitted {
		t.Fatalf("submit real ev1: admitted=%v err=%v", admitted, err)
	}
	diskBefore, err := os.ReadFile(EvidencePoolPathV11(dir))
	if err != nil {
		t.Fatal(err)
	}
	poolBefore, err := realStore.Pool().EncodeJSON()
	if err != nil {
		t.Fatal(err)
	}

	// Clone both chain and persistent pool for dry-run.
	dryChain := ch.CloneForProposal()
	dryStore := realStore.CloneForDryRun()

	// 1. Add a new entry in dry-run.
	ev2 := v11PersistMakeEvidence(t, gen, kps[2], 4, 0, "dry-v2")
	if admitted, err := dryStore.Submit(dryChain, ev2, ledger.EvidenceSourceLocal); err != nil || !admitted {
		t.Fatalf("dry submit ev2: admitted=%v err=%v", admitted, err)
	}
	// 2. Replace existing entry in dry-run.
	ev1Local := v11PersistMakeEvidence(t, gen, kps[1], 4, 0, "dry-v1-local")
	if admitted, err := dryStore.Submit(dryChain, ev1Local, ledger.EvidenceSourceLocal); err != nil || !admitted {
		t.Fatalf("dry replace ev1: admitted=%v err=%v", admitted, err)
	}
	// 3. Delete existing entry in dry-run.
	if removed, err := dryStore.Remove(kps[1].Address); err != nil || !removed {
		t.Fatalf("dry remove kps[1]: removed=%v err=%v", removed, err)
	}
	// 4. Advance dryChain past expiry and prune in dry-run.
	for dryChain.Height() < 14 {
		ts += 10
		v11PersistProduceBlock(t, dryChain, keyMap, ts)
	}
	rep, err := dryStore.PruneAfterBlock(dryChain)
	if err != nil {
		t.Fatalf("dry prune failed: %v", err)
	}
	if rep.RemovedExpired != 1 || dryStore.Len() != 0 {
		t.Fatalf("expected dryStore pruned to 0 (expired=1), got len=%d rep=%+v", dryStore.Len(), rep)
	}

	// Real pool AND on-disk file MUST be byte-for-byte unchanged.
	diskAfter, err := os.ReadFile(EvidencePoolPathV11(dir))
	if err != nil {
		t.Fatal(err)
	}
	poolAfter, err := realStore.Pool().EncodeJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(diskBefore, diskAfter) {
		t.Fatalf("on-disk evidence_pool.json was modified by dry-run operations!")
	}
	if !bytes.Equal(poolBefore, poolAfter) {
		t.Fatalf("real evidence pool was mutated by dry-run operations!")
	}
	if realStore.Len() != 1 {
		t.Fatalf("realStore len = %d, want 1", realStore.Len())
	}
	got, ok := realStore.Get(kps[1].Address)
	if !ok || got.Source != ledger.EvidenceSourceRemote || got.Evidence.HashV11() != ev1.HashV11() {
		t.Fatalf("realStore entry altered by dry-run: ok=%v src=%s", ok, got.Source)
	}
}

// TestV11_05b_PersistFailureRollsBackInMemoryPool verifies that when dataDir
// cannot be written (e.g. a regular file path instead of a directory), Submit,
// Remove, and PruneAfterBlock on PersistentEvidencePoolV11 each return an error
// and roll back the in-memory pool to an exact deep copy of its pre-call state.
func TestV11_05b_PersistFailureRollsBackInMemoryPool(t *testing.T) {
	ch, kps, keyMap, ts := v11PersistSetupDynamicChain(t, "rollback")
	gen := ch.GenesisHash()

	// Create a regular file and pass its path as dataDir so os.MkdirAll/SaveEvidencePoolV11
	// fails deterministically across Linux, macOS, and Windows (even as root).
	makeUnwritableDataDir := func(t *testing.T) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(p, []byte("blocking-file"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Submit rollback on persist failure.
	t.Run("Submit", func(t *testing.T) {
		seed := ledger.NewEvidencePoolV11()
		ev1 := v11PersistMakeEvidence(t, gen, kps[1], 3, 0, "rb-sub-1")
		if admitted, err := seed.Submit(ch, ev1, ledger.EvidenceSourceRemote); err != nil || !admitted {
			t.Fatalf("seed: admitted=%v err=%v", admitted, err)
		}
		store := NewPersistentEvidencePoolV11(makeUnwritableDataDir(t), seed)
		before := store.Pool()
		beforeJSON, err := before.EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}

		ev2 := v11PersistMakeEvidence(t, gen, kps[2], 4, 0, "rb-sub-2")
		admitted, err := store.Submit(ch, ev2, ledger.EvidenceSourceLocal)
		if err == nil || admitted {
			t.Fatalf("Submit on unwritable dataDir: admitted=%v err=%v, want (false, non-nil error)", admitted, err)
		}
		afterJSON, err := store.Pool().EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}
		if store.Len() != before.Len() || !bytes.Equal(beforeJSON, afterJSON) {
			t.Fatalf("Submit did not roll back in-memory pool on persist failure: len=%d (want %d)", store.Len(), before.Len())
		}
		if _, ok := store.Get(kps[2].Address); ok {
			t.Fatalf("Submit left rejected kps[2] entry in memory after persist failure")
		}
	})

	// 2. Remove rollback on persist failure.
	t.Run("Remove", func(t *testing.T) {
		seed := ledger.NewEvidencePoolV11()
		ev1 := v11PersistMakeEvidence(t, gen, kps[1], 3, 0, "rb-rem-1")
		if admitted, err := seed.Submit(ch, ev1, ledger.EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("seed: admitted=%v err=%v", admitted, err)
		}
		store := NewPersistentEvidencePoolV11(makeUnwritableDataDir(t), seed)
		before := store.Pool()
		beforeJSON, err := before.EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}

		removed, err := store.Remove(kps[1].Address)
		if err == nil || removed {
			t.Fatalf("Remove on unwritable dataDir: removed=%v err=%v, want (false, non-nil error)", removed, err)
		}
		afterJSON, err := store.Pool().EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}
		if store.Len() != before.Len() || !bytes.Equal(beforeJSON, afterJSON) {
			t.Fatalf("Remove did not roll back in-memory pool on persist failure: len=%d (want %d)", store.Len(), before.Len())
		}
		if _, ok := store.Get(kps[1].Address); !ok {
			t.Fatalf("Remove lost kps[1] entry in memory after persist failure")
		}
	})

	// 3. PruneAfterBlock rollback on persist failure.
	t.Run("PruneAfterBlock", func(t *testing.T) {
		seed := ledger.NewEvidencePoolV11()
		ev1 := v11PersistMakeEvidence(t, gen, kps[1], 3, 0, "rb-prune-1")
		if admitted, err := seed.Submit(ch, ev1, ledger.EvidenceSourceLocal); err != nil || !admitted {
			t.Fatalf("seed: admitted=%v err=%v", admitted, err)
		}
		// Advance chain past expiry so PruneAfterBlock mutates the pool and attempts persistence.
		for ch.Height() < 13 {
			ts += 10
			v11PersistProduceBlock(t, ch, keyMap, ts)
		}
		store := NewPersistentEvidencePoolV11(makeUnwritableDataDir(t), seed)
		before := store.Pool()
		beforeJSON, err := before.EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}

		rep, err := store.PruneAfterBlock(ch)
		if err == nil {
			t.Fatalf("PruneAfterBlock on unwritable dataDir: got err=<nil> (rep=%+v), want non-nil error", rep)
		}
		afterJSON, err := store.Pool().EncodeJSON()
		if err != nil {
			t.Fatal(err)
		}
		if store.Len() != before.Len() || !bytes.Equal(beforeJSON, afterJSON) {
			t.Fatalf("PruneAfterBlock did not roll back in-memory pool on persist failure: len=%d (want %d)", store.Len(), before.Len())
		}
		if _, ok := store.Get(kps[1].Address); !ok {
			t.Fatalf("PruneAfterBlock lost kps[1] entry in memory after persist failure")
		}
	})
}

func TestV11_22_RestoreEvidenceAgainstVerifiedGenesis(t *testing.T) {
	key := v11PersistTestKey(t, "v11-restart")
	params := v11DefaultTestnetParams(t, []*ncrypto.KeyPair{key}, []uint64{200 * protocol.NoetsPerNOE})
	fixture, _ := v11BuildTestGenesis(t, params)
	raw, err := BuildNetworkGenesisV11(params.network, params.externalAnchor, params.genesisTimeUnix, fixture.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}
	block, state, err := LoadNetworkGenesisV11(raw, params.networkID)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store := NewPersistentEvidencePoolV11(dir, ledger.NewEvidencePoolV11())
	ev := v11PersistMakeEvidence(t, block.Header.Hash(), key, 1, 0, "committed-genesis")
	if added, err := store.Submit(state, ev, ledger.EvidenceSourceLocal); err != nil || !added {
		t.Fatalf("persist evidence: %v", err)
	}
	_, restarted, err := LoadNetworkGenesisV11(raw, params.networkID)
	if err != nil {
		t.Fatal(err)
	}
	pool, report, err := LoadEvidencePoolV11(dir, restarted)
	if err != nil || pool.Len() != 1 || report.TotalInFile != 1 {
		t.Fatalf("restore evidence: %+v %v", report, err)
	}
	entry, ok := pool.Get(key.Address)
	if !ok || entry.Source != ledger.EvidenceSourceLocal || entry.Evidence.HashV11() != ev.HashV11() {
		t.Fatal("restored evidence changed")
	}
	params.genesisTimeUnix++
	otherFixture, _ := v11BuildTestGenesis(t, params)
	other, err := BuildNetworkGenesisV11(params.network, params.externalAnchor, params.genesisTimeUnix, otherFixture.GenesisCommittee)
	if err != nil {
		t.Fatal(err)
	}
	_, foreign, err := LoadNetworkGenesisV11(other, params.networkID)
	if err != nil {
		t.Fatal(err)
	}
	if pool, _, err := LoadEvidencePoolV11(dir, foreign); pool != nil || !errors.Is(err, ErrEvidencePoolCorrupt) {
		t.Fatalf("accepted a pool from another genesis: %v", err)
	}
}
