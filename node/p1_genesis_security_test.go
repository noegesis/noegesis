package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// testPublicCommittee returns a deterministic 1-validator committee entry slice
// and a 0600 validator key file in t.TempDir() for public-network (testnet /
// mainnet) unit tests that now require a non-empty genesis_committee (Option A).
func testPublicCommittee(t *testing.T, tag string) ([]ValidatorPubEntry, string, *ncrypto.KeyPair) {
	t.Helper()
	kp, err := ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis/test/public-committee", []byte(tag)))
	if err != nil {
		t.Fatalf("derive test committee key %q: %v", tag, err)
	}
	kf := filepath.Join(t.TempDir(), tag+"-val.key")
	if err := os.WriteFile(kf, []byte(fmt.Sprintf("%x\n", kp.Seed())), 0o600); err != nil {
		t.Fatalf("write validator key %s: %v", kf, err)
	}
	return []ValidatorPubEntry{FormatValidatorPubEntry(kp, 100*protocol.NoetsPerNOE)}, kf, kp
}

func TestP1_CommitteelessTestnetGenesisPublicProposerCannotForge(t *testing.T) {
	anchor := "btc:950000:00ab | probe"
	spec, err := BuildFairLaunchGenesis(NetworkTestnet, anchor, 1700000000)
	if err != nil {
		return // 方案 A：无委员会 testnet 创世直接拒绝即可通过
	}
	attackerKey, err := deriveFairLaunchProposer(spec.NetworkID, spec.ExternalAnchor)
	if err != nil {
		t.Fatal(err)
	}
	src, err := NewDevnetNodeWithConfig(Config{Network: NetworkTestnet, GenesisAnchor: anchor})
	if err != nil {
		return // 启动期拒绝也算通过
	}
	defer src.Close()
	victim, err := NewDevnetNodeWithConfig(Config{Network: NetworkTestnet, GenesisAnchor: anchor})
	if err != nil {
		t.Fatal(err)
	}
	defer victim.Close()
	g := src.Chain.Tip().Header.TimestampUnix
	for _, dt := range []int64{1, 2, 5, 10, 30, 60, 120, 600, 3600} {
		blk, err := src.Chain.ProduceBlock(attackerKey, g+dt)
		if err != nil {
			continue
		}
		if err := victim.Chain.ApplyBlock(blk); err == nil {
			t.Fatalf("victim ACCEPTED block signed by key derived from public genesis fields (h=%d)", blk.Header.Height)
		}
		return
	}
}

// TestP1_CommitteelessPublicNetworksRejectedAndP2PForgeryBlocked verifies Option A
// end-to-end:
//  1. BuildFairLaunchGenesis (no committee) returns ErrCommitteeRequired on testnet & mainnet.
//  2. NewDevnetNodeWithConfig without committee returns ErrCommitteeRequired on testnet & mainnet.
//  3. Even on a valid committee-backed testnet node, node.Proposer is nil and a block
//     signed by deriveFairLaunchProposer(...) is rejected by BOTH direct ApplyBlock
//     AND real TCP P2P MsgBlock delivery (victim stays at height 0).
func TestP1_CommitteelessPublicNetworksRejectedAndP2PForgeryBlocked(t *testing.T) {
	const validAnchor = "btc:950000:00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054 | Noegesis Public Committee Gate"

	for _, mode := range []string{NetworkTestnet, NetworkMainnet} {
		if _, err := BuildFairLaunchGenesis(mode, validAnchor, 1700000000); !errors.Is(err, ErrCommitteeRequired) {
			t.Fatalf("%s BuildFairLaunchGenesis: got err=%v, want ErrCommitteeRequired", mode, err)
		}
		if _, err := BuildFairLaunchGenesisWithCommittee(mode, validAnchor, 1700000000, nil); !errors.Is(err, ErrCommitteeRequired) {
			t.Fatalf("%s BuildFairLaunchGenesisWithCommittee(nil): got err=%v, want ErrCommitteeRequired", mode, err)
		}
		if _, err := NewDevnetNodeWithConfig(Config{Network: mode, GenesisAnchor: validAnchor}); !errors.Is(err, ErrCommitteeRequired) {
			t.Fatalf("%s NewDevnetNodeWithConfig without committee: got err=%v, want ErrCommitteeRequired", mode, err)
		}
	}

	comm, _, _ := testPublicCommittee(t, "p1-p2p-victim")
	spec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, validAnchor, 0, comm)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee: %v", err)
	}
	gPath := filepath.Join(t.TempDir(), "genesis.json")
	raw, _ := json.MarshalIndent(spec, "", "  ")
	if err := os.WriteFile(gPath, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	victim, err := NewDevnetNodeWithConfig(Config{
		NodeID:      "p1-victim",
		GenesisFile: gPath,
		P2PAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("boot victim: %v", err)
	}
	defer victim.Close()
	if victim.Proposer != nil {
		t.Fatalf("testnet node must not retain publicly-derived Proposer key")
	}

	attackerNode, err := NewDevnetNodeWithConfig(Config{
		NodeID:      "p1-attacker",
		GenesisFile: gPath,
		P2PAddr:     "127.0.0.1:0",
		Peers:       []string{victim.P2PAddr()},
	})
	if err != nil {
		t.Fatalf("boot attacker peer: %v", err)
	}
	defer attackerNode.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && victim.PeerCount() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if victim.PeerCount() < 1 {
		t.Fatalf("attacker and victim failed to connect over P2P")
	}

	// Attacker derives the public Block #0 key from genesis.json and hand-crafts
	// a validly signed height-1 block (since BuildCandidateBlock itself rejects it).
	attackerKey, err := deriveFairLaunchProposer(spec.NetworkID, spec.ExternalAnchor)
	if err != nil {
		t.Fatal(err)
	}
	g0, _ := victim.Chain.BlockAt(0)
	forgedHdr := ledger.BlockHeader{
		Height:             1,
		PrevHash:           g0.Hash(),
		Epoch:              1,
		TimestampUnix:      1770000010,
		TxRoot:             ledger.ComputeTxRoot(nil),
		TxCount:            0,
		EvidenceHash:       ledger.ComputeEvidenceRoot(nil),
		StateRoot:          g0.Header.StateRoot,
		ValidatorsHash:     g0.Header.NextValidatorsHash,
		NextValidatorsHash: g0.Header.NextValidatorsHash,
		BaselineArchHash:   g0.Header.BaselineArchHash,
		BaselineWeightRoot: g0.Header.BaselineWeightRoot,
		Proposer:           attackerKey.Address,
	}
	forgedSig, err := attackerKey.SignDeterministic(ledger.ContextBlock, forgedHdr.Encode())
	if err != nil {
		t.Fatalf("sign forged header: %v", err)
	}
	forged := &ledger.Block{
		Header:         forgedHdr,
		ProposerPubKey: attackerKey.PublicKeyBytes(),
		ProposerSig:    forgedSig,
	}

	// Direct ApplyBlock MUST reject with ErrUnexpectedProposer (committee enforces ProposerForRound + QC).
	if err := victim.Chain.ApplyBlock(forged); !errors.Is(err, ledger.ErrUnexpectedProposer) {
		t.Fatalf("victim.Chain.ApplyBlock with public derived proposer key: got err=%v, want ErrUnexpectedProposer", err)
	}

	// Real TCP P2P MsgBlock delivery MUST also reject and keep victim at height 0.
	attackerNode.Peer.BroadcastBlock(forged, nil)
	time.Sleep(150 * time.Millisecond)
	if gotH := victim.Chain.Height(); gotH != 0 {
		t.Fatalf("victim ACCEPTED forged MsgBlock over P2P: height=%d, want 0", gotH)
	}
	if _, ok := victim.Chain.BlockAt(1); ok {
		t.Fatalf("forged block unexpectedly present at height 1")
	}
	_ = p2p.CurrentProtocolVersion
}

// TestP2_VerifyAndLoadGenesisRejectsAllTamperedFields verifies that EVERY
// genesis.json field is checked by LoadGenesisFile / VerifyGenesisFile and that
// all 5 user-reported P2 tamperings + policy_hash mismatch specificity +
// duplicate keys / trailing tokens / BOM are rejected cleanly.
func TestP2_VerifyAndLoadGenesisRejectsAllTamperedFields(t *testing.T) {
	comm, _, _ := testPublicCommittee(t, "p2-strict-verify")
	const validAnchor = "btc:950000:00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054 | Noegesis Strict Verify"

	baseSpec, err := BuildFairLaunchGenesisWithCommittee(NetworkTestnet, validAnchor, 1700000000, comm)
	if err != nil {
		t.Fatalf("BuildFairLaunchGenesisWithCommittee: %v", err)
	}
	baseRaw, err := json.MarshalIndent(baseSpec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	baseRaw = append(baseRaw, '\n')
	if _, err := DecodeAndVerifyGenesisJSON(baseRaw); err != nil {
		t.Fatalf("baseline valid genesis.json failed verification: %v", err)
	}

	mustMutateMap := func(fn func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(baseRaw, &m); err != nil {
			t.Fatal(err)
		}
		fn(m)
		out, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	cases := []struct {
		name           string
		raw            []byte
		wantErr        error
		wantErrSubstrs []string
		forbidSubstr   string
	}{
		{
			name: "1_genesis_unix_injected_or_mutated",
			raw: mustMutateMap(func(m map[string]any) {
				m["genesis_unix"] = int64(4102444800)
			}),
			wantErr:        ErrGenesisFileMismatch,
			wantErrSubstrs: []string{"unknown field", "genesis_unix"},
		},
		{
			name: "2_free_slots_per_epoch_mutated",
			raw: mustMutateMap(func(m map[string]any) {
				m["free_slots_per_epoch"] = 999999
			}),
			wantErr:        ErrGenesisFileMismatch,
			wantErrSubstrs: []string{"free_slots_per_epoch"},
		},
		{
			name: "3_spec_version_mutated",
			raw: mustMutateMap(func(m map[string]any) {
				m["spec_version"] = "evil/v9"
			}),
			wantErr:        ErrGenesisFileMismatch,
			wantErrSubstrs: []string{"spec_version"},
		},
		{
			name: "4_unknown_field_premine_injected",
			raw: mustMutateMap(func(m map[string]any) {
				m["premine"] = 1000000
			}),
			wantErr:        ErrGenesisFileMismatch,
			wantErrSubstrs: []string{"unknown field", "premine"},
		},
		{
			name: "5a_external_anchor_meaningless_string",
			raw: mustMutateMap(func(m map[string]any) {
				m["external_anchor"] = "meaningless freeform anchor"
			}),
			wantErr:        ErrInvalidGenesisAnchor,
			wantErrSubstrs: []string{"invalid external_anchor"},
		},
		{
			name: "5b_external_anchor_short_hex",
			raw: mustMutateMap(func(m map[string]any) {
				m["external_anchor"] = "btc:1:aa | short"
			}),
			wantErr:        ErrInvalidGenesisAnchor,
			wantErrSubstrs: []string{"64-lowercase-hex"},
		},
		{
			name: "5c_external_anchor_bidi_control_rune",
			raw: mustMutateMap(func(m map[string]any) {
				m["external_anchor"] = validAnchor + "\u202e"
			}),
			wantErr:        ErrInvalidGenesisAnchor,
			wantErrSubstrs: []string{"control/bidi"},
		},
		{
			name: "6_policy_hash_mutated_reports_policy_field_not_identical_genesis",
			raw: mustMutateMap(func(m map[string]any) {
				m["policy_hash"] = strings.Repeat("aa", 32)
			}),
			wantErr:        ErrGenesisFileMismatch,
			wantErrSubstrs: []string{"policy_hash mismatch", strings.Repeat("aa", 32), baseSpec.PolicyHash},
			forbidSubstr:   "file genesis=",
		},
		{
			name: "7_empty_genesis_committee_rejected",
			raw: mustMutateMap(func(m map[string]any) {
				m["genesis_committee"] = []any{}
				m["genesis_committee_hash"] = ""
			}),
			wantErr: ErrCommitteeRequired,
		},
		{
			name:           "8_duplicate_json_key_rejected",
			raw:            []byte(strings.Replace(string(baseRaw), `"zero_premine": true,`, `"zero_premine": true, "zero_premine": true,`, 1)),
			wantErr:        ErrGenesisFileMismatch,
			wantErrSubstrs: []string{"duplicate JSON key"},
		},
		{
			name:           "9_trailing_json_garbage_rejected",
			raw:            append(append([]byte(nil), baseRaw...), []byte(`{"extra":1}`)...),
			wantErr:        ErrGenesisFileMismatch,
			wantErrSubstrs: []string{"trailing"},
		},
		{
			name:           "10_leading_utf8_bom_rejected",
			raw:            append([]byte{0xEF, 0xBB, 0xBF}, baseRaw...),
			wantErr:        ErrGenesisFileMismatch,
			wantErrSubstrs: []string{"BOM"},
		},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(p, tc.raw, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := LoadGenesisFile(p)
			if err == nil {
				t.Fatalf("LoadGenesisFile ACCEPTED tampered genesis (%s)", tc.name)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want errors.Is(_, %v)", err, tc.wantErr)
			}
			for _, sub := range tc.wantErrSubstrs {
				if !strings.Contains(err.Error(), sub) {
					t.Fatalf("err %q missing expected substring %q", err.Error(), sub)
				}
			}
			if tc.forbidSubstr != "" && strings.Contains(err.Error(), tc.forbidSubstr) {
				t.Fatalf("err %q must not contain misleading substring %q", err.Error(), tc.forbidSubstr)
			}
			t.Logf("rejected cleanly: %v", err)
		})
	}
}
