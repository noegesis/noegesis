package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

const (
	testSoloAnchorV11           = "devnet:solo:ecc084db86d868484b0c546b338e6e45b3af1ad98663b0da66f7a41cc9727ece"
	v11TestPlaceholderStateRoot = "1111111111111111111111111111111111111111111111111111111111111111"
	v11TestPlaceholderGenHash   = "2222222222222222222222222222222222222222222222222222222222222222"
	v11TestPlaceholderArchHash  = "3333333333333333333333333333333333333333333333333333333333333333"
	v11TestPlaceholderWtRoot    = "4444444444444444444444444444444444444444444444444444444444444444"
	v11TestStructuredAnchor     = "btc:880000:0000000000000000000123456789abcdef0123456789abcdef0123456789abcd | Genesis <v11> & \"Fair\" > Launch — 创世"
)

func v11GenTestKey(t *testing.T, label string) *ncrypto.KeyPair {
	t.Helper()
	seed := sha256.Sum256([]byte("noegesis/v11-08-genesis-test/" + label))
	kp, err := ncrypto.KeyPairFromSeed(seed)
	if err != nil {
		t.Fatalf("KeyPairFromSeed(%s): %v", label, err)
	}
	return kp
}

func v11GenTestKeysParallel(t *testing.T, prefix string, count int) []*ncrypto.KeyPair {
	t.Helper()
	kps := make([]*ncrypto.KeyPair, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			kps[idx] = v11GenTestKey(t, fmt.Sprintf("%s-%03d", prefix, idx))
		}(i)
	}
	wg.Wait()
	sort.Slice(kps, func(i, j int) bool {
		return bytes.Compare(kps[i].Address[:], kps[j].Address[:]) < 0
	})
	return kps
}

type v11TestGenesisParams struct {
	network         string
	networkID       string
	externalAnchor  string
	genesisTimeUnix int64
	zeroPremine     bool
	policy          protocol.NichePolicy
	sunset          protocol.SunsetPolicyParams
	keys            []*ncrypto.KeyPair
	powers          []uint64
	badAllSigs      bool
}

// v11BuildTestGenesis is a test-only canonical genesis builder (requirement b)
// that signs real ML-DSA-65 gentx entries, computes genesis_committee_hash and
// genesis_doc_hash and the BFT commitments, and serializes with CanonicalJSONV11.
// Invalid inputs retain format-valid placeholders.
func v11BuildTestGenesis(t *testing.T, p v11TestGenesisParams) (*GenesisFileSpecV11, []byte) {
	t.Helper()
	polHash := protocol.PolicyHashV3(p.policy, p.sunset)

	type item struct {
		kp    *ncrypto.KeyPair
		power uint64
		sig   []byte
	}
	items := make([]item, len(p.keys))
	for i, kp := range p.keys {
		items[i] = item{kp: kp, power: p.powers[i]}
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].kp.Address[:], items[j].kp.Address[:]) < 0
	})

	if p.badAllSigs {
		badSig := bytes.Repeat([]byte{0xab}, ncrypto.SignatureSize)
		for i := range items {
			items[i].sig = badSig
		}
	} else {
		var wg sync.WaitGroup
		errCh := make(chan error, len(items))
		for i := range items {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				sig, err := SignGentxV11(items[idx].kp, p.networkID, p.externalAnchor, p.genesisTimeUnix, polHash, items[idx].power)
				if err != nil {
					errCh <- err
					return
				}
				items[idx].sig = sig
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("SignGentxV11: %v", err)
		}
	}

	committee := make([]GenesisValidatorTx, len(items))
	vals := make([]ledger.Validator, len(items))
	for i, it := range items {
		pk := it.kp.PublicKeyBytes()
		committee[i] = GenesisValidatorTx{
			Address:     it.kp.Address.String(),
			PubKeyHex:   hex.EncodeToString(pk),
			VotingPower: it.power,
			GentxSigHex: hex.EncodeToString(it.sig),
		}
		vals[i] = ledger.Validator{
			Address:     it.kp.Address,
			PubKey:      pk,
			VotingPower: it.power,
		}
	}

	var commHash string
	if len(vals) > 0 {
		vs, err := ledger.NewValidatorSet(vals)
		if err != nil {
			// Fall back to direct hash computation if test intentionally passes
			// e.g. power=0 or invalid set that NewValidatorSet rejects.
			commHash = (ncrypto.Hash{}).Hex()
		} else {
			commHash = vs.Hash().Hex()
		}
	} else {
		commHash = (ncrypto.Hash{}).Hex()
	}

	spec := &GenesisFileSpecV11{
		SpecVersion:          GenesisSpecVersionV11,
		Network:              p.network,
		NetworkID:            p.networkID,
		ExternalAnchor:       p.externalAnchor,
		GenesisTimeUnix:      p.genesisTimeUnix,
		ZeroPremine:          p.zeroPremine,
		BaselineArchHash:     v11TestPlaceholderArchHash,
		BaselineWeightRoot:   v11TestPlaceholderWtRoot,
		PolicyHash:           polHash.Hex(),
		GenesisCommittee:     committee,
		GenesisCommitteeHash: commHash,
		GenesisStateRoot:     v11TestPlaceholderStateRoot,
		GenesisHash:          v11TestPlaceholderGenHash,
	}
	docHash, err := GenesisDocHashV11(spec.Doc())
	if err != nil {
		t.Fatalf("GenesisDocHashV11: %v", err)
	}
	spec.GenesisDocHash = docHash.Hex()
	if len(vals) > 0 || p.network == NetworkDevnet {
		proposer, _ := soloProposerV11(spec)
		block, err := buildGenesisBlockV11(spec, docHash, vals, proposer, p.policy, p.sunset)
		if err == nil {
			spec.GenesisStateRoot = block.Header.StateRoot.Hex()
			spec.GenesisHash = block.Header.Hash().Hex()
		}
	}

	raw, err := CanonicalJSONV11(spec)
	if err != nil {
		t.Fatalf("CanonicalJSONV11: %v", err)
	}
	return spec, raw
}

func v11RecomputeDocHashAndEncode(t *testing.T, spec *GenesisFileSpecV11) []byte {
	t.Helper()
	docHash, err := GenesisDocHashV11(spec.Doc())
	if err != nil {
		t.Fatalf("GenesisDocHashV11: %v", err)
	}
	spec.GenesisDocHash = docHash.Hex()
	raw, err := CanonicalJSONV11(spec)
	if err != nil {
		t.Fatalf("CanonicalJSONV11: %v", err)
	}
	return raw
}

func v11DefaultTestnetParams(t *testing.T, keys []*ncrypto.KeyPair, powers []uint64) v11TestGenesisParams {
	t.Helper()
	return v11TestGenesisParams{
		network:         NetworkTestnet,
		networkID:       "noegesis-testnet-1",
		externalAnchor:  v11TestStructuredAnchor,
		genesisTimeUnix: 1770000000,
		zeroPremine:     true,
		policy:          protocol.InterimDevnetDesktopPolicy(),
		sunset:          protocol.TestnetSunsetPolicyParams(),
		keys:            keys,
		powers:          powers,
	}
}

func flipFirstHexByte(h string) string {
	if h[0] == 'a' {
		return "b" + h[1:]
	}
	return "a" + h[1:]
}

func TestV11_22_BuildNetworkGenesis(t *testing.T) {
	keys := []*ncrypto.KeyPair{v11GenTestKey(t, "ceremony-a"), v11GenTestKey(t, "ceremony-b")}
	params := v11DefaultTestnetParams(t, keys, []uint64{150 * protocol.NoetsPerNOE, 200 * protocol.NoetsPerNOE})
	fixture, _ := v11BuildTestGenesis(t, params)
	entries := fixture.GenesisCommittee
	build := func(committee []GenesisValidatorTx) ([]byte, error) {
		return BuildNetworkGenesisV11(params.network, params.externalAnchor, params.genesisTimeUnix, committee)
	}
	raw, err := build(entries)
	if err != nil {
		t.Fatal(err)
	}
	reversed := []GenesisValidatorTx{entries[1], entries[0]}
	other, err := build(reversed)
	if err != nil || !bytes.Equal(raw, other) || reversed[0] != entries[1] {
		t.Fatalf("ceremony depends on input order or mutates input: %v", err)
	}
	spec, err := VerifyNetworkGenesisV11(raw, params.networkID)
	if err != nil {
		t.Fatal(err)
	}
	baseline := miner.NewByteUniformBrain()
	if spec.BaselineArchHash != baseline.ArchHash().Hex() || spec.BaselineWeightRoot != baseline.WeightRoot().Hex() ||
		!spec.ZeroPremine || spec.GenesisCommitteeHash != fixture.GenesisCommitteeHash {
		t.Fatal("ceremony failed to bind the local baseline and committee")
	}
	block, err := AssembleGenesisBlockV11(raw, params.policy, params.sunset)
	if err != nil {
		t.Fatal(err)
	}
	if block.Header.Proposer != (ncrypto.Address{}) || block.Header.TimestampUnix != params.genesisTimeUnix {
		t.Fatal("unexpected genesis proposer or timestamp")
	}

	forged := entries[0]
	forged.VotingPower++
	for _, tc := range []struct {
		name      string
		committee []GenesisValidatorTx
		want      error
	}{
		{"empty", nil, ledger.ErrEmptyValidatorSet},
		{"duplicate", []GenesisValidatorTx{entries[0], entries[0]}, ErrGenesisCommitteeOrderV11},
		{"forged_power", []GenesisValidatorTx{forged}, ErrGenesisGentxSigInvalidV11},
		{"oversize", make([]GenesisValidatorTx, protocol.MaxActiveValidators+1), ledger.ErrCommitteeTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if raw, err := build(tc.committee); raw != nil || !errors.Is(err, tc.want) {
				t.Fatalf("invalid committee produced a file or wrong error: %v", err)
			}
		})
	}
	if _, err := BuildNetworkGenesisV11(params.network, params.externalAnchor, params.genesisTimeUnix+1, entries); !errors.Is(err, ErrGenesisGentxSigInvalidV11) {
		t.Fatalf("accepted gentx from another launch time: %v", err)
	}
	solo, err := BuildNetworkGenesisV11(NetworkDevnet, testSoloAnchorV11, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyNetworkGenesisV11(solo, "noegesis-devnet-1"); err != nil {
		t.Fatal(err)
	}
}

func TestV11_22_LoadNetworkGenesis(t *testing.T) {
	const networkID = "noegesis-devnet-1"
	raw, err := BuildNetworkGenesisV11(NetworkDevnet, testSoloAnchorV11, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, execution, err := LoadNetworkGenesisV11(raw, networkID)
	if err != nil {
		t.Fatal(err)
	}
	state := execution.State
	epoch := execution.Epoch
	if epoch.Epoch() != 1 || epoch.Stage() != protocol.StageCommit ||
		epoch.Baseline().ArchHash() != state.BaselineArchHash || epoch.Baseline().WeightRoot() != state.BaselineWeightRoot ||
		ledger.ComputeStateRootV11(state) != block.Header.StateRoot {
		t.Fatal("first epoch and genesis commitments disagree")
	}
	// A commitment must lock the bond in the very ledger committed by StateRoot.
	key, err := DevnetDemoKeyPair("Alice")
	if err != nil {
		t.Fatal(err)
	}
	addr := key.Address
	bond := state.Bonding.Policy.MinBondNoets
	tx, err := ncrypto.SignCommitment(key, epoch.Policy().Tier.TierID, 1, bond, ncrypto.Hash{1})
	if err != nil {
		t.Fatal(err)
	}
	if err := epoch.SubmitCommitment(tx); err != nil {
		t.Fatal(err)
	}
	if state.Bonding.Ledger.LockedBondOf(addr) != bond || ledger.ComputeStateRootV11(state) == block.Header.StateRoot {
		t.Fatal("epoch bond missing from the committed ledger")
	}

	// The document and its four commitments are valid in isolation, but
	// describe a baseline for which the node has no executable model.
	params := v11DefaultTestnetParams(t, []*ncrypto.KeyPair{v11GenTestKey(t, "wrong-baseline")}, []uint64{protocol.MinValidatorStakeNoets})
	_, forged := v11BuildTestGenesis(t, params)
	if _, err := VerifyNetworkGenesisV11(forged, params.networkID); err != nil {
		t.Fatalf("invalid attack fixture: %v", err)
	}
	if b, e, err := LoadNetworkGenesisV11(forged, params.networkID); b != nil || e != nil || !errors.Is(err, ErrGenesisFileMismatch) {
		t.Fatalf("accepted substituted baseline: %v", err)
	}
}

func TestV11_22_LocalGenesisNetworkBinding(t *testing.T) {
	const testnet = "noegesis-testnet-1"
	const devnet = "noegesis-devnet-1"
	const mainnet = "noegesis-mainnet-1"
	raw := genesisFixture15c(t)
	spec, err := VerifyNetworkGenesisV11(raw, testnet)
	if err != nil || spec.NetworkID != testnet {
		t.Fatalf("testnet golden: %v", err)
	}
	for _, id := range []string{devnet, mainnet, "", "unknown"} {
		if _, err := VerifyNetworkGenesisV11(raw, id); err == nil {
			t.Errorf("accepted network %q for testnet genesis", id)
		}
	}

	// These documents have valid signatures, roots and their own policy hash.
	// The network pair must be checked independently of those commitments.
	params := v11DefaultTestnetParams(t, []*ncrypto.KeyPair{v11GenTestKey(t, "local-network")}, []uint64{protocol.MinValidatorStakeNoets})
	params.networkID = devnet
	_, wrongMode := v11BuildTestGenesis(t, params)
	if _, err := VerifyGenesisFileV11(wrongMode, params.policy, params.sunset); err != nil {
		t.Fatalf("invalid adversarial fixture: %v", err)
	}
	if _, err := VerifyNetworkGenesisV11(wrongMode, devnet); !errors.Is(err, ErrGenesisFileMismatch) {
		t.Fatalf("accepted testnet mode for devnet ID: %v", err)
	}

	params.networkID = mainnet
	params.network = NetworkMainnet
	_, wrongPolicy := v11BuildTestGenesis(t, params)
	if _, err := VerifyGenesisFileV11(wrongPolicy, params.policy, params.sunset); err != nil {
		t.Fatalf("invalid policy fixture: %v", err)
	}
	if _, err := VerifyNetworkGenesisV11(wrongPolicy, mainnet); !errors.Is(err, ErrGenesisFileMismatch) {
		t.Fatalf("accepted testnet policy on mainnet: %v", err)
	}
	params.policy = protocol.DefaultEdgePolicy()
	params.sunset = protocol.MainnetSunsetPolicyParams()
	_, mainnetFile := v11BuildTestGenesis(t, params)
	if _, err := VerifyNetworkGenesisV11(mainnetFile, mainnet); err != nil {
		t.Fatalf("mainnet policy: %v", err)
	}
}

// TestV11_08_NormativeGenesisGoldenFixture covers requirement (a):
// verifies spec/testdata/spec003_v11_genesis_golden.json exact length, SHA-256,
// VerifyGenesisFileV11 acceptance, committee hash, doc hash, and byte-exact
// CanonicalJSONV11 round-trip.
func TestV11_08_NormativeGenesisGoldenFixture(t *testing.T) {
	goldenPath := filepath.Join("..", "spec", "testdata", "spec003_v11_genesis_golden.json")
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden fixture %s: %v", goldenPath, err)
	}
	if len(raw) != 22407 {
		t.Fatalf("golden fixture length = %d, want 22407", len(raw))
	}
	sum := sha256.Sum256(raw)
	const wantSHA256 = "22df1c85076a647b12ab01f1369d346ad74705ed207d7211ab9c5ca1e85e3364"
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		t.Fatalf("golden fixture SHA-256 = %s, want %s", got, wantSHA256)
	}

	spec, err := VerifyGenesisFileV11(raw, protocol.InterimDevnetDesktopPolicy(), protocol.TestnetSunsetPolicyParams())
	if err != nil {
		t.Fatalf("VerifyGenesisFileV11(golden) failed: %v", err)
	}
	const wantCommHash = "72adb83863ddd8716596b44a9a43775d002e249566f78f19bc8f37e39461a4fb"
	if spec.GenesisCommitteeHash != wantCommHash {
		t.Fatalf("genesis_committee_hash = %s, want %s", spec.GenesisCommitteeHash, wantCommHash)
	}
	const wantDocHash = "9095f52a2b81c42cd0a66f33061e92973699fe31147e5a53ee778631379f039e"
	if spec.GenesisDocHash != wantDocHash {
		t.Fatalf("genesis_doc_hash = %s, want %s", spec.GenesisDocHash, wantDocHash)
	}
	reenc, err := CanonicalJSONV11(spec)
	if err != nil {
		t.Fatalf("CanonicalJSONV11(golden): %v", err)
	}
	if !bytes.Equal(raw, reenc) {
		t.Fatalf("CanonicalJSONV11 output differs from golden fixture bytes")
	}
}

// TestV11_08_EncodingAndRawTokenScanner covers requirement (c):
// tests ScanStrictGenesisJSONV11 directly (isolating scanner rules from
// byte-exact comparison so RV #1 and RV #2 are never masked) and tests full
// VerifyGenesisFileV11 encoding rejections (BOM, trailing, array root,
// duplicate/case-variant/unknown keys, removed fields, voting_power formats,
// 2^53 numeric literal, indentation, trailing newline, 4 MiB size cap).
func TestV11_08_EncodingAndRawTokenScanner(t *testing.T) {
	keys := v11GenTestKeysParallel(t, "c-enc", 2)
	params := v11DefaultTestnetParams(t, keys, []uint64{250 * protocol.NoetsPerNOE, 100 * protocol.NoetsPerNOE})
	_, validRaw := v11BuildTestGenesis(t, params)

	if err := ScanStrictGenesisJSONV11(validRaw); err != nil {
		t.Fatalf("ScanStrictGenesisJSONV11(valid): %v", err)
	}

	// Direct scanner unit tests (not masked by byte-exact re-encode!).
	t.Run("ScannerDirectRejections", func(t *testing.T) {
		scannerCases := []struct {
			name    string
			raw     []byte
			wantErr error
		}{
			{
				name:    "bom",
				raw:     append([]byte{0xEF, 0xBB, 0xBF}, validRaw...),
				wantErr: ErrGenesisEncodingV11,
			},
			{
				name:    "trailing_garbage",
				raw:     append(append([]byte(nil), validRaw...), []byte("{}\n")...),
				wantErr: ErrGenesisEncodingV11,
			},
			{
				name:    "top_level_array",
				raw:     []byte("[]\n"),
				wantErr: ErrGenesisEncodingV11,
			},
			{
				name:    "duplicate_top_level_key",
				raw:     bytes.Replace(validRaw, []byte(`"network": "testnet",`), []byte(`"network": "testnet", "network": "testnet",`), 1),
				wantErr: ErrGenesisDuplicateKeyV11,
			},
			{
				name:    "duplicate_committee_entry_key",
				raw:     bytes.Replace(validRaw, []byte(`"voting_power": "25000000000",`), []byte(`"voting_power": "25000000000", "voting_power": "25000000000",`), 1),
				wantErr: ErrGenesisDuplicateKeyV11,
			},
			{
				name:    "case_variant_top_level_key",
				raw:     bytes.Replace(validRaw, []byte(`"genesis_hash":`), []byte(`"GENESIS_HASH":`), 1),
				wantErr: ErrGenesisUnknownKeyV11,
			},
			{
				name:    "case_variant_committee_PubKey_Hex",
				raw:     bytes.Replace(validRaw, []byte(`"pubkey_hex":`), []byte(`"PubKey_Hex":`), 1),
				wantErr: ErrGenesisUnknownKeyV11,
			},
			{
				name:    "unicode_folded_key",
				raw:     bytes.Replace(validRaw, []byte(`"network":`), []byte("\"networ\u212a\":"), 1),
				wantErr: ErrGenesisUnknownKeyV11,
			},
			{
				name:    "removed_epoch_duration_blocks",
				raw:     bytes.Replace(validRaw, []byte(`"zero_premine": true,`), []byte(`"zero_premine": true, "epoch_duration_blocks": 10,`), 1),
				wantErr: ErrGenesisUnknownKeyV11,
			},
			{
				name:    "removed_free_slots_per_epoch",
				raw:     bytes.Replace(validRaw, []byte(`"zero_premine": true,`), []byte(`"zero_premine": true, "free_slots_per_epoch": 8,`), 1),
				wantErr: ErrGenesisUnknownKeyV11,
			},
			{
				name:    "voting_power_json_number",
				raw:     bytes.Replace(validRaw, []byte(`"voting_power": "25000000000",`), []byte(`"voting_power": 25000000000,`), 1),
				wantErr: ErrGenesisEncodingV11,
			},
			{
				name:    "unsafe_int_2_pow_53",
				raw:     bytes.Replace(validRaw, []byte(`"genesis_time_unix": 1770000000,`), []byte(`"genesis_time_unix": 9007199254740992,`), 1),
				wantErr: ErrGenesisUnsafeIntV11,
			},
		}
		for _, tc := range scannerCases {
			t.Run(tc.name, func(t *testing.T) {
				err := ScanStrictGenesisJSONV11(tc.raw)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ScanStrictGenesisJSONV11(%s): got %v, want %v", tc.name, err, tc.wantErr)
				}
			})
		}
	})

	// End-to-end VerifyGenesisFileV11 encoding & canonicality checks (including RV #3 traps).
	t.Run("VerifyGenesisEncodingRejections", func(t *testing.T) {
		// Size cap (> 4 MiB).
		oversized := bytes.Repeat([]byte(" "), MaxGenesisFileBytesV11+1)
		if _, err := VerifyGenesisFileV11(oversized, params.policy, params.sunset); !errors.Is(err, ErrGenesisTooLargeV11) {
			t.Fatalf("oversized genesis: got %v, want ErrGenesisTooLargeV11", err)
		}

		// voting_power "+25000000000" rejected.
		plusPower := bytes.Replace(validRaw, []byte(`"voting_power": "25000000000",`), []byte(`"voting_power": "+25000000000",`), 1)
		if _, err := VerifyGenesisFileV11(plusPower, params.policy, params.sunset); !errors.Is(err, ErrGenesisEncodingV11) {
			t.Fatalf("voting_power '+...': got %v, want ErrGenesisEncodingV11", err)
		}

		// voting_power with leading zero "025000000000" (parses identically to uint64;
		// caught strictly by byte-exact CanonicalJSON comparison -> catches RV #3!).
		leadingZeroPower := bytes.Replace(validRaw, []byte(`"voting_power": "25000000000",`), []byte(`"voting_power": "025000000000",`), 1)
		if _, err := VerifyGenesisFileV11(leadingZeroPower, params.policy, params.sunset); !errors.Is(err, ErrGenesisEncodingV11) {
			t.Fatalf("voting_power leading zero '0...': got %v, want ErrGenesisEncodingV11", err)
		}

		// Different indentation (4 spaces instead of 2 -> caught by byte-exact comparison -> catches RV #3!).
		var tmp GenesisFileSpecV11
		if err := json.Unmarshal(validRaw, &tmp); err != nil {
			t.Fatal(err)
		}
		fourSpace, err := json.MarshalIndent(&tmp, "", "    ")
		if err != nil {
			t.Fatal(err)
		}
		fourSpace = append(fourSpace, '\n')
		if _, err := VerifyGenesisFileV11(fourSpace, params.policy, params.sunset); !errors.Is(err, ErrGenesisEncodingV11) {
			t.Fatalf("4-space indent: got %v, want ErrGenesisEncodingV11", err)
		}

		// Missing trailing newline.
		noNewline := bytes.TrimSuffix(validRaw, []byte("\n"))
		if _, err := VerifyGenesisFileV11(noNewline, params.policy, params.sunset); !errors.Is(err, ErrGenesisEncodingV11) {
			t.Fatalf("missing trailing newline: got %v, want ErrGenesisEncodingV11", err)
		}

		// Extra trailing newline.
		doubleNewline := append(append([]byte(nil), validRaw...), '\n')
		if _, err := VerifyGenesisFileV11(doubleNewline, params.policy, params.sunset); !errors.Is(err, ErrGenesisEncodingV11) {
			t.Fatalf("extra trailing newline: got %v, want ErrGenesisEncodingV11", err)
		}
	})
}

// TestV11_08_FieldValidationAndEscaping covers requirement (d):
// uppercase hex across every hex category, network_id bounds, genesis_time_unix
// bounds, external_anchor structure/headline/forbidden runes/devnet prefix, and
// canonical escaping of non-ASCII UTF-8 + HTML characters.
func TestV11_08_FieldValidationAndEscaping(t *testing.T) {
	keys := v11GenTestKeysParallel(t, "d-fields", 2)
	baseParams := v11DefaultTestnetParams(t, keys, []uint64{250 * protocol.NoetsPerNOE, 100 * protocol.NoetsPerNOE})
	baseSpec, baseRaw := v11BuildTestGenesis(t, baseParams)

	// Verify baseline passes and check canonical escaping in raw JSON bytes.
	if _, err := VerifyGenesisFileV11(baseRaw, baseParams.policy, baseParams.sunset); err != nil {
		t.Fatalf("baseline valid genesis failed: %v", err)
	}
	if !bytes.Contains(baseRaw, []byte("— 创世")) {
		t.Fatalf("expected verbatim non-ASCII UTF-8 '— 创世' in canonical JSON")
	}
	if !bytes.Contains(baseRaw, []byte(`\u003cv11\u003e \u0026 \"Fair\" \u003e`)) {
		t.Fatalf("expected HTML escaping \\u003c / \\u003e / \\u0026 in canonical JSON")
	}

	// 1. Uppercase hex rejected in every hex category (32-byte hash, pubkey_hex, gentx_sig_hex).
	t.Run("UppercaseHexRejected", func(t *testing.T) {
		upperFirstHex := func(s string) string {
			b := []byte(s)
			for i := range b {
				if b[i] >= 'a' && b[i] <= 'f' {
					b[i] -= 32
					return string(b)
				}
			}
			b[0] = 'A'
			return string(b)
		}

		// 32-byte hash field (baseline_arch_hash)
		sHash := *baseSpec
		sHash.BaselineArchHash = upperFirstHex(sHash.BaselineArchHash)
		rawHash := v11RecomputeDocHashAndEncode(t, &sHash)
		if _, err := VerifyGenesisFileV11(rawHash, baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("uppercase baseline_arch_hash: got %v, want ErrGenesisInvalidFieldV11", err)
		}

		// pubkey_hex
		sPK := *baseSpec
		sPK.GenesisCommittee = append([]GenesisValidatorTx(nil), baseSpec.GenesisCommittee...)
		sPK.GenesisCommittee[0].PubKeyHex = upperFirstHex(sPK.GenesisCommittee[0].PubKeyHex)
		rawPK := v11RecomputeDocHashAndEncode(t, &sPK)
		if _, err := VerifyGenesisFileV11(rawPK, baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("uppercase pubkey_hex: got %v, want ErrGenesisInvalidFieldV11", err)
		}

		// gentx_sig_hex
		sSig := *baseSpec
		sSig.GenesisCommittee = append([]GenesisValidatorTx(nil), baseSpec.GenesisCommittee...)
		sSig.GenesisCommittee[0].GentxSigHex = upperFirstHex(sSig.GenesisCommittee[0].GentxSigHex)
		rawSig := v11RecomputeDocHashAndEncode(t, &sSig)
		if _, err := VerifyGenesisFileV11(rawSig, baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("uppercase gentx_sig_hex: got %v, want ErrGenesisInvalidFieldV11", err)
		}
	})

	// 1b. Non-canonical address forms (uppercase bech32m, leading space, trailing space)
	// must be rejected with ErrGenesisInvalidFieldV11 even though ncrypto.ParseAddress
	// accepts them and gentx signs raw 32-byte address bytes.
	t.Run("NonCanonicalAddressRejected", func(t *testing.T) {
		origAddr := baseSpec.GenesisCommittee[0].Address
		cases := []struct {
			name string
			addr string
		}{
			{"uppercase", strings.ToUpper(origAddr)},
			{"leading_space", " " + origAddr},
			{"trailing_space", origAddr + " "},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				s := *baseSpec
				s.GenesisCommittee = append([]GenesisValidatorTx(nil), baseSpec.GenesisCommittee...)
				s.GenesisCommittee[0].Address = tc.addr
				raw := v11RecomputeDocHashAndEncode(t, &s)
				_, err := VerifyGenesisFileV11(raw, baseParams.policy, baseParams.sunset)
				if !errors.Is(err, ErrGenesisInvalidFieldV11) {
					t.Fatalf("non-canonical address (%s): got %v, want ErrGenesisInvalidFieldV11", tc.name, err)
				}
				if !strings.Contains(err.Error(), "genesis_committee[0].address") {
					t.Fatalf("non-canonical address (%s) error %q should identify entry index", tc.name, err.Error())
				}
			})
		}
	})

	// 1c. spec_version must equal "noegesis-genesis/v11" (reject "noegesis-genesis/v10").
	t.Run("SpecVersionValidation", func(t *testing.T) {
		s := *baseSpec
		s.SpecVersion = "noegesis-genesis/v10"
		raw := v11RecomputeDocHashAndEncode(t, &s)
		if _, err := VerifyGenesisFileV11(raw, baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("spec_version=noegesis-genesis/v10: got %v, want ErrGenesisInvalidFieldV11", err)
		}
	})

	// 1d. zero_premine=false rejected on testnet and mainnet, accepted on devnet.
	t.Run("ZeroPremineValidation", func(t *testing.T) {
		// Testnet zero_premine=false -> rejected.
		pTest := baseParams
		pTest.zeroPremine = false
		_, rawTest := v11BuildTestGenesis(t, pTest)
		if _, err := VerifyGenesisFileV11(rawTest, pTest.policy, pTest.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("testnet zero_premine=false: got %v, want ErrGenesisInvalidFieldV11", err)
		}

		// Mainnet zero_premine=true -> accepted (control), zero_premine=false -> rejected.
		pMainOK := v11TestGenesisParams{
			network:         NetworkMainnet,
			networkID:       "noegesis-mainnet-1",
			externalAnchor:  v11TestStructuredAnchor,
			genesisTimeUnix: 1770000000,
			zeroPremine:     true,
			policy:          protocol.DefaultEdgePolicy(),
			sunset:          protocol.MainnetSunsetPolicyParams(),
			keys:            keys,
			powers:          []uint64{250 * protocol.NoetsPerNOE, 100 * protocol.NoetsPerNOE},
		}
		_, rawMainOK := v11BuildTestGenesis(t, pMainOK)
		if _, err := VerifyGenesisFileV11(rawMainOK, pMainOK.policy, pMainOK.sunset); err != nil {
			t.Fatalf("mainnet zero_premine=true control must pass, got %v", err)
		}
		pMainBad := pMainOK
		pMainBad.zeroPremine = false
		_, rawMainBad := v11BuildTestGenesis(t, pMainBad)
		if _, err := VerifyGenesisFileV11(rawMainBad, pMainBad.policy, pMainBad.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("mainnet zero_premine=false: got %v, want ErrGenesisInvalidFieldV11", err)
		}

		// Devnet zero_premine=false -> accepted.
		pDev := baseParams
		pDev.network = NetworkDevnet
		pDev.zeroPremine = false
		_, rawDev := v11BuildTestGenesis(t, pDev)
		if _, err := VerifyGenesisFileV11(rawDev, pDev.policy, pDev.sunset); err != nil {
			t.Fatalf("devnet zero_premine=false must be accepted, got %v", err)
		}
	})

	// 2. network_id boundaries: 48 chars accepted, 49 chars rejected, leading '.' rejected.
	t.Run("NetworkIDBounds", func(t *testing.T) {
		p48 := baseParams
		p48.networkID = "a" + strings.Repeat("b", 47) // exactly 48 chars
		_, raw48 := v11BuildTestGenesis(t, p48)
		if _, err := VerifyGenesisFileV11(raw48, p48.policy, p48.sunset); err != nil {
			t.Fatalf("48-char network_id must be accepted, got %v", err)
		}

		p49 := baseParams
		p49.networkID = "a" + strings.Repeat("b", 48) // 49 chars
		_, raw49 := v11BuildTestGenesis(t, p49)
		if _, err := VerifyGenesisFileV11(raw49, p49.policy, p49.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("49-char network_id: got %v, want ErrGenesisInvalidFieldV11", err)
		}

		pDot := baseParams
		pDot.networkID = ".leading-dot"
		_, rawDot := v11BuildTestGenesis(t, pDot)
		if _, err := VerifyGenesisFileV11(rawDot, pDot.policy, pDot.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("leading '.' network_id: got %v, want ErrGenesisInvalidFieldV11", err)
		}
	})

	// 3. genesis_time_unix: testnet 0 rejected, devnet 0 accepted, 2^53-1 accepted.
	t.Run("GenesisTimeUnixBounds", func(t *testing.T) {
		pTest0 := baseParams
		pTest0.genesisTimeUnix = 0
		_, rawTest0 := v11BuildTestGenesis(t, pTest0)
		if _, err := VerifyGenesisFileV11(rawTest0, pTest0.policy, pTest0.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("testnet genesis_time_unix=0: got %v, want ErrGenesisInvalidFieldV11", err)
		}

		pDev0 := baseParams
		pDev0.network = NetworkDevnet
		pDev0.genesisTimeUnix = 0
		pDev0.zeroPremine = false
		_, rawDev0 := v11BuildTestGenesis(t, pDev0)
		if _, err := VerifyGenesisFileV11(rawDev0, pDev0.policy, pDev0.sunset); err != nil {
			t.Fatalf("devnet genesis_time_unix=0 must be accepted, got %v", err)
		}

		pDevNeg := baseParams
		pDevNeg.network = NetworkDevnet
		pDevNeg.genesisTimeUnix = -1
		pDevNeg.zeroPremine = false
		_, rawDevNeg := v11BuildTestGenesis(t, pDevNeg)
		if _, err := VerifyGenesisFileV11(rawDevNeg, pDevNeg.policy, pDevNeg.sunset); !errors.Is(err, ErrGenesisInvalidFieldV11) {
			t.Fatalf("devnet genesis_time_unix=-1: got %v, want ErrGenesisInvalidFieldV11", err)
		}

		pMax := baseParams
		pMax.genesisTimeUnix = MaxSafeJSONIntV11 // 2^53 - 1
		_, rawMax := v11BuildTestGenesis(t, pMax)
		if _, err := VerifyGenesisFileV11(rawMax, pMax.policy, pMax.sunset); err != nil {
			t.Fatalf("genesis_time_unix=2^53-1 must be accepted, got %v", err)
		}
	})

	// 4. external_anchor structure, headline length, forbidden runes, and devnet prefix.
	t.Run("ExternalAnchorValidation", func(t *testing.T) {
		validBTC := "btc:880000:0000000000000000000123456789abcdef0123456789abcdef0123456789abcd"
		badAnchors := []struct {
			name    string
			network string
			anchor  string
			wantErr error
		}{
			{"height_zero", NetworkTestnet, "btc:0:0000000000000000000123456789abcdef0123456789abcdef0123456789abcd | ok", ErrGenesisInvalidFieldV11},
			{"height_leading_zero", NetworkTestnet, "btc:0880000:0000000000000000000123456789abcdef0123456789abcdef0123456789abcd | ok", ErrGenesisInvalidFieldV11},
			{"hash_63_chars", NetworkTestnet, "btc:880000:0000000000000000000123456789abcdef0123456789abcdef0123456789abc | ok", ErrGenesisInvalidFieldV11},
			{"headline_0_bytes", NetworkTestnet, validBTC + " | ", ErrGenesisInvalidFieldV11},
			{"headline_201_bytes", NetworkTestnet, validBTC + " | " + strings.Repeat("a", 201), ErrGenesisInvalidFieldV11},
			{"headline_bidi_U202E", NetworkTestnet, validBTC + " | hello\u202eworld", ErrGenesisForbiddenRuneV11},
			{"headline_Zl_U2028", NetworkTestnet, validBTC + " | hello\u2028world", ErrGenesisForbiddenRuneV11},
			{"headline_Cc_U0085", NetworkTestnet, validBTC + " | hello\u0085world", ErrGenesisForbiddenRuneV11},
			{"headline_Cc_tab", NetworkTestnet, validBTC + " | hello\tworld", ErrGenesisForbiddenRuneV11},
			{"devnet_prefix_on_testnet", NetworkTestnet, "devnet:local-test", ErrGenesisInvalidFieldV11},
		}
		for _, tc := range badAnchors {
			t.Run(tc.name, func(t *testing.T) {
				p := baseParams
				p.network = tc.network
				p.externalAnchor = tc.anchor
				_, raw := v11BuildTestGenesis(t, p)
				if _, err := VerifyGenesisFileV11(raw, p.policy, p.sunset); !errors.Is(err, tc.wantErr) {
					t.Fatalf("anchor %s: got %v, want %v", tc.name, err, tc.wantErr)
				}
			})
		}

		// Positive: headline exactly 200 bytes accepted.
		p200 := baseParams
		p200.externalAnchor = validBTC + " | " + strings.Repeat("a", 200)
		_, raw200 := v11BuildTestGenesis(t, p200)
		if _, err := VerifyGenesisFileV11(raw200, p200.policy, p200.sunset); err != nil {
			t.Fatalf("200-byte headline must be accepted, got %v", err)
		}

		// Positive: devnet: prefix accepted on devnet.
		pDevAnchor := baseParams
		pDevAnchor.network = NetworkDevnet
		pDevAnchor.externalAnchor = "devnet:local-test"
		_, rawDevAnchor := v11BuildTestGenesis(t, pDevAnchor)
		if _, err := VerifyGenesisFileV11(rawDevAnchor, pDevAnchor.policy, pDevAnchor.sunset); err != nil {
			t.Fatalf("devnet: anchor must be accepted on devnet, got %v", err)
		}
	})
}

// TestV11_08_GentxValidationAndWeightBounds covers requirement (e):
// address/pubkey mismatch, reversed order, duplicate address, Min-1,
// upper bounds (both testnet S_handover and custom S_handover > MaxBootstrapVotingPower),
// wrong signing context, digest missing VotingPower, digest with wrong PolicyHash,
// and bad signature on the LAST entry (fail-closed).
func TestV11_08_GentxValidationAndWeightBounds(t *testing.T) {
	keys := v11GenTestKeysParallel(t, "e-gentx", 3)
	baseParams := v11DefaultTestnetParams(t, keys, []uint64{
		100 * protocol.NoetsPerNOE,
		200 * protocol.NoetsPerNOE,
		300 * protocol.NoetsPerNOE,
	})
	baseSpec, baseRaw := v11BuildTestGenesis(t, baseParams)
	if _, err := VerifyGenesisFileV11(baseRaw, baseParams.policy, baseParams.sunset); err != nil {
		t.Fatalf("baseline 3-val genesis failed: %v", err)
	}

	// 1. Address != AddressFromPublicKey(pubkey).
	t.Run("AddressPubKeyMismatch", func(t *testing.T) {
		s := *baseSpec
		s.GenesisCommittee = append([]GenesisValidatorTx(nil), baseSpec.GenesisCommittee...)
		// Swap pubkey of entry 0 with entry 1's pubkey while keeping entry 0's address.
		s.GenesisCommittee[0].PubKeyHex = baseSpec.GenesisCommittee[1].PubKeyHex
		raw := v11RecomputeDocHashAndEncode(t, &s)
		if _, err := VerifyGenesisFileV11(raw, baseParams.policy, baseParams.sunset); !errors.Is(err, ncrypto.ErrAddressMismatch) {
			t.Fatalf("address/pubkey mismatch: got %v, want ncrypto.ErrAddressMismatch", err)
		}
	})

	// 2. Out-of-order (reversed) committee entries.
	t.Run("ReversedOrderRejected", func(t *testing.T) {
		s := *baseSpec
		s.GenesisCommittee = []GenesisValidatorTx{
			baseSpec.GenesisCommittee[1],
			baseSpec.GenesisCommittee[0],
			baseSpec.GenesisCommittee[2],
		}
		raw := v11RecomputeDocHashAndEncode(t, &s)
		if _, err := VerifyGenesisFileV11(raw, baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisCommitteeOrderV11) {
			t.Fatalf("reversed committee: got %v, want ErrGenesisCommitteeOrderV11", err)
		}
	})

	// 3. Duplicate address (adjacent equal addresses).
	t.Run("DuplicateAddressRejected", func(t *testing.T) {
		s := *baseSpec
		s.GenesisCommittee = []GenesisValidatorTx{
			baseSpec.GenesisCommittee[0],
			baseSpec.GenesisCommittee[0],
		}
		raw := v11RecomputeDocHashAndEncode(t, &s)
		if _, err := VerifyGenesisFileV11(raw, baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisCommitteeOrderV11) {
			t.Fatalf("duplicate committee address: got %v, want ErrGenesisCommitteeOrderV11", err)
		}
	})

	// 4. Single validator Min-1 rejected, and per-validator Min-1 with valid total sum rejected.
	t.Run("SingleValidatorBelowMin", func(t *testing.T) {
		p := v11DefaultTestnetParams(t, keys[:1], []uint64{protocol.MinValidatorStakeNoets - 1})
		_, raw := v11BuildTestGenesis(t, p)
		if _, err := VerifyGenesisFileV11(raw, p.policy, p.sunset); !errors.Is(err, ledger.ErrBootstrapWeightBounds) {
			t.Fatalf("single validator Min-1: got %v, want ErrBootstrapWeightBounds", err)
		}
	})

	t.Run("PerValidatorMinWithValidTotalSumRejected", func(t *testing.T) {
		// Two validators with Min-1 and Min+5: combined sum 2*Min+4 is within
		// [MinValidatorStakeNoets, S_handover], so ONLY the per-validator floor rejects it.
		p := v11DefaultTestnetParams(t, keys[:2], []uint64{
			protocol.MinValidatorStakeNoets - 1,
			protocol.MinValidatorStakeNoets + 5,
		})
		_, raw := v11BuildTestGenesis(t, p)
		if _, err := VerifyGenesisFileV11(raw, p.policy, p.sunset); !errors.Is(err, ledger.ErrBootstrapWeightBounds) {
			t.Fatalf("per-validator Min-1 with valid total sum: got %v, want ErrBootstrapWeightBounds", err)
		}
	})

	// 5. Upper bound under testnet S_handover (1,000 NOE < MaxBootstrapVotingPower).
	t.Run("UpperBound_TestnetSHandover", func(t *testing.T) {
		sHandover := protocol.TestnetSunsetPolicyParams().SunsetHandoverStakeNoets
		pOK := v11DefaultTestnetParams(t, keys[:2], []uint64{sHandover - protocol.MinValidatorStakeNoets, protocol.MinValidatorStakeNoets})
		_, rawOK := v11BuildTestGenesis(t, pOK)
		if _, err := VerifyGenesisFileV11(rawOK, pOK.policy, pOK.sunset); err != nil {
			t.Fatalf("exact S_handover must be accepted, got %v", err)
		}
		pOver := v11DefaultTestnetParams(t, keys[:2], []uint64{sHandover - protocol.MinValidatorStakeNoets + 1, protocol.MinValidatorStakeNoets})
		_, rawOver := v11BuildTestGenesis(t, pOver)
		if _, err := VerifyGenesisFileV11(rawOver, pOver.policy, pOver.sunset); !errors.Is(err, ledger.ErrBootstrapWeightBounds) {
			t.Fatalf("S_handover+1: got %v, want ErrBootstrapWeightBounds", err)
		}
	})

	// 6. Upper bound under valid custom policy with S_handover > MaxBootstrapVotingPower.
	t.Run("UpperBound_MaxBootstrapVotingPower", func(t *testing.T) {
		pol := protocol.DefaultEdgePolicy()
		sunset := protocol.MainnetSunsetPolicyParams()
		sunset.SunsetHandoverStakeNoets = 2 * protocol.MaxBootstrapVotingPower
		if err := protocol.ValidatePolicyV3(pol, sunset); err != nil {
			t.Fatalf("custom sunset policy must be valid: %v", err)
		}
		pOK := v11TestGenesisParams{
			network:         NetworkMainnet,
			networkID:       "noegesis-mainnet-1",
			externalAnchor:  v11TestStructuredAnchor,
			genesisTimeUnix: 1770000000,
			zeroPremine:     true,
			policy:          pol,
			sunset:          sunset,
			keys:            keys[:2],
			powers:          []uint64{protocol.MaxBootstrapVotingPower - protocol.MinValidatorStakeNoets, protocol.MinValidatorStakeNoets},
		}
		_, rawOK := v11BuildTestGenesis(t, pOK)
		if _, err := VerifyGenesisFileV11(rawOK, pol, sunset); err != nil {
			t.Fatalf("exact MaxBootstrapVotingPower must be accepted, got %v", err)
		}
		pOver := pOK
		pOver.powers = []uint64{protocol.MaxBootstrapVotingPower - protocol.MinValidatorStakeNoets + 1, protocol.MinValidatorStakeNoets}
		_, rawOver := v11BuildTestGenesis(t, pOver)
		if _, err := VerifyGenesisFileV11(rawOver, pol, sunset); !errors.Is(err, ledger.ErrBootstrapWeightBounds) {
			t.Fatalf("MaxBootstrapVotingPower+1: got %v, want ErrBootstrapWeightBounds", err)
		}
	})

	// 7. Signature wrong context, digest missing VotingPower, digest with wrong PolicyHash.
	t.Run("GentxSignatureDomainAndFields", func(t *testing.T) {
		polHash := protocol.PolicyHashV3(baseParams.policy, baseParams.sunset)
		kp0 := keys[0]
		pk0 := kp0.PublicKeyBytes()

		// Wrong signing context.
		dig := GentxDigestV11(baseParams.networkID, baseParams.externalAnchor, baseParams.genesisTimeUnix, polHash, kp0.Address, pk0, baseParams.powers[0])
		wrongCtxSig, err := kp0.SignDeterministic("noegesis/v1/sig/wrong-context", dig[:])
		if err != nil {
			t.Fatal(err)
		}
		sCtx := *baseSpec
		sCtx.GenesisCommittee = append([]GenesisValidatorTx(nil), baseSpec.GenesisCommittee...)
		sCtx.GenesisCommittee[0].GentxSigHex = hex.EncodeToString(wrongCtxSig)
		if _, err := VerifyGenesisFileV11(v11RecomputeDocHashAndEncode(t, &sCtx), baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisGentxSigInvalidV11) {
			t.Fatalf("wrong signing context: got %v, want ErrGenesisGentxSigInvalidV11", err)
		}

		// Digest omitting VotingPower.
		var tsBuf [8]byte
		tsBuf[0] = byte(uint64(baseParams.genesisTimeUnix) >> 56)
		tsBuf[1] = byte(uint64(baseParams.genesisTimeUnix) >> 48)
		tsBuf[2] = byte(uint64(baseParams.genesisTimeUnix) >> 40)
		tsBuf[3] = byte(uint64(baseParams.genesisTimeUnix) >> 32)
		tsBuf[4] = byte(uint64(baseParams.genesisTimeUnix) >> 24)
		tsBuf[5] = byte(uint64(baseParams.genesisTimeUnix) >> 16)
		tsBuf[6] = byte(uint64(baseParams.genesisTimeUnix) >> 8)
		tsBuf[7] = byte(uint64(baseParams.genesisTimeUnix))
		digNoVP := ncrypto.DomainHashFields(
			DomainGenesisGentxV11,
			[]byte(baseParams.networkID),
			[]byte(baseParams.externalAnchor),
			tsBuf[:],
			polHash[:],
			kp0.Address[:],
			pk0,
		)
		noVPSig, err := kp0.SignDeterministic(ContextGenesisGentxV11, digNoVP[:])
		if err != nil {
			t.Fatal(err)
		}
		sNoVP := *baseSpec
		sNoVP.GenesisCommittee = append([]GenesisValidatorTx(nil), baseSpec.GenesisCommittee...)
		sNoVP.GenesisCommittee[0].GentxSigHex = hex.EncodeToString(noVPSig)
		if _, err := VerifyGenesisFileV11(v11RecomputeDocHashAndEncode(t, &sNoVP), baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisGentxSigInvalidV11) {
			t.Fatalf("digest omitting VotingPower: got %v, want ErrGenesisGentxSigInvalidV11", err)
		}

		// Digest with another PolicyHash.
		otherPolHash := polHash
		otherPolHash[0] ^= 0xff
		otherPolSig, err := SignGentxV11(kp0, baseParams.networkID, baseParams.externalAnchor, baseParams.genesisTimeUnix, otherPolHash, baseParams.powers[0])
		if err != nil {
			t.Fatal(err)
		}
		sOtherPol := *baseSpec
		sOtherPol.GenesisCommittee = append([]GenesisValidatorTx(nil), baseSpec.GenesisCommittee...)
		sOtherPol.GenesisCommittee[0].GentxSigHex = hex.EncodeToString(otherPolSig)
		if _, err := VerifyGenesisFileV11(v11RecomputeDocHashAndEncode(t, &sOtherPol), baseParams.policy, baseParams.sunset); !errors.Is(err, ErrGenesisGentxSigInvalidV11) {
			t.Fatalf("digest with wrong PolicyHash: got %v, want ErrGenesisGentxSigInvalidV11", err)
		}
	})

	// 8. Bad signature on the LAST entry -> fail-closed (catches RV #8 & RV #9!).
	t.Run("BadSignatureOnLastEntryFailsClosed", func(t *testing.T) {
		s := *baseSpec
		s.GenesisCommittee = append([]GenesisValidatorTx(nil), baseSpec.GenesisCommittee...)
		last := len(s.GenesisCommittee) - 1
		s.GenesisCommittee[last].GentxSigHex = flipFirstHexByte(s.GenesisCommittee[last].GentxSigHex)
		raw := v11RecomputeDocHashAndEncode(t, &s)
		spec, err := VerifyGenesisFileV11(raw, baseParams.policy, baseParams.sunset)
		if !errors.Is(err, ErrGenesisGentxSigInvalidV11) || spec != nil {
			t.Fatalf("bad signature on last entry: specNonNil=%v err=%v, want nil & ErrGenesisGentxSigInvalidV11", spec != nil, err)
		}
	})
}

// TestV11_08_CommitteeBoundsAndOrderingBeforeSigVerify covers requirement (f):
//   - testnet/mainnet 0 validators -> ErrEmptyValidatorSet; devnet 0 -> accepted;
//   - 1, 64, 65, 256 validators accepted;
//   - 257 validators rejected with ErrCommitteeTooLarge on devnet, testnet, mainnet;
//   - 257 validators with ALL invalid signatures returns ErrCommitteeTooLarge
//     (proving committee count check executes BEFORE signature verification).
func TestV11_08_CommitteeBoundsAndOrderingBeforeSigVerify(t *testing.T) {
	pol := protocol.DefaultEdgePolicy()
	sunset := protocol.MainnetSunsetPolicyParams() // S_handover = 100,000 NOE (fits 256 * 100 NOE = 25,600 NOE)

	// 0 validators: testnet & mainnet reject with ErrEmptyValidatorSet; devnet accepts.
	for _, netMode := range []string{NetworkTestnet, NetworkMainnet} {
		p0 := v11TestGenesisParams{
			network:         netMode,
			networkID:       "noegesis-" + netMode + "-1",
			externalAnchor:  v11TestStructuredAnchor,
			genesisTimeUnix: 1770000000,
			zeroPremine:     true,
			policy:          pol,
			sunset:          sunset,
		}
		_, raw0 := v11BuildTestGenesis(t, p0)
		if _, err := VerifyGenesisFileV11(raw0, pol, sunset); !errors.Is(err, ledger.ErrEmptyValidatorSet) {
			t.Fatalf("%s 0 validators: got %v, want ledger.ErrEmptyValidatorSet", netMode, err)
		}
	}
	pDev0 := v11TestGenesisParams{
		network:         NetworkDevnet,
		networkID:       "noegesis-devnet-1",
		externalAnchor:  testSoloAnchorV11,
		genesisTimeUnix: 0,
		zeroPremine:     false,
		policy:          pol,
		sunset:          sunset,
	}
	_, rawDev0 := v11BuildTestGenesis(t, pDev0)
	if _, err := VerifyGenesisFileV11(rawDev0, pol, sunset); err != nil {
		t.Fatalf("devnet 0 validators must be accepted, got %v", err)
	}

	// Pre-generate 257 keys in parallel and sign once for fast 1/64/65/256/257 tests.
	allKeys := v11GenTestKeysParallel(t, "f-bounds", protocol.MaxActiveValidators+1)
	allPowers := make([]uint64, len(allKeys))
	for i := range allPowers {
		allPowers[i] = protocol.MinValidatorStakeNoets
	}

	for _, count := range []int{1, 64, 65, protocol.MaxActiveValidators} {
		t.Run(fmt.Sprintf("Accept_%d_Validators", count), func(t *testing.T) {
			p := v11TestGenesisParams{
				network:         NetworkMainnet,
				networkID:       "noegesis-mainnet-1",
				externalAnchor:  v11TestStructuredAnchor,
				genesisTimeUnix: 1770000000,
				zeroPremine:     true,
				policy:          pol,
				sunset:          sunset,
				keys:            allKeys[:count],
				powers:          allPowers[:count],
			}
			_, raw := v11BuildTestGenesis(t, p)
			if _, err := VerifyGenesisFileV11(raw, pol, sunset); err != nil {
				t.Fatalf("count=%d must be accepted, got %v", count, err)
			}
		})
	}

	// 257 validators with ALL INVALID SIGNATURES rejected with ErrCommitteeTooLarge
	// on devnet, testnet, AND mainnet (catches BOTH RV #10 and RV #16!).
	for _, netMode := range []string{NetworkDevnet, NetworkTestnet, NetworkMainnet} {
		t.Run("Reject_257_BadSigs_"+netMode, func(t *testing.T) {
			p257 := v11TestGenesisParams{
				network:         netMode,
				networkID:       "noegesis-" + netMode + "-1",
				externalAnchor:  v11TestStructuredAnchor,
				genesisTimeUnix: 1770000000,
				zeroPremine:     true,
				policy:          pol,
				sunset:          sunset,
				keys:            allKeys,
				powers:          allPowers,
				badAllSigs:      true,
			}
			_, raw257 := v11BuildTestGenesis(t, p257)
			if _, err := VerifyGenesisFileV11(raw257, pol, sunset); !errors.Is(err, ledger.ErrCommitteeTooLarge) {
				t.Fatalf("%s 257 validators (all bad sigs): got %v, want ledger.ErrCommitteeTooLarge", netMode, err)
			}
		})
	}
}

// TestV11_08_PolicyHashAndSunsetValidation covers requirement (g).
func TestV11_08_PolicyHashAndSunsetValidation(t *testing.T) {
	keys := v11GenTestKeysParallel(t, "g-pol", 2)
	params := v11DefaultTestnetParams(t, keys, []uint64{250 * protocol.NoetsPerNOE, 100 * protocol.NoetsPerNOE})
	spec, raw := v11BuildTestGenesis(t, params)

	// 1. Mutate 1 byte of policy_hash (and re-sign gentx under the mutated policy_hash
	//    so only policy_hash match check rejects it -> catches RV #14!).
	tampered := *spec
	tampered.PolicyHash = flipFirstHexByte(spec.PolicyHash)
	tamperedPolBytes, _ := hex.DecodeString(tampered.PolicyHash)
	var tamperedPolHash ncrypto.Hash
	copy(tamperedPolHash[:], tamperedPolBytes)
	tampered.GenesisCommittee = append([]GenesisValidatorTx(nil), spec.GenesisCommittee...)
	for i, kp := range keys {
		sig, err := SignGentxV11(kp, params.networkID, params.externalAnchor, params.genesisTimeUnix, tamperedPolHash, params.powers[i])
		if err != nil {
			t.Fatal(err)
		}
		tampered.GenesisCommittee[i].GentxSigHex = hex.EncodeToString(sig)
	}
	rawTamperedPol := v11RecomputeDocHashAndEncode(t, &tampered)
	if _, err := VerifyGenesisFileV11(rawTamperedPol, params.policy, params.sunset); !errors.Is(err, ErrGenesisFileMismatch) {
		t.Fatalf("tampered policy_hash: got %v, want ErrGenesisFileMismatch", err)
	}

	// 2. Invalid sunset parameters rejected with protocol.ErrInvalidPolicy.
	badSunset := params.sunset
	badSunset.SunsetMinValidators = protocol.MinSunsetValidators - 1
	if _, err := VerifyGenesisFileV11(raw, params.policy, badSunset); !errors.Is(err, protocol.ErrInvalidPolicy) {
		t.Fatalf("invalid sunset params: got %v, want protocol.ErrInvalidPolicy", err)
	}
}

// TestV11_08_DerivedHashesAndAllElevenDocFields covers requirement (h):
// mutating genesis_committee_hash or genesis_doc_hash is rejected; mutating any
// of the 11 GenesisDocV11 fields changes GenesisDocHashV11.
func TestV11_08_DerivedHashesAndAllElevenDocFields(t *testing.T) {
	keys := v11GenTestKeysParallel(t, "h-derived", 2)
	params := v11DefaultTestnetParams(t, keys, []uint64{250 * protocol.NoetsPerNOE, 100 * protocol.NoetsPerNOE})
	spec, _ := v11BuildTestGenesis(t, params)

	// Mutate 1 byte of genesis_committee_hash (with doc_hash updated so only
	// committee_hash verification catches it -> catches RV #15!).
	sComm := *spec
	sComm.GenesisCommitteeHash = flipFirstHexByte(spec.GenesisCommitteeHash)
	rawComm := v11RecomputeDocHashAndEncode(t, &sComm)
	if _, err := VerifyGenesisFileV11(rawComm, params.policy, params.sunset); !errors.Is(err, ErrGenesisDerivedMismatchV11) {
		t.Fatalf("tampered genesis_committee_hash: got %v, want ErrGenesisDerivedMismatchV11", err)
	}

	// Mutate 1 byte of genesis_doc_hash.
	sDoc := *spec
	sDoc.GenesisDocHash = flipFirstHexByte(spec.GenesisDocHash)
	rawDoc, err := CanonicalJSONV11(&sDoc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyGenesisFileV11(rawDoc, params.policy, params.sunset); !errors.Is(err, ErrGenesisDerivedMismatchV11) {
		t.Fatalf("tampered genesis_doc_hash: got %v, want ErrGenesisDerivedMismatchV11", err)
	}

	// Mutating EACH of the 11 GenesisDocV11 fields MUST change GenesisDocHashV11.
	baseDoc := spec.Doc()
	baseHash, err := GenesisDocHashV11(baseDoc)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []struct {
		name   string
		mutate func(*GenesisDocV11)
	}{
		{"1_spec_version", func(d *GenesisDocV11) { d.SpecVersion = "noegesis-genesis/v99" }},
		{"2_network", func(d *GenesisDocV11) { d.Network = NetworkMainnet }},
		{"3_network_id", func(d *GenesisDocV11) { d.NetworkID = "noegesis-testnet-2" }},
		{"4_external_anchor", func(d *GenesisDocV11) { d.ExternalAnchor += "!" }},
		{"5_genesis_time_unix", func(d *GenesisDocV11) { d.GenesisTimeUnix++ }},
		{"6_zero_premine", func(d *GenesisDocV11) { d.ZeroPremine = !d.ZeroPremine }},
		{"7_baseline_arch_hash", func(d *GenesisDocV11) { d.BaselineArchHash = flipFirstHexByte(d.BaselineArchHash) }},
		{"8_baseline_weight_root", func(d *GenesisDocV11) { d.BaselineWeightRoot = flipFirstHexByte(d.BaselineWeightRoot) }},
		{"9_policy_hash", func(d *GenesisDocV11) { d.PolicyHash = flipFirstHexByte(d.PolicyHash) }},
		{"10_genesis_committee", func(d *GenesisDocV11) {
			d.GenesisCommittee = append([]GenesisValidatorTx(nil), d.GenesisCommittee...)
			d.GenesisCommittee[0].VotingPower++
		}},
		{"11_genesis_committee_hash", func(d *GenesisDocV11) { d.GenesisCommitteeHash = flipFirstHexByte(d.GenesisCommitteeHash) }},
	}
	for _, m := range mutations {
		d := baseDoc
		m.mutate(&d)
		h, err := GenesisDocHashV11(d)
		if err != nil {
			t.Fatalf("%s: GenesisDocHashV11 error: %v", m.name, err)
		}
		if h == baseHash {
			t.Fatalf("mutating GenesisDocV11 field %s did not change GenesisDocHashV11", m.name)
		}
	}
}

// TestV11_08_SharedBootstrapWeightParityWithBondingV11 covers requirement (i):
// asserts that ledger.NewBondingStateV11 and node.VerifyGenesisFileV11 reach
// identical accept/reject conclusions and matching error sentinels across the
// exact same set of bootstrap weight boundary cases.
func TestV11_08_SharedBootstrapWeightParityWithBondingV11(t *testing.T) {
	keys := v11GenTestKeysParallel(t, "i-parity", 2)
	tSched := ledger.DefaultTestnetSchedule()
	tPol := protocol.DefaultEdgePolicy().WithPhaseDurations(tSched.ToPhaseDurations())
	tSunset := protocol.TestnetSunsetPolicyParams()

	mSched := ledger.DefaultMainnetSchedule()
	mPol := protocol.DefaultEdgePolicy().WithPhaseDurations(mSched.ToPhaseDurations())
	mSunsetCustom := protocol.MainnetSunsetPolicyParams()
	mSunsetCustom.SunsetHandoverStakeNoets = 2 * protocol.MaxBootstrapVotingPower

	cases := []struct {
		name    string
		network string
		sched   ledger.EpochSchedule
		pol     protocol.NichePolicy
		sunset  protocol.SunsetPolicyParams
		powers  []uint64
		wantErr error
	}{
		{"min_minus_1", NetworkTestnet, tSched, tPol, tSunset, []uint64{protocol.MinValidatorStakeNoets - 1}, ledger.ErrBootstrapWeightBounds},
		{"exact_min", NetworkTestnet, tSched, tPol, tSunset, []uint64{protocol.MinValidatorStakeNoets}, nil},
		{"exact_testnet_s_handover", NetworkTestnet, tSched, tPol, tSunset, []uint64{tSunset.SunsetHandoverStakeNoets - protocol.MinValidatorStakeNoets, protocol.MinValidatorStakeNoets}, nil},
		{"testnet_s_handover_plus_1", NetworkTestnet, tSched, tPol, tSunset, []uint64{tSunset.SunsetHandoverStakeNoets - protocol.MinValidatorStakeNoets + 1, protocol.MinValidatorStakeNoets}, ledger.ErrBootstrapWeightBounds},
		{"exact_max_bootstrap", NetworkMainnet, mSched, mPol, mSunsetCustom, []uint64{protocol.MaxBootstrapVotingPower - protocol.MinValidatorStakeNoets, protocol.MinValidatorStakeNoets}, nil},
		{"max_bootstrap_plus_1", NetworkMainnet, mSched, mPol, mSunsetCustom, []uint64{protocol.MaxBootstrapVotingPower - protocol.MinValidatorStakeNoets + 1, protocol.MinValidatorStakeNoets}, ledger.ErrBootstrapWeightBounds},
		{"uint64_sum_overflow", NetworkMainnet, mSched, mPol, mSunsetCustom, []uint64{1 << 63, 1 << 63}, ledger.ErrBootstrapWeightOverflow},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := keys[:len(tc.powers)]
			bootVals := make([]ledger.BootstrapGenesisValidatorV11, len(ks))
			for i, kp := range ks {
				bootVals[i] = ledger.BootstrapGenesisValidatorV11{
					Address:     kp.Address,
					PubKey:      kp.PublicKeyBytes(),
					VotingPower: tc.powers[i],
				}
			}
			_, errBond := ledger.NewBondingStateV11(tc.network, tc.sched, tc.pol, tc.sunset, bootVals, nil)

			p := v11TestGenesisParams{
				network:         tc.network,
				networkID:       "noegesis-" + tc.network + "-1",
				externalAnchor:  v11TestStructuredAnchor,
				genesisTimeUnix: 1770000000,
				zeroPremine:     true,
				policy:          tc.pol,
				sunset:          tc.sunset,
				keys:            ks,
				powers:          tc.powers,
			}
			_, raw := v11BuildTestGenesis(t, p)
			_, errGen := VerifyGenesisFileV11(raw, tc.pol, tc.sunset)

			if tc.wantErr == nil {
				if errBond != nil || errGen != nil {
					t.Fatalf("expected both accepted: bond=%v gen=%v", errBond, errGen)
				}
				return
			}
			if !errors.Is(errBond, tc.wantErr) {
				t.Fatalf("NewBondingStateV11: got %v, want %v", errBond, tc.wantErr)
			}
			if !errors.Is(errGen, tc.wantErr) {
				t.Fatalf("VerifyGenesisFileV11: got %v, want %v", errGen, tc.wantErr)
			}
		})
	}
}

// TestV11_08_ProductionGuardsAndLegacyCommitteeErrRemoved covers requirement (j):
//  1. Repo-wide AST guard verifying zero non-test production code references
//     any new Wire v11 item 08 symbol (node/genesis_v11.go exports,
//     protocol.MaxActiveValidators, ledger.ErrCommitteeTooLarge).
//  2. Repo-wide guard verifying the legacy committee-required error identifier
//     no longer exists in any Go source/test file or docs/PUBLIC-TESTNET.md (catches RV #17).
func TestV11_08_ProductionGuardsAndLegacyCommitteeErrRemoved(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	genesisV11Rel := filepath.Join("node", "genesis_v11.go")
	committeeV11Rel := filepath.Join("ledger", "committee_v11.go")
	policyV3Rel := filepath.Join("protocol", "policy_v3.go")
	bftRel := filepath.Join("ledger", "bft.go")
	allowedFiles := map[string]bool{
		filepath.Join("cmd", "noegesis-node", "operator_v11.go"):           true, // Item 22 cutover.
		filepath.Join("cmd", "noegesis-node-v11", "main.go"):               true, // Item 22, isolated operator rehearsal.
		filepath.Join("cmd", "noegesis-verify-proof", "cli_v11.go"):        true, // Item 21, isolated offline verification.
		filepath.Join("cmd", "noegesis-verify-proof", "provenance_v11.go"): true, // Item 21, isolated offline verification.
		genesisV11Rel: true,
		filepath.Join("ledger", "recovery_v12.go"):     true, // D7: isolated checkpoint bounds.
		filepath.Join("ledger", "availability_v12.go"): true, // D6: isolated committee bound.
		filepath.Join("ledger", "no_exam_v11.go"):      true, // T2: certificate committee bound.
		filepath.Join("p2p", "no_exam_v11.go"):         true, // T2: report pool bound.
		filepath.Join("node", "genesis_block_v11.go"):  true, // Item 15c.
		committeeV11Rel: true, // Wire v11 Plan item 10 (test-only until item 22) shares protocol.MaxActiveValidators
		policyV3Rel:     true,
		bftRel:          true,
	}

	fset := token.NewFileSet()
	blockFile := filepath.Join("node", "genesis_block_v11.go")
	declaredSymbols := map[string]string{
		"GenesisBlockV11":         blockFile,
		"AssembleGenesisBlockV11": blockFile,
		"buildGenesisBlockV11":    blockFile,
		"verifyGenesisV11":        genesisV11Rel,
		"verifiedGenesisV11":      genesisV11Rel,
		"MaxActiveValidators":     policyV3Rel,
		"ErrCommitteeTooLarge":    bftRel,
	}
	gf, err := parser.ParseFile(fset, filepath.Join(repoRoot, genesisV11Rel), nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", genesisV11Rel, err)
	}
	for _, decl := range gf.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name != nil && d.Name.IsExported() {
				declaredSymbols[d.Name.Name] = genesisV11Rel
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name != nil && s.Name.IsExported() {
						declaredSymbols[s.Name.Name] = genesisV11Rel
					}
				case *ast.ValueSpec:
					for _, name := range s.Names {
						if name != nil && name.IsExported() {
							declaredSymbols[name.Name] = genesisV11Rel
						}
					}
				}
			}
		}
	}
	if len(declaredSymbols) < 12 {
		t.Fatalf("expected >= 12 exported Wire v11 item 08 symbols, found %d: %v", len(declaredSymbols), declaredSymbols)
	}

	var refViolations []string
	var errCommReqHits []string
	// Build forbidden needle without writing the literal identifier in source comments/strings
	// so this test file itself doesn't self-trigger a plain text grep.
	forbiddenErrName := "ErrCommittee" + "Required"

	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, rerr := filepath.Rel(repoRoot, path)
		if rerr != nil {
			return rerr
		}
		src, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		// Check ALL Go files (including _test.go) for the removed legacy error identifier.
		if bytes.Contains(src, []byte(forbiddenErrName)) {
			errCommReqHits = append(errCommReqHits, rel)
		}
		// Check non-test Go files for premature references to item 08 v11 symbols.
		if strings.HasSuffix(d.Name(), "_test.go") || allowedFiles[rel] {
			return nil
		}
		pf, perr := parser.ParseFile(fset, path, src, 0)
		if perr != nil {
			return fmt.Errorf("parse %s: %w", rel, perr)
		}
		ast.Inspect(pf, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			// Item 16 prices both committees against the same cap as item 10.
			if rel == filepath.Join("p2p", "packing_v11.go") && id.Name == "MaxActiveValidators" {
				return true
			}
			if declFile, hit := declaredSymbols[id.Name]; hit {
				pos := fset.Position(id.Pos())
				refViolations = append(refViolations, fmt.Sprintf("%s:%d references %s (declared in %s)", rel, pos.Line, id.Name, declFile))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	pubDocPath := filepath.Join(repoRoot, "docs", "PUBLIC-TESTNET.md")
	pubDocRaw, err := os.ReadFile(pubDocPath)
	if err != nil {
		t.Fatalf("read docs/PUBLIC-TESTNET.md: %v", err)
	}
	if bytes.Contains(pubDocRaw, []byte(forbiddenErrName)) {
		errCommReqHits = append(errCommReqHits, filepath.Join("docs", "PUBLIC-TESTNET.md"))
	}

	if len(refViolations) > 0 {
		t.Fatalf("production code references Wire v11 item 08 symbols before item 22 cutover:\n%s", strings.Join(refViolations, "\n"))
	}
	if len(errCommReqHits) > 0 {
		t.Fatalf("legacy %s still present in:\n%s", forbiddenErrName, strings.Join(errCommReqHits, "\n"))
	}
}
