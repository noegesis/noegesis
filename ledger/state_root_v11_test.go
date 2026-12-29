package ledger

import (
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

func TestV11_15b_GenesisGolden(t *testing.T) {
	raw, err := os.ReadFile("../spec/testdata/spec003_v11_genesis_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		DocHash    string `json:"genesis_doc_hash"`
		PolicyHash string `json:"policy_hash"`
		Arch       string `json:"baseline_arch_hash"`
		Weights    string `json:"baseline_weight_root"`
		Root       string `json:"genesis_state_root"`
		Committee  []struct {
			Address string `json:"address"`
			Key     string `json:"pubkey_hex"`
			Power   uint64 `json:"voting_power,string"`
		} `json:"genesis_committee"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	hash := func(text string) ncrypto.Hash {
		t.Helper()
		data, err := hex.DecodeString(text)
		if err != nil || len(data) != 32 {
			t.Fatalf("invalid fixture hash %q", text)
		}
		return ncrypto.Hash(data)
	}
	var validators []BootstrapGenesisValidatorV11
	for _, member := range fixture.Committee {
		key, err := hex.DecodeString(member.Key)
		if err != nil {
			t.Fatal(err)
		}
		addr := ncrypto.AddressFromPublicKey(key)
		if addr.String() != member.Address {
			t.Fatalf("fixture address %s, got %s", member.Address, addr)
		}
		validators = append(validators, BootstrapGenesisValidatorV11{Address: addr, PubKey: key, VotingPower: member.Power})
	}
	policy, sunset := protocol.InterimDevnetDesktopPolicy(), protocol.TestnetSunsetPolicyParams()
	if got := protocol.PolicyHashV3(policy, sunset); got != hash(fixture.PolicyHash) {
		t.Fatalf("policy hash %s", got)
	}
	bonding, err := NewBondingStateV11("testnet", DefaultTestnetSchedule(), policy, sunset, validators, nil)
	if err != nil {
		t.Fatal(err)
	}
	committee, err := NewCommitteeStateV11(bonding)
	if err != nil {
		t.Fatal(err)
	}
	s := StateRootInputV11{
		GenesisDocHash: hash(fixture.DocHash), BaselineArchHash: hash(fixture.Arch),
		BaselineWeightRoot: hash(fixture.Weights), Bonding: bonding, Committee: committee,
	}
	const want = "e5fe778686a659e89df034dfe0d3bf1bbf3271fd703966294a0ae5e53e4a5428"
	if got := ComputeStateRootV11(s); got.Hex() != want || got != hash(fixture.Root) {
		t.Fatalf("genesis root %s, fixture %s", got, fixture.Root)
	}
}

func stateRootSampleV11(t *testing.T) StateRootInputV11 {
	t.Helper()
	a, b, c, d, e, f := v11LCFillAddr(1), v11LCFillAddr(2), v11LCFillAddr(3), v11LCFillAddr(4), v11LCFillAddr(5), v11LCFillAddr(6)
	ledger := protocol.NewLedger()
	ledger.CreditGenesis(a, 1000)
	ledger.Mint(c, 2000)
	ledger.CreditGenesis(d, 0)
	if err := ledger.LockBond(a, 300); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.SlashBond(a, 100, nil); err != nil {
		t.Fatal(err)
	}
	var nonces *ncrypto.Trie32[uint64]
	nonces = nonces.Set(f, 13).Set(a, 11).Set(b, 12)
	return StateRootInputV11{
		GenesisDocHash: v11LCFillHash(17), BaselineArchHash: v11LCFillHash(18), BaselineWeightRoot: v11LCFillHash(19),
		Nonces: nonces, FreeSlotBanUntilEpoch: map[ncrypto.Address]uint64{d: 34, b: 33},
		Bonding: &BondingStateV11{
			Ledger: ledger, Policy: protocol.InterimDevnetDesktopPolicy(), SunsetParams: protocol.TestnetSunsetPolicyParams(),
			InitialBootstrapWeight: 21000, TotalBootstrapBurned: 4000,
			BootstrapSunsetCompleted: true, BootstrapSunsetEpoch: 30, BootstrapDecayStep: 2,
			BootstrapInitialStakes:   map[ncrypto.Address]uint64{e: 9000, a: 5000, d: 7000},
			BootstrapValidatorStakes: map[ncrypto.Address]uint64{e: 8000, a: 4000},
			BootstrapUnbondingQueue:  []BootstrapUnbondingEntry{{e, 1000, 101}, {a, 4000, 105}},
			ValidatorStakes:          map[ncrypto.Address]uint64{c: 60, a: 50},
			UnbondingQueue:           []UnbondingEntry{{c, 10, 120}, {a, 20, 121}},
			SlashedEquivocations: map[string]bool{
				(EquivocationKey{d, 1}).canonicalKey():   true,
				(EquivocationKey{b, 257}).canonicalKey(): true,
				(EquivocationKey{b, 3}).canonicalKey():   true,
			},
			TombstonedValidators: map[ncrypto.Address]bool{d: true, b: true},
			ValidatorSigningInfo: map[ncrypto.Address]SigningInfoV11{
				c: {ObservedBlocks: 9, SignedCount: 3, WindowBitmap: []byte{0x15, 0}},
				a: {ObservedBlocks: 10, SignedCount: 4, WindowBitmap: []byte{0x85, 1}},
			},
		},
		Committee: &CommitteeStateV11{
			Validators: &ValidatorSet{Validators: []Validator{
				{Address: c, VotingPower: 60, ProposerPriority: 5},
				{Address: a, VotingPower: 4050, ProposerPriority: -7},
			}},
			NextValidators: &ValidatorSet{Validators: []Validator{
				{Address: e, VotingPower: 8000, ProposerPriority: -2},
				{Address: a, VotingPower: 4050, ProposerPriority: 3},
			}},
		},
	}
}

func TestV11_15b_NonGenesisGoldenAndOrdering(t *testing.T) {
	// Independently built with Python struct.pack(">I"/">Q") and hashlib
	// from §3.8.3. The 1568-byte preimage includes the domain and NUL.
	const want = "20c4f520a39e64c17fe420d97e32d101a61fb875ba0674b4425e72494e9b61c3"
	s := stateRootSampleV11(t)
	first := s.Committee.Validators.Validators[0].Address
	if got := ComputeStateRootV11(s); got.Hex() != want {
		t.Fatalf("post-block root %s, want %s", got, want)
	}
	if s.Committee.Validators.Validators[0].Address != first || !s.Bonding.Ledger.HasDirtyBuckets() {
		t.Fatal("hashing modified committee order or consumed dirty markers")
	}
	slices.Reverse(s.Committee.Validators.Validators)
	slices.Reverse(s.Committee.NextValidators.Validators)
	s.Bonding.BootstrapInitialStakes = map[ncrypto.Address]uint64{
		v11LCFillAddr(1): 5000, v11LCFillAddr(4): 7000, v11LCFillAddr(5): 9000,
	}
	s.Bonding.Ledger.ResetTouched()
	s.Committee.Tip = 100
	s.Committee.Validators.Validators[0].PubKey = []byte{1, 2}
	if got := ComputeStateRootV11(s); got.Hex() != want {
		t.Fatalf("insertion order or local metadata changed the root: %s", got)
	}
}

func TestV11_15b_SupplyWithIdenticalAccounts(t *testing.T) {
	// Each pair holds account bytes fixed. The first swaps the source of the
	// same balance. The second mints and burns an extra unit in one account.
	a := v11LCFillAddr(1)
	original, alternate := stateRootSampleV11(t), stateRootSampleV11(t)
	original.Bonding.Ledger.CreditGenesis(a, 1)
	alternate.Bonding.Ledger.Mint(a, 1)
	if ComputeStateRootV11(original) == ComputeStateRootV11(alternate) {
		t.Fatal("genesis credit and minted supply had the same root")
	}
	original = stateRootSampleV11(t)
	alternate = stateRootSampleV11(t)
	ledger := alternate.Bonding.Ledger
	ledger.Mint(a, 1)
	if err := ledger.LockBond(a, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ledger.SlashBond(a, 1, nil); err != nil {
		t.Fatal(err)
	}
	if ComputeStateRootV11(original) == ComputeStateRootV11(alternate) {
		t.Fatal("mint and burn history disappeared from the root")
	}
}

func TestV11_15b_AccountUnion(t *testing.T) {
	s := stateRootSampleV11(t)
	var nonces *ncrypto.Trie32[uint64]
	s.Nonces = nonces.Set(ncrypto.Address{}, 7).Set(v11LCFillAddr(1), 11).Set(v11LCFillAddr(255), 8)
	// The zero address is nonce-only, the first funded address has both
	// fields, the other two ledger entries have no nonce, and the last
	// record lies beyond every ledger entry.
	var addresses []ncrypto.Address
	s.writeAccounts(func(record []byte) {
		addresses = append(addresses, ncrypto.Address(record[:32]))
	})
	want := []ncrypto.Address{{}, v11LCFillAddr(1), v11LCFillAddr(3), v11LCFillAddr(4), v11LCFillAddr(255)}
	if !slices.Equal(addresses, want) || s.accountCount() != uint32(len(want)) {
		t.Fatalf("ordered union %v, count %d", addresses, s.accountCount())
	}
}

func TestV11_15b_EveryComponent(t *testing.T) {
	a, b, c := v11LCFillAddr(1), v11LCFillAddr(2), v11LCFillAddr(3)
	base := ComputeStateRootV11(stateRootSampleV11(t))
	tests := []struct {
		name   string
		change func(*StateRootInputV11)
	}{
		{"total genesis", func(s *StateRootInputV11) { s.Bonding.Ledger.CreditGenesis(a, 1) }},
		{"total minted", func(s *StateRootInputV11) { s.Bonding.Ledger.Mint(a, 1) }},
		{"total burned", func(s *StateRootInputV11) { s.Bonding.Ledger.SlashBond(a, 1, nil) }},
		{"genesis document", func(s *StateRootInputV11) { s.GenesisDocHash[31]++ }},
		{"policy", func(s *StateRootInputV11) { s.Bonding.Policy.WeightBps++ }},
		{"policy signing window", func(s *StateRootInputV11) { s.Bonding.SunsetParams.SignedBlocksWindow++ }},
		{"baseline architecture", func(s *StateRootInputV11) { s.BaselineArchHash[0]++ }},
		{"baseline weights", func(s *StateRootInputV11) { s.BaselineWeightRoot[0]++ }},
		{"account address", func(s *StateRootInputV11) { s.Nonces = s.Nonces.Set(v11LCFillAddr(7), 0) }},
		{"balance", func(s *StateRootInputV11) { s.Bonding.Ledger.Transfer(a, c, 1) }},
		{"locked bond", func(s *StateRootInputV11) { s.Bonding.Ledger.LockBond(a, 1) }},
		{"nonce", func(s *StateRootInputV11) { s.Nonces = s.Nonces.Set(a, 12) }},
		{"nonce only", func(s *StateRootInputV11) { s.Nonces = s.Nonces.Set(b, 13) }},
		{"initial bootstrap weight", func(s *StateRootInputV11) { s.Bonding.InitialBootstrapWeight++ }},
		{"bootstrap burned", func(s *StateRootInputV11) { s.Bonding.TotalBootstrapBurned++ }},
		{"sunset complete", func(s *StateRootInputV11) { s.Bonding.BootstrapSunsetCompleted = false }},
		{"sunset epoch", func(s *StateRootInputV11) { s.Bonding.BootstrapSunsetEpoch++ }},
		{"decay step", func(s *StateRootInputV11) { s.Bonding.BootstrapDecayStep++ }},
		{"initial stakes", func(s *StateRootInputV11) { s.Bonding.BootstrapInitialStakes[a]++ }},
		{"active bootstrap power", func(s *StateRootInputV11) { s.Bonding.BootstrapValidatorStakes[a]++ }},
		{"bootstrap queue address", func(s *StateRootInputV11) { s.Bonding.BootstrapUnbondingQueue[0].Validator = b }},
		{"bootstrap queue amount", func(s *StateRootInputV11) { s.Bonding.BootstrapUnbondingQueue[0].Amount++ }},
		{"bootstrap queue height", func(s *StateRootInputV11) { s.Bonding.BootstrapUnbondingQueue[0].UnlockHeight++ }},
		{"bootstrap FIFO", func(s *StateRootInputV11) { slices.Reverse(s.Bonding.BootstrapUnbondingQueue) }},
		{"native stake", func(s *StateRootInputV11) { s.Bonding.ValidatorStakes[a]++ }},
		{"native queue address", func(s *StateRootInputV11) { s.Bonding.UnbondingQueue[0].Validator = b }},
		{"native queue amount", func(s *StateRootInputV11) { s.Bonding.UnbondingQueue[0].Amount++ }},
		{"native queue height", func(s *StateRootInputV11) { s.Bonding.UnbondingQueue[0].UnlockHeight++ }},
		{"native FIFO", func(s *StateRootInputV11) { slices.Reverse(s.Bonding.UnbondingQueue) }},
		{"offender", func(s *StateRootInputV11) {
			s.Bonding.SlashedEquivocations[EquivocationKey{c, 3}.canonicalKey()] = true
		}},
		{"offense height", func(s *StateRootInputV11) {
			s.Bonding.SlashedEquivocations[EquivocationKey{b, 4}.canonicalKey()] = true
		}},
		{"tombstone", func(s *StateRootInputV11) { delete(s.Bonding.TombstonedValidators, b) }},
		{"window observed", func(s *StateRootInputV11) {
			info := s.Bonding.ValidatorSigningInfo[a]
			info.ObservedBlocks++
			s.Bonding.ValidatorSigningInfo[a] = info
		}},
		{"window signed", func(s *StateRootInputV11) {
			info := s.Bonding.ValidatorSigningInfo[a]
			info.SignedCount++
			s.Bonding.ValidatorSigningInfo[a] = info
		}},
		{"window bitmap", func(s *StateRootInputV11) { s.Bonding.ValidatorSigningInfo[a].WindowBitmap[1] ^= 1 }},
		{"window length", func(s *StateRootInputV11) {
			info := s.Bonding.ValidatorSigningInfo[a]
			info.WindowBitmap = info.WindowBitmap[:1]
			s.Bonding.ValidatorSigningInfo[a] = info
		}},
		{"free slot ban", func(s *StateRootInputV11) { s.FreeSlotBanUntilEpoch[b]++ }},
		{"active address", func(s *StateRootInputV11) { s.Committee.Validators.Validators[0].Address = b }},
		{"active power", func(s *StateRootInputV11) { s.Committee.Validators.Validators[0].VotingPower++ }},
		{"active priority", func(s *StateRootInputV11) { s.Committee.Validators.Validators[0].ProposerPriority++ }},
		{"next address", func(s *StateRootInputV11) { s.Committee.NextValidators.Validators[0].Address = b }},
		{"next power", func(s *StateRootInputV11) { s.Committee.NextValidators.Validators[0].VotingPower++ }},
		{"next priority", func(s *StateRootInputV11) { s.Committee.NextValidators.Validators[0].ProposerPriority++ }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := stateRootSampleV11(t)
			tc.change(&s)
			if got := ComputeStateRootV11(s); got == base {
				t.Fatalf("%s did not change root %s", tc.name, got)
			}
		})
	}
}

func TestV11_15b_ProductionCodeDoesNotReferenceStateRootV11(t *testing.T) {
	fset := token.NewFileSet()
	target := filepath.Join("..", "ledger", "state_root_v11.go")
	err := filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && slices.Contains([]string{".git", "vendor", "node_modules", "testdata"}, entry.Name()) {
			return filepath.SkipDir
		}
		if path == filepath.Join("..", "ledger", "execution_v11.go") ||
			path == filepath.Join("..", "ledger", "availability_v12.go") || // D6: isolated root extension.
			path == filepath.Join("..", "internal", "brainfetch", "recovery_v12.go") || // D7: isolated replay.
			path == filepath.Join("..", "ledger", "recovery_v12.go") || // D7: isolated checkpoint validation.
			path == filepath.Join("..", "p2p", "commit_v11.go") ||
			path == filepath.Join("..", "p2p", "sync_runtime_v11.go") ||
			path == target || path == filepath.Join("..", "node", "genesis_block_v11.go") || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if id, ok := node.(*ast.Ident); ok && (id.Name == "ComputeStateRootV11" || id.Name == "StateRootInputV11") {
				t.Errorf("%s uses %s before item 22", fset.Position(id.Pos()), id.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
