// Generator & verifier for SPEC-003 / SPEC-006 Wire v11 normative golden vectors
// and the canonical genesis.json golden file (uses Go standard library + in-repo
// packages crypto, miner, protocol; zero third-party dependencies).
//
// Usage (from repository root):
//
//	go run ./spec/testdata/gen_spec003_v11_vectors.go
//	go run ./spec/testdata/gen_spec003_v11_vectors.go -write-genesis spec/testdata/spec003_v11_genesis_golden.json
//	go run ./spec/testdata/gen_spec003_v11_vectors.go -verify-genesis spec/testdata/spec003_v11_genesis_golden.json
package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
)

func dh(domain string, parts ...[]byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func dhf(domain string, fields ...[]byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	for _, f := range fields {
		h.Write(be32(uint32(len(f))))
		h.Write(f)
	}
	return h.Sum(nil)
}

func be32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func be64(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }
func rep(b byte, n int) []byte {
	return bytes.Repeat([]byte{b}, n)
}
func lb(b []byte) []byte      { return append(be32(uint32(len(b))), b...) }
func cat(ps ...[]byte) []byte { return bytes.Join(ps, nil) }

func merkleLeaf(x []byte) []byte {
	return dh("noegesis/v0/merkle-leaf", x)
}

func merkleNode(left, right []byte) []byte {
	return dh("noegesis/v0/merkle-node", left, right)
}

func merkleRoot(leaves [][]byte) []byte {
	if len(leaves) == 0 {
		return dh("noegesis/v0/merkle-empty")
	}
	level := make([][]byte, len(leaves))
	for i, l := range leaves {
		level[i] = merkleLeaf(l)
	}
	for len(level) > 1 {
		next := make([][]byte, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next[i/2] = merkleNode(level[i], level[i+1])
			} else {
				next[i/2] = level[i]
			}
		}
		level = next
	}
	return level[0]
}

type evidenceV11Vectors struct {
	ev0Hash  []byte
	ev1Hash  []byte
	ev2Hash  []byte
	root0    []byte
	root1    []byte
	root2AB  []byte
	root2BA  []byte
	root3ABC []byte
	root3ACB []byte
}

func computeEvidenceV11Vectors() evidenceV11Vectors {
	ev0 := dhf("noegesis/v1/equivocation-evidence",
		rep(0x01, 32), // GenesisHash
		be64(10),      // Height
		be32(2),       // Round
		be32(2),       // RoundB
		[]byte{0x02},  // VoteType = VoteTypeCommit
		rep(0xaa, 32), // BlockHashA
		rep(0xbb, 32), // BlockHashB
		rep(0xcc, 4),  // OffenderPubKey
		rep(0xdd, 32), // VoteA.ValidatorAddr
		rep(0xee, 4),  // VoteA.Signature
		rep(0xdd, 32), // VoteB.ValidatorAddr
		rep(0xff, 4),  // VoteB.Signature
	)
	ev1 := dhf("noegesis/v1/equivocation-evidence",
		rep(0x01, 32), // GenesisHash
		be64(11),      // Height
		be32(1),       // Round
		be32(1),       // RoundB
		[]byte{0x01},  // VoteType = VoteTypePrevote
		rep(0x1a, 32), // BlockHashA
		rep(0x1b, 32), // BlockHashB
		rep(0x1c, 4),  // OffenderPubKey
		rep(0x1d, 32), // VoteA.ValidatorAddr
		rep(0x1e, 4),  // VoteA.Signature
		rep(0x1d, 32), // VoteB.ValidatorAddr
		rep(0x1f, 4),  // VoteB.Signature
	)
	ev2 := dhf("noegesis/v1/equivocation-evidence",
		rep(0x01, 32), // GenesisHash
		be64(12),      // Height
		be32(3),       // Round
		be32(3),       // RoundB
		[]byte{0x02},  // VoteType = VoteTypeCommit
		rep(0x2a, 32), // BlockHashA
		rep(0x2b, 32), // BlockHashB
		rep(0x2c, 4),  // OffenderPubKey
		rep(0x2d, 32), // VoteA.ValidatorAddr
		rep(0x2e, 4),  // VoteA.Signature
		rep(0x2d, 32), // VoteB.ValidatorAddr
		rep(0x2f, 4),  // VoteB.Signature
	)
	return evidenceV11Vectors{
		ev0Hash:  ev0,
		ev1Hash:  ev1,
		ev2Hash:  ev2,
		root0:    merkleRoot(nil),
		root1:    merkleRoot([][]byte{ev0}),
		root2AB:  merkleRoot([][]byte{ev0, ev1}),
		root2BA:  merkleRoot([][]byte{ev1, ev0}),
		root3ABC: merkleRoot([][]byte{ev0, ev1, ev2}),
		root3ACB: merkleRoot([][]byte{ev0, ev2, ev1}),
	}
}

// Canonical genesis.json schema (SPEC-003 §3.8.2, Wire v11, R5 & R10).
//
// Uniform uint64 string rule: ALL uint64 fields in canonical genesis.json
// (specifically voting_power) MUST be encoded as canonical base-10 decimal
// strings (`json:",string"`). Signed bounded int64 timestamps (genesis_time_unix,
// validated 0 <= v <= 2^53 - 1) are encoded as JSON integers. Duplicate fields
// already committed in policy_hash (such as epoch_duration_blocks and
// free_slots_per_epoch) are removed so policy_hash is the single source of truth.
// Non-ASCII UTF-8 characters are emitted verbatim. HTML characters '<', '>', '&'
// follow Go encoding/json canonical escaping (\u003c, \u003e, \u0026).
type genesisValidatorTx struct {
	Address     string `json:"address"`
	PubKeyHex   string `json:"pubkey_hex"`
	VotingPower uint64 `json:"voting_power,string"`
	GentxSigHex string `json:"gentx_sig_hex"`
}

// genesisDocV11 holds the exact pre-hash consensus parameter object whose
// canonical JSON bytes are committed into GenesisDocHash (SPEC-003 §3.8.2 R10).
type genesisDocV11 struct {
	SpecVersion          string               `json:"spec_version"`
	Network              string               `json:"network"`
	NetworkID            string               `json:"network_id"`
	ExternalAnchor       string               `json:"external_anchor"`
	GenesisTimeUnix      int64                `json:"genesis_time_unix"`
	ZeroPremine          bool                 `json:"zero_premine"`
	BaselineArchHash     string               `json:"baseline_arch_hash"`
	BaselineWeightRoot   string               `json:"baseline_weight_root"`
	PolicyHash           string               `json:"policy_hash"`
	GenesisCommittee     []genesisValidatorTx `json:"genesis_committee"`
	GenesisCommitteeHash string               `json:"genesis_committee_hash"`
}

type genesisFileSpecV11 struct {
	SpecVersion          string               `json:"spec_version"`
	Network              string               `json:"network"`
	NetworkID            string               `json:"network_id"`
	ExternalAnchor       string               `json:"external_anchor"`
	GenesisTimeUnix      int64                `json:"genesis_time_unix"`
	ZeroPremine          bool                 `json:"zero_premine"`
	BaselineArchHash     string               `json:"baseline_arch_hash"`
	BaselineWeightRoot   string               `json:"baseline_weight_root"`
	PolicyHash           string               `json:"policy_hash"`
	GenesisCommittee     []genesisValidatorTx `json:"genesis_committee"`
	GenesisCommitteeHash string               `json:"genesis_committee_hash"`
	GenesisDocHash       string               `json:"genesis_doc_hash"`
	GenesisStateRoot     string               `json:"genesis_state_root"`
	GenesisHash          string               `json:"genesis_hash"`
}

func (g genesisFileSpecV11) doc() genesisDocV11 {
	return genesisDocV11{
		SpecVersion:          g.SpecVersion,
		Network:              g.Network,
		NetworkID:            g.NetworkID,
		ExternalAnchor:       g.ExternalAnchor,
		GenesisTimeUnix:      g.GenesisTimeUnix,
		ZeroPremine:          g.ZeroPremine,
		BaselineArchHash:     g.BaselineArchHash,
		BaselineWeightRoot:   g.BaselineWeightRoot,
		PolicyHash:           g.PolicyHash,
		GenesisCommittee:     g.GenesisCommittee,
		GenesisCommitteeHash: g.GenesisCommitteeHash,
	}
}

const (
	goldenGenesisSpecVersion = "noegesis-genesis/v11"
	goldenNetwork            = "testnet"
	goldenNetworkID          = "noegesis-testnet-1"
	// Deliberately includes:
	//   - valid btc:<height>:<64-lowercase-hex> prefix (exact 64 hex chars),
	//   - '<', '>', '&', '"' to pin Go encoding/json HTML escaping (\u003c, \u003e, \u0026, \"),
	//   - non-ASCII UTF-8 ("— 创世") to pin verbatim non-ASCII UTF-8 emission (no \uXXXX escaping).
	goldenExternalAnchor  = `btc:880000:0000000000000000000123456789abcdef0123456789abcdef0123456789abcd | Genesis <v11> & "Fair" > Launch — 创世`
	goldenGenesisTime     = int64(1770000000)
	goldenVotingPower0    = uint64(10_000_000_000) // 100 NOE-equivalent bootstrap weight (MinValidatorStakeNoets)
	goldenVotingPower1    = uint64(25_000_000_000) // 250 NOE-equivalent bootstrap weight
	maxActiveValidators   = 256                    // SPEC-003 §3.8.2, all networks
	minValidatorStake     = uint64(10_000_000_000)
	maxBootstrapPower     = uint64(10_000_000_000_000)
	maxSignedBlocksWindow = uint64(100_000)
	maxSafeJSONInt        = int64(1<<53 - 1)
	gentxDomain           = "noegesis/v1/genesis-gentx"
	gentxContext          = "noegesis/v1/sig/genesis-gentx"
	valSetDomain          = "noegesis/v0/validator-set"
	blockHeaderDomain     = "noegesis/v0/block-header"
	genesisDocDomain      = "noegesis/v1/genesis-doc"
	stateRootV1Domain     = "noegesis/v1/state-root"
	policyDomain          = "noegesis/v1/niche-policy"
	lastCommitEmptyDomain = "noegesis/v1/last-commit-empty"
	lastCommitDomain      = "noegesis/v1/last-commit"
)

var (
	errCommitteeTooLarge = errors.New("ErrCommitteeTooLarge")
	networkIDRe          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$`)
	lowerHex64Re         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	lowerHexOnlyRe       = regexp.MustCompile(`^[0-9a-f]+$`)
)

func rejectForbiddenGenesisRunes(field, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s contains invalid UTF-8", field)
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.Is(unicode.Bidi_Control, r) {
			return fmt.Errorf("%s contains forbidden Unicode control/separator/bidi rune U+%04X", field, r)
		}
	}
	return nil
}

type sunsetPolicyParams struct {
	SunsetMinEpoch           uint64
	SunsetHandoverStakeNoets uint64
	SunsetMinValidators      uint32
	SunsetDecayEpochs        uint32
	SignedBlocksWindow       uint64
	MinSignedPerWindowBps    uint32
}

var (
	mainnetSunsetDefaults = sunsetPolicyParams{
		SunsetMinEpoch:           26,
		SunsetHandoverStakeNoets: 10_000_000_000_000, // 100,000 NOE
		SunsetMinValidators:      4,
		SunsetDecayEpochs:        13,
		SignedBlocksWindow:       1000,
		MinSignedPerWindowBps:    5000, // 50% (Cosmos x/slashing default; Round-14 B-1)
	}
	testnetSunsetDefaults = sunsetPolicyParams{
		SunsetMinEpoch:           26,
		SunsetHandoverStakeNoets: 100_000_000_000, // 1,000 NOE
		SunsetMinValidators:      4,
		SunsetDecayEpochs:        4,
		SignedBlocksWindow:       10,   // <= testnet EpochDuration (10 blocks); Round-15 Blocker 1
		MinSignedPerWindowBps:    5000, // 50% (Cosmos x/slashing default; Round-14 B-1)
	}
)

// computePolicyHashV3 implements SPEC-003 §3.8.1 PolicyHash v3 (Wire v11):
// exact v2 NichePolicy layout with be32(PolicyVersion=3) prefix plus the 6 R9
// bootstrap-sunset and Cosmos signed-blocks-window parameters appended after
// ExamParamSetHash.
func computePolicyHashV3(p protocol.NichePolicy, s sunsetPolicyParams) []byte {
	epochDur := p.PhaseDurations.CommitBlocks + p.PhaseDurations.FutureDelayBlocks + p.PhaseDurations.RevealBlocks + p.PhaseDurations.ChallengeBlocks
	if s.SignedBlocksWindow == 0 || s.SignedBlocksWindow > maxSignedBlocksWindow || s.SignedBlocksWindow > epochDur {
		panic(fmt.Sprintf("invalid SignedBlocksWindow %d (must be in [1, min(%d, EpochDuration=%d)])", s.SignedBlocksWindow, maxSignedBlocksWindow, epochDur))
	}
	var buf []byte
	buf = append(buf, be32(3)...) // PolicyVersion = 3
	buf = append(buf, be32(p.Tier.TierID)...)
	buf = append(buf, lb([]byte(p.Tier.Name))...)
	buf = append(buf, be64(p.Tier.MaxMemoryBytes)...)
	buf = append(buf, be64(p.Tier.MaxGasPerToken)...)
	buf = append(buf, be32(p.Tier.MaxProgramOps)...)
	buf = append(buf, be64(p.WeightBps)...)
	buf = append(buf, be64(p.AlphaDenom)...)
	buf = append(buf, be64(p.LambdaQ48)...)
	buf = append(buf, be64(uint64(p.RMinQ16))...)
	buf = append(buf, be64(uint64(p.RUnitQ16))...)
	buf = append(buf, be64(uint64(p.SignificanceBatchBytes))...)
	buf = append(buf, be64(uint64(p.SignificanceMinBatches))...)
	buf = append(buf, be64(uint64(p.SignificanceZ))...)
	buf = append(buf, be64(uint64(p.CanarySpamMarginMicroNats))...)
	buf = append(buf, be64(p.MinBondNoets)...)
	buf = append(buf, be64(p.ChallengeBondNoets)...)
	buf = append(buf, be64(p.NonRevealPenaltyBps)...)
	buf = append(buf, be64(p.SlashBurnBps)...)
	buf = append(buf, be64(uint64(p.MaxFreeEntrySlots))...)
	buf = append(buf, be64(p.FreeSlotFraudCooldownEpochs)...)
	buf = append(buf, be64(p.GenesisBootstrapThresholdNoets)...)
	buf = append(buf, p.PostGenesisFreeDifficultyStep)
	buf = append(buf, p.BootstrapDifficultyBits)
	buf = append(buf, be64(p.PhaseDurations.CommitBlocks)...)
	buf = append(buf, be64(p.PhaseDurations.FutureDelayBlocks)...)
	buf = append(buf, be64(p.PhaseDurations.RevealBlocks)...)
	buf = append(buf, be64(p.PhaseDurations.ChallengeBlocks)...)
	buf = append(buf, be64(uint64(p.PhaseDurations.MinCommitDurationSec))...)
	buf = append(buf, be64(uint64(p.PhaseDurations.MinExamDurationSec))...)
	buf = append(buf, be64(uint64(p.PhaseDurations.MinRevealDurationSec))...)
	buf = append(buf, be64(uint64(p.PhaseDurations.MinChallengeDurationSec))...)
	buf = append(buf, p.ExamParamSetHash[:]...)
	// R9 bootstrap sunset & Cosmos signed-blocks window parameters (+36 B):
	buf = append(buf, be64(s.SunsetMinEpoch)...)
	buf = append(buf, be64(s.SunsetHandoverStakeNoets)...)
	buf = append(buf, be32(s.SunsetMinValidators)...)
	buf = append(buf, be32(s.SunsetDecayEpochs)...)
	buf = append(buf, be64(s.SignedBlocksWindow)...)
	buf = append(buf, be32(s.MinSignedPerWindowBps)...)
	return dh(policyDomain, buf)
}

func computeGenesisDocHash(doc genesisDocV11) ([]byte, error) {
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	return dh(genesisDocDomain, raw), nil
}

type genesisValPower struct {
	addr  ncrypto.Address
	power uint64
}

// computeBlock0StateRootV1 implements the single unified Wire v11 StateRoot_v1
// rule (SPEC-003 §3.8.3) evaluated at Block #0 (empty accounts/queues/slashing/
// signing info, zero mint/burn/decay, initial bootstrap stakes = V_0, and
// ActiveValidators = NextValidators = V_0 with ProposerPriority = 0).
func computeBlock0StateRootV1(genesisDocHash, policyHash, archHash, weightRoot []byte, vals []genesisValPower) []byte {
	var totalBootstrap uint64
	for _, v := range vals {
		totalBootstrap += v.power
	}
	var buf []byte
	buf = append(buf, be64(0)...) // TotalGenesis = 0 (Zero Premine)
	buf = append(buf, be64(0)...) // TotalMinted = 0
	buf = append(buf, be64(0)...) // TotalBurned = 0
	buf = append(buf, genesisDocHash...)
	buf = append(buf, policyHash...)
	buf = append(buf, archHash...)
	buf = append(buf, weightRoot...)
	buf = append(buf, be32(0)...)              // len(Accounts) = 0
	buf = append(buf, be64(totalBootstrap)...) // InitialBootstrapWeight
	buf = append(buf, be64(0)...)              // TotalBootstrapBurned = 0
	buf = append(buf, 0x00)                    // BootstrapSunsetCompleted = false
	buf = append(buf, be64(0)...)              // BootstrapSunsetEpoch = 0
	buf = append(buf, be32(0)...)              // BootstrapDecayStep = 0
	// BootstrapInitialStakes (sorted ascending by raw 32-byte address):
	buf = append(buf, be32(uint32(len(vals)))...)
	for _, v := range vals {
		buf = append(buf, v.addr[:]...)
		buf = append(buf, be64(v.power)...)
	}
	// BootstrapValidatorStakes (sorted ascending by raw 32-byte address):
	buf = append(buf, be32(uint32(len(vals)))...)
	for _, v := range vals {
		buf = append(buf, v.addr[:]...)
		buf = append(buf, be64(v.power)...)
	}
	buf = append(buf, be32(0)...) // len(BootstrapUnbondingQueue) = 0
	buf = append(buf, be32(0)...) // len(ValidatorStakes) = 0
	buf = append(buf, be32(0)...) // len(UnbondingQueue) = 0
	buf = append(buf, be32(0)...) // len(SlashedEquivocations) = 0
	buf = append(buf, be32(0)...) // len(TombstonedValidators) = 0
	buf = append(buf, be32(0)...) // len(ValidatorSigningInfo) = 0
	buf = append(buf, be32(0)...) // len(FreeSlotBanUntilEpoch) = 0
	// ActiveValidators V_0 (ProposerPriority = 0):
	buf = append(buf, be32(uint32(len(vals)))...)
	for _, v := range vals {
		buf = append(buf, v.addr[:]...)
		buf = append(buf, be64(v.power)...)
		buf = append(buf, be64(0)...)
	}
	// NextValidators V_0 (ProposerPriority = 0):
	buf = append(buf, be32(uint32(len(vals)))...)
	for _, v := range vals {
		buf = append(buf, v.addr[:]...)
		buf = append(buf, be64(v.power)...)
		buf = append(buf, be64(0)...)
	}
	return dh(stateRootV1Domain, buf)
}

func computeGentxDigest(networkID, anchor string, genesisTime int64, policyHash, addr, pubKey []byte, votingPower uint64) []byte {
	return dhf(gentxDomain,
		[]byte(networkID),
		[]byte(anchor),
		be64(uint64(genesisTime)),
		policyHash,
		addr,
		pubKey,
		be64(votingPower),
	)
}

func computeHeader0Hash(genesisTime int64, stateRoot, valSetHash, archHash, weightRoot []byte) []byte {
	emptyMerkle := dh("noegesis/v0/merkle-empty")
	emptyLastCommit := dh(lastCommitEmptyDomain)
	mmrEmpty := dh("noegesis/v1/mmr-empty")
	header0 := cat(
		be64(0),                   // [  0..  8) Height = 0
		rep(0x00, 32),             // [  8.. 40) PrevHash = 0
		be64(0),                   // [ 40.. 48) Epoch = 0
		be64(uint64(genesisTime)), // [ 48.. 56) TimestampUnix = genesis_time_unix
		emptyMerkle,               // [ 56.. 88) TxRoot = DomainMerkleEmpty
		be32(0),                   // [ 88.. 92) TxCount = 0
		emptyMerkle,               // [ 92..124) EvidenceHash = DomainMerkleEmpty
		emptyLastCommit,           // [124..156) LastCommitHash = EmptyLastCommitHash (Round-14 B-1)
		stateRoot,                 // [156..188) StateRoot
		mmrEmpty,                  // [188..220) HistoryRoot = MMREmptyRoot
		valSetHash,                // [220..252) ValidatorsHash = V_0.Hash()
		valSetHash,                // [252..284) NextValidatorsHash = V_0.Hash()
		archHash,                  // [284..316) BaselineArchHash
		weightRoot,                // [316..348) BaselineWeightRoot
		rep(0x00, 32),             // [348..380) Proposer = zero
	)
	if len(header0) != 380 {
		panic(fmt.Sprintf("Header_0 encoded length = %d, want 380", len(header0)))
	}
	return dh(blockHeaderDomain, header0)
}

type builtGenesisInfo struct {
	spec       genesisFileSpecV11
	raw        []byte
	seeds      [][32]byte
	gentxDigs  [][]byte
	valSetHash []byte
	genHash    []byte
}

func buildCanonicalGenesisGolden() (*builtGenesisInfo, error) {
	return buildGenesisFixture(testnetSunsetDefaults, []uint64{goldenVotingPower0, goldenVotingPower1})
}

// buildGenesisFixture also builds signed negative test inputs. Only the
// canonical two-validator fixture is exported by the generator.
func buildGenesisFixture(sunset sunsetPolicyParams, powers []uint64) (*builtGenesisInfo, error) {
	policyHash := computePolicyHashV3(protocol.InterimDevnetDesktopPolicy(), sunset)

	baseline := miner.NewByteUniformBrain()
	archHash := baseline.ArchHash()
	weightRoot := baseline.WeightRoot()

	type valRec struct {
		seed        [32]byte
		addrRaw     ncrypto.Address
		pubKey      []byte
		votingPower uint64
		gentxDigest []byte
		sig         []byte
	}
	vals := make([]valRec, 0, len(powers))
	for i, power := range powers {
		label := fmt.Sprintf("noegesis/v11/spec-golden-validator-%d", i)
		seed := sha256.Sum256([]byte(label))
		kp, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			return nil, fmt.Errorf("derive ML-DSA-65 key %s: %w", label, err)
		}
		pk := kp.PublicKeyBytes()
		if len(pk) != mldsa.MLDSA65PublicKeySize {
			return nil, fmt.Errorf("unexpected pubkey len %d", len(pk))
		}
		dig := computeGentxDigest(goldenNetworkID, goldenExternalAnchor, goldenGenesisTime, policyHash, kp.Address[:], pk, power)
		sig, err := kp.SignDeterministic(gentxContext, dig)
		if err != nil {
			return nil, fmt.Errorf("sign gentx %s: %w", label, err)
		}
		if err := ncrypto.Verify(pk, gentxContext, dig, sig); err != nil {
			return nil, fmt.Errorf("self-verify gentx %s: %w", label, err)
		}
		vals = append(vals, valRec{
			seed:        seed,
			addrRaw:     kp.Address,
			pubKey:      pk,
			votingPower: power,
			gentxDigest: dig,
			sig:         sig,
		})
	}
	// Strictly ascending by raw 32-byte address (SPEC-003 §3.8.2).
	sort.Slice(vals, func(i, j int) bool {
		return bytes.Compare(vals[i].addrRaw[:], vals[j].addrRaw[:]) < 0
	})

	var totalPower uint64
	var vsPreimage []byte
	committee := make([]genesisValidatorTx, 0, len(vals))
	valPowers := make([]genesisValPower, 0, len(vals))
	seeds := make([][32]byte, 0, len(vals))
	gentxDigs := make([][]byte, 0, len(vals))
	for _, v := range vals {
		totalPower += v.votingPower
		vsPreimage = append(vsPreimage, v.addrRaw[:]...)
		vsPreimage = append(vsPreimage, be32(uint32(len(v.pubKey)))...)
		vsPreimage = append(vsPreimage, v.pubKey...)
		vsPreimage = append(vsPreimage, be64(v.votingPower)...)
		committee = append(committee, genesisValidatorTx{
			Address:     v.addrRaw.String(),
			PubKeyHex:   hex.EncodeToString(v.pubKey),
			VotingPower: v.votingPower,
			GentxSigHex: hex.EncodeToString(v.sig),
		})
		valPowers = append(valPowers, genesisValPower{addr: v.addrRaw, power: v.votingPower})
		seeds = append(seeds, v.seed)
		gentxDigs = append(gentxDigs, v.gentxDigest)
	}
	if totalPower > maxBootstrapPower {
		return nil, fmt.Errorf("total bootstrap power %d > MaxBootstrapVotingPower %d", totalPower, maxBootstrapPower)
	}

	valSetHash := dh(valSetDomain, vsPreimage)
	spec := genesisFileSpecV11{
		SpecVersion:          goldenGenesisSpecVersion,
		Network:              goldenNetwork,
		NetworkID:            goldenNetworkID,
		ExternalAnchor:       goldenExternalAnchor,
		GenesisTimeUnix:      goldenGenesisTime,
		ZeroPremine:          true,
		BaselineArchHash:     archHash.Hex(),
		BaselineWeightRoot:   weightRoot.Hex(),
		PolicyHash:           hex.EncodeToString(policyHash),
		GenesisCommittee:     committee,
		GenesisCommitteeHash: hex.EncodeToString(valSetHash),
	}
	docHash, err := computeGenesisDocHash(spec.doc())
	if err != nil {
		return nil, err
	}
	genesisStateRoot := computeBlock0StateRootV1(docHash, policyHash, archHash[:], weightRoot[:], valPowers)
	genHash := computeHeader0Hash(goldenGenesisTime, genesisStateRoot, valSetHash, archHash[:], weightRoot[:])
	spec.GenesisDocHash = hex.EncodeToString(docHash)
	spec.GenesisStateRoot = hex.EncodeToString(genesisStateRoot)
	spec.GenesisHash = hex.EncodeToString(genHash)

	raw, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	return &builtGenesisInfo{
		spec:       spec,
		raw:        raw,
		seeds:      seeds,
		gentxDigs:  gentxDigs,
		valSetHash: valSetHash,
		genHash:    genHash,
	}, nil
}

func verifyGenesisGoldenFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return verifyGenesisGolden(raw, testnetSunsetDefaults)
}

func verifyGenesisGolden(raw []byte, sunset sunsetPolicyParams) error {
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return fmt.Errorf("genesis golden has leading UTF-8 BOM")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var g genesisFileSpecV11
	if err := dec.Decode(&g); err != nil {
		return fmt.Errorf("decode genesis golden: %w", err)
	}
	if dec.More() {
		return fmt.Errorf("trailing tokens in genesis golden")
	}
	reenc, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	reenc = append(reenc, '\n')
	if !bytes.Equal(raw, reenc) {
		return fmt.Errorf("genesis golden is not byte-exact canonical JSON")
	}
	if g.SpecVersion != goldenGenesisSpecVersion {
		return fmt.Errorf("unexpected spec_version %q (want %q)", g.SpecVersion, goldenGenesisSpecVersion)
	}
	switch g.Network {
	case "mainnet", "testnet":
		if !g.ZeroPremine {
			return fmt.Errorf("public network %q must have zero_premine=true", g.Network)
		}
		if g.GenesisTimeUnix <= 0 || g.GenesisTimeUnix > maxSafeJSONInt {
			return fmt.Errorf("genesis_time_unix %d out of (0, 2^53-1]", g.GenesisTimeUnix)
		}
	case "devnet":
		if g.GenesisTimeUnix < 0 || g.GenesisTimeUnix > maxSafeJSONInt {
			return fmt.Errorf("genesis_time_unix %d out of [0, 2^53-1]", g.GenesisTimeUnix)
		}
	default:
		return fmt.Errorf("invalid network %q", g.Network)
	}
	if !networkIDRe.MatchString(g.NetworkID) {
		return fmt.Errorf("invalid network_id %q (must match Cosmos chain-id regex %s)", g.NetworkID, networkIDRe.String())
	}
	for field, val := range map[string]string{
		"spec_version":    g.SpecVersion,
		"network":         g.Network,
		"network_id":      g.NetworkID,
		"external_anchor": g.ExternalAnchor,
	} {
		if err := rejectForbiddenGenesisRunes(field, val); err != nil {
			return err
		}
	}
	if !bytes.Contains(raw, []byte("— 创世")) {
		return fmt.Errorf("genesis golden failed verbatim non-ASCII UTF-8 check")
	}
	if !bytes.Contains(raw, []byte(`\u003cv11\u003e \u0026 \"Fair\" \u003e`)) {
		return fmt.Errorf("genesis golden failed canonical HTML escaping check")
	}
	btc, headline, ok := strings.Cut(g.ExternalAnchor, " | ")
	if !ok || headline == "" || !regexp.MustCompile(`^btc:[1-9][0-9]*:[0-9a-f]{64}$`).MatchString(btc) {
		return fmt.Errorf("invalid external_anchor: %q", g.ExternalAnchor)
	}
	for field, h := range map[string]string{
		"policy_hash":            g.PolicyHash,
		"baseline_arch_hash":     g.BaselineArchHash,
		"baseline_weight_root":   g.BaselineWeightRoot,
		"genesis_committee_hash": g.GenesisCommitteeHash,
		"genesis_doc_hash":       g.GenesisDocHash,
		"genesis_state_root":     g.GenesisStateRoot,
		"genesis_hash":           g.GenesisHash,
	} {
		if !lowerHex64Re.MatchString(h) {
			return fmt.Errorf("field %s must be strict 64-char lowercase hex, got %q", field, h)
		}
	}
	expectedLocalPol := computePolicyHashV3(protocol.InterimDevnetDesktopPolicy(), sunset)
	if g.PolicyHash != hex.EncodeToString(expectedLocalPol) {
		return fmt.Errorf("local NichePolicy.PolicyHash() %x != genesis.policy_hash %s", expectedLocalPol, g.PolicyHash)
	}
	polHash, err := hex.DecodeString(g.PolicyHash)
	if err != nil || len(polHash) != 32 {
		return fmt.Errorf("invalid policy_hash")
	}
	archHash, err := hex.DecodeString(g.BaselineArchHash)
	if err != nil || len(archHash) != 32 {
		return fmt.Errorf("invalid baseline_arch_hash")
	}
	weightRoot, err := hex.DecodeString(g.BaselineWeightRoot)
	if err != nil || len(weightRoot) != 32 {
		return fmt.Errorf("invalid baseline_weight_root")
	}
	docHashField, err := hex.DecodeString(g.GenesisDocHash)
	if err != nil || len(docHashField) != 32 {
		return fmt.Errorf("invalid genesis_doc_hash")
	}
	stateRoot, err := hex.DecodeString(g.GenesisStateRoot)
	if err != nil || len(stateRoot) != 32 {
		return fmt.Errorf("invalid genesis_state_root")
	}
	if len(g.GenesisCommittee) == 0 {
		return fmt.Errorf("empty genesis_committee")
	}
	if len(g.GenesisCommittee) > maxActiveValidators {
		return fmt.Errorf("%w: got %d validators, maximum %d", errCommitteeTooLarge, len(g.GenesisCommittee), maxActiveValidators)
	}

	var prevAddr ncrypto.Address
	var vsPreimage []byte
	var totalPower uint64
	valPowers := make([]genesisValPower, 0, len(g.GenesisCommittee))
	for i, v := range g.GenesisCommittee {
		if err := rejectForbiddenGenesisRunes(fmt.Sprintf("genesis_committee[%d].address", i), v.Address); err != nil {
			return err
		}
		addr, err := ncrypto.ParseAddress(v.Address)
		if err != nil {
			return fmt.Errorf("validator %d invalid address: %w", i, err)
		}
		if i > 0 && bytes.Compare(prevAddr[:], addr[:]) >= 0 {
			return fmt.Errorf("validator %d address not strictly ascending", i)
		}
		prevAddr = addr
		if v.VotingPower < minValidatorStake {
			return fmt.Errorf("validator %d voting_power %d < MinValidatorStakeNoets %d", i, v.VotingPower, minValidatorStake)
		}
		if !lowerHexOnlyRe.MatchString(v.PubKeyHex) {
			return fmt.Errorf("validator %d pubkey_hex must be strict lowercase hex", i)
		}
		pk, err := hex.DecodeString(v.PubKeyHex)
		if err != nil || len(pk) != ncrypto.PublicKeySize {
			return fmt.Errorf("validator %d invalid pubkey length %d", i, len(pk))
		}
		if gotAddr := ncrypto.AddressFromPublicKey(pk); gotAddr != addr {
			return fmt.Errorf("validator %d address %s != AddressFromPublicKey %s", i, addr, gotAddr)
		}
		if !lowerHexOnlyRe.MatchString(v.GentxSigHex) {
			return fmt.Errorf("validator %d gentx_sig_hex must be strict lowercase hex", i)
		}
		sig, err := hex.DecodeString(v.GentxSigHex)
		if err != nil || len(sig) != ncrypto.SignatureSize {
			return fmt.Errorf("validator %d invalid gentx sig length %d", i, len(sig))
		}
		dig := computeGentxDigest(g.NetworkID, g.ExternalAnchor, g.GenesisTimeUnix, polHash, addr[:], pk, v.VotingPower)
		if err := ncrypto.Verify(pk, gentxContext, dig, sig); err != nil {
			return fmt.Errorf("validator %d gentx signature invalid: %w", i, err)
		}
		totalPower += v.VotingPower
		vsPreimage = append(vsPreimage, addr[:]...)
		vsPreimage = append(vsPreimage, be32(uint32(len(pk)))...)
		vsPreimage = append(vsPreimage, pk...)
		vsPreimage = append(vsPreimage, be64(v.VotingPower)...)
		valPowers = append(valPowers, genesisValPower{addr: addr, power: v.VotingPower})
	}
	if totalPower > maxBootstrapPower {
		return fmt.Errorf("total bootstrap power %d exceeds MaxBootstrapVotingPower %d", totalPower, maxBootstrapPower)
	}
	if totalPower > sunset.SunsetHandoverStakeNoets {
		return fmt.Errorf("total bootstrap power %d exceeds S_handover %d", totalPower, sunset.SunsetHandoverStakeNoets)
	}
	wantVS := dh(valSetDomain, vsPreimage)
	if hex.EncodeToString(wantVS) != g.GenesisCommitteeHash {
		return fmt.Errorf("genesis_committee_hash mismatch: got %s want %x", g.GenesisCommitteeHash, wantVS)
	}
	wantDocHash, err := computeGenesisDocHash(g.doc())
	if err != nil {
		return fmt.Errorf("compute genesis_doc_hash: %w", err)
	}
	if !bytes.Equal(wantDocHash, docHashField) {
		return fmt.Errorf("genesis_doc_hash mismatch: got %s want %x", g.GenesisDocHash, wantDocHash)
	}
	wantState := computeBlock0StateRootV1(wantDocHash, polHash, archHash, weightRoot, valPowers)
	if !bytes.Equal(wantState, stateRoot) {
		return fmt.Errorf("genesis_state_root mismatch: got %s want %x", g.GenesisStateRoot, wantState)
	}
	wantGen := computeHeader0Hash(g.GenesisTimeUnix, wantState, wantVS, archHash, weightRoot)
	if hex.EncodeToString(wantGen) != g.GenesisHash {
		return fmt.Errorf("genesis_hash mismatch: got %s want %x", g.GenesisHash, wantGen)
	}
	return nil
}

type wtxidVectorSet struct {
	cleanBytes           []byte
	cleanHash            []byte
	smuggledBytes        []byte
	smuggledHash         []byte
	bootstrapCommitBytes []byte
	bootstrapCommitHash  []byte
	revealBytes          []byte
	revealHash           []byte
	revealStateRegsBytes []byte
	revealStateRegsHash  []byte
	noeFoo               []byte
	noeBOMFoo            []byte
}

// computeWTxIDVectors independently constructs the SPEC-003 §4.5.8 item 1
// canonical transaction byte encodings and WTxID digests directly from the
// specification wire layout (without calling ledger.CanonicalTxBytes).
func computeWTxIDVectors() wtxidVectorSet {
	// 1. WTxID v1 — TxTransfer clean vs smuggled
	txTransferBytes := func(chEpoch uint64) []byte {
		return cat(
			[]byte{0x01},     // Type = TxTransfer
			rep(0x11, 32),    // Sender
			lb(rep(0x22, 4)), // SenderPubKey
			be64(7),          // Nonce
			be64(1000),       // Fee
			lb(rep(0x33, 4)), // Signature
			rep(0x44, 32),    // To
			be64(500000),     // Amount
			[]byte{0x00},     // Commitment == nil
			[]byte{0x00},     // GenesisTicket == nil
			[]byte{0x00},     // Reveal == nil
			be64(chEpoch),    // ChallengeEpoch
			be32(0),          // ChallengeTier
		)
	}
	cleanBytes := txTransferBytes(0)
	smuggledBytes := txTransferBytes(99)

	// 1b. Witnessed WTxID v1 — TxBootstrapCommit (non-nil Commitment + non-nil GenesisTicket)
	optCommit := cat(
		[]byte{0x01},     // Commitment != nil
		rep(0x11, 32),    // MinerAddr
		lb(rep(0x22, 4)), // MinerPubKey
		be32(0),          // Tier = 0 (Edge)
		be64(1),          // Epoch = 1
		be64(0),          // Bond = 0 (free slot)
		rep(0x55, 32),    // Commitment
		lb(rep(0x66, 4)), // Signature
	)
	optTicket := cat(
		[]byte{0x01},  // GenesisTicket != nil
		rep(0x11, 32), // MinerAddr
		be64(1),       // Epoch = 1
		be32(0),       // Tier = 0
		rep(0x55, 32), // CommitHash
		be64(42),      // PowNonce = 42
	)
	txBootstrapCommit := cat(
		[]byte{0x05},     // Type = TxBootstrapCommit
		rep(0x11, 32),    // Sender
		lb(rep(0x22, 4)), // SenderPubKey
		be64(8),          // Nonce
		be64(0),          // Fee
		lb(rep(0x33, 4)), // Signature
		rep(0x00, 32),    // To (zero)
		be64(0),          // Amount (zero)
		optCommit,        // Commitment != nil
		optTicket,        // GenesisTicket != nil
		[]byte{0x00},     // Reveal == nil
		be64(0),          // ChallengeEpoch
		be32(0),          // ChallengeTier
	)

	// Minimal valid .noe v2 brain bytes (also used in BOM vector below)
	makeProg := func(stateRegs []uint16) []byte {
		sr := make([]byte, 0, len(stateRegs)*2)
		for _, r := range stateRegs {
			sr = binary.BigEndian.AppendUint16(sr, r)
		}
		return cat(be32(4), be32(1), be32(4), be32(uint32(len(stateRegs))), sr, []byte{0, 0}, be32(1),
			[]byte{0x03}, []byte{0, 0}, []byte{0, 0}, []byte{0, 0}, []byte{0, 0}, rep(0, 4), rep(0, 4), []byte{0})
	}
	noe := func(name []byte, stateRegs []uint16) []byte {
		prog := makeProg(stateRegs)
		return cat([]byte("NOEBRAIN"), be32(2), lb(name), lb(prog), be32(1), be32(1), be32(4), []byte{1}, be32(4), rep(0, 16))
	}
	acc := noe([]byte("foo"), nil)
	rej := noe([]byte("\xEF\xBB\xBFfoo"), nil)
	accStateRegs := noe([]byte("foo"), []uint16{0})

	buildRevealTx := func(brainNOE []byte) []byte {
		optReveal := cat(
			[]byte{0x01},        // Reveal != nil
			rep(0x11, 32),       // MinerAddr
			lb(rep(0x22, 4)),    // MinerPubKey
			be32(0),             // Tier = 0
			be64(1),             // Epoch = 1
			rep(0x77, 32),       // Nonce [32]byte (crypto.NonceSize = 32)
			be64(uint64(12345)), // ClaimedCanaryLoss = 12345
			be64(uint64(67890)), // ClaimedFullLoss = 67890
			rep(0x88, 32),       // ClaimedTraceRoot
			be32(2),             // len(ClaimedSteps) = 2
			rep(0x91, 32),       // ClaimedSteps[0]
			rep(0x92, 32),       // ClaimedSteps[1]
			lb(rep(0x99, 4)),    // Reveal.Signature
			[]byte{0x01},        // Brain != nil
			lb(brainNOE),        // lenBytes(CanonicalNOEv2Bytes("foo"))
		)
		return cat(
			[]byte{0x03},     // Type = TxReveal
			rep(0x11, 32),    // Sender
			lb(rep(0x22, 4)), // SenderPubKey
			be64(9),          // Nonce
			be64(1000),       // Fee
			lb(rep(0x33, 4)), // Signature
			rep(0x00, 32),    // To (zero)
			be64(0),          // Amount (zero)
			[]byte{0x00},     // Commitment == nil
			[]byte{0x00},     // GenesisTicket == nil
			optReveal,        // Reveal != nil (with Brain != nil)
			be64(0),          // ChallengeEpoch
			be32(0),          // ChallengeTier
		)
	}
	txReveal := buildRevealTx(acc)
	txRevealStateRegs := buildRevealTx(accStateRegs)

	return wtxidVectorSet{
		cleanBytes:           cleanBytes,
		cleanHash:            dh("noegesis/v1/wtxid", cleanBytes),
		smuggledBytes:        smuggledBytes,
		smuggledHash:         dh("noegesis/v1/wtxid", smuggledBytes),
		bootstrapCommitBytes: txBootstrapCommit,
		bootstrapCommitHash:  dh("noegesis/v1/wtxid", txBootstrapCommit),
		revealBytes:          txReveal,
		revealHash:           dh("noegesis/v1/wtxid", txReveal),
		revealStateRegsBytes: txRevealStateRegs,
		revealStateRegsHash:  dh("noegesis/v1/wtxid", txRevealStateRegs),
		noeFoo:               acc,
		noeBOMFoo:            rej,
	}
}

type lastCommitV11VectorSet struct {
	emptyHash  []byte
	sampleHash []byte
}

func computeLastCommitV11Vectors() lastCommitV11VectorSet {
	emptyLastCommit := dh(lastCommitEmptyDomain)
	sampleLastCommit := dh(lastCommitDomain, cat(
		be64(1),          // Height = 1
		be32(0),          // Round = 0
		rep(0xab, 32),    // BlockHash = 0xab*32
		be32(2),          // len(Votes) = 2 (strictly ascending by ValidatorAddr)
		rep(0x11, 32),    // Votes[0].ValidatorAddr
		lb(rep(0x21, 4)), // Votes[0].Signature
		rep(0x22, 32),    // Votes[1].ValidatorAddr
		lb(rep(0x22, 4)), // Votes[1].Signature
	))
	return lastCommitV11VectorSet{
		emptyHash:  emptyLastCommit,
		sampleHash: sampleLastCommit,
	}
}

func main() {
	writeGenesis := flag.String("write-genesis", "", "optional output path for canonical genesis.json encoding golden fixture")
	verifyGenesis := flag.String("verify-genesis", "", "optional path to verify canonical genesis.json golden fixture")
	flag.Parse()

	if *verifyGenesis != "" {
		if err := verifyGenesisGoldenFile(*verifyGenesis); err != nil {
			fmt.Fprintf(os.Stderr, "VERIFY FAILED: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("VERIFY OK: %s passed the Wire v11 genesis fixture checks\n", *verifyGenesis)
		return
	}

	// 1. WTxID v1 — TxTransfer clean vs smuggled + witnessed TxBootstrapCommit & TxReveal (SPEC-003 §4.5.8 item 1)
	wtxVecs := computeWTxIDVectors()
	fmt.Printf("WTxID_v1_clean            = %x (%d B)\n", wtxVecs.cleanHash, len(wtxVecs.cleanBytes))
	fmt.Printf("WTxID_v1_smuggled         = %x (%d B)\n", wtxVecs.smuggledHash, len(wtxVecs.smuggledBytes))
	fmt.Printf("WTxID_v1_bootstrap_commit = %x (%d B)\n", wtxVecs.bootstrapCommitHash, len(wtxVecs.bootstrapCommitBytes))
	fmt.Printf("WTxID_v1_reveal_witnessed = %x (%d B)\n", wtxVecs.revealHash, len(wtxVecs.revealBytes))
	fmt.Printf("WTxID_v1_reveal_stateregs = %x (%d B)\n", wtxVecs.revealStateRegsHash, len(wtxVecs.revealStateRegsBytes))
	acc := wtxVecs.noeFoo
	rej := wtxVecs.noeBOMFoo

	// 2. EvidenceHash v1: ev.Hash() vs Header.EvidenceHash = ComputeMerkleRoot([ev.Hash()]) (SPEC-003 §3.6, §4.5.8)
	evVecs := computeEvidenceV11Vectors()
	evHash := evVecs.ev0Hash
	headerEvidenceHash := evVecs.root1
	fmt.Printf("ev.Hash()_v1              = %x\n", evHash)
	fmt.Printf("Header.EvidenceHash_v1    = %x\n", headerEvidenceHash)

	// 2b. LastCommitHash v1 (EmptyLastCommitHash + sample non-empty LastCommit, SPEC-003 §4.5.8 / §5.3, Round-14 B-1)
	lcVecs := computeLastCommitV11Vectors()
	emptyLastCommit := lcVecs.emptyHash
	sampleLastCommit := lcVecs.sampleHash
	fmt.Printf("EmptyLastCommitHash_v1    = %x\n", emptyLastCommit)
	fmt.Printf("LastCommitHash_v1_sample  = %x\n", sampleLastCommit)

	// 3. ExamRoot v1 (SPEC-003 §4.5.8 item 2)
	examHash := func(tokens ...uint32) []byte {
		b := be32(uint32(len(tokens)))
		for _, tok := range tokens {
			b = append(b, be32(tok)...)
		}
		return dh("noegesis/v0/exam", b)
	}
	canaryH := examHash(1, 2)
	fullH := examHash(1, 2, 3, 4)
	examRootV1 := dhf("noegesis/v1/exam-root", be64(1), rep(0x05, 32), canaryH, fullH, []byte("ep1-exam"))
	fmt.Printf("CanaryExamHash            = %x\n", canaryH)
	fmt.Printf("FullExamHash              = %x\n", fullH)
	fmt.Printf("ExamRoot_v1               = %x\n", examRootV1)

	// 4. STS Transcript & HKDF (SPEC-003 §4.2 item 3)
	helloBytes := func(listen string, h uint64, pk, nonce, eph byte, kem []byte) []byte {
		return cat(
			lb([]byte("noegesis-testnet-1")),
			be32(11),
			be32(11),
			lb([]byte("noegesis-node/0.9.1")),
			lb([]byte(listen)),
			rep(0x21, 32),
			rep(0x22, 32),
			be64(h),
			lb(rep(pk, 4)),
			rep(nonce, 32),
			rep(eph, 32),
			lb(kem),
		)
	}
	hi := helloBytes("198.51.100.1:9090", 42, 0x31, 0x41, 0x51, rep(0x61, 4))
	hr := helloBytes("198.51.100.2:9090", 43, 0x32, 0x42, 0x52, nil)
	th := dhf("noegesis/v1/p2p-sts-transcript", hi, hr, rep(0x71, 4))
	ikm := cat(rep(0x81, 32), rep(0x82, 32))
	kI2R, err := hkdf.Key(sha256.New, ikm, th, "noegesis/v1/p2p-aead-i2r", 32)
	if err != nil {
		panic(err)
	}
	kR2I, err := hkdf.Key(sha256.New, ikm, th, "noegesis/v1/p2p-aead-r2i", 32)
	if err != nil {
		panic(err)
	}
	fmt.Printf("STS_TranscriptHash        = %x\n", th)
	fmt.Printf("HKDF_key_I2R              = %x\n", kI2R)
	fmt.Printf("HKDF_key_R2I              = %x\n", kR2I)

	// 5. BOM .noe v2 golden vectors (SPEC-006 §6.1.1)
	accSum := sha256.Sum256(acc)
	rejSum := sha256.Sum256(rej)
	fmt.Printf("BOM_accept_sha256 (%dB)  = %x\n", len(acc), accSum)
	fmt.Printf("BOM_reject_sha256 (%dB)  = %x\n", len(rej), rejSum)

	// 6. Real ML-DSA-65 Canonical genesis.json golden encoding & PolicyHash v3 (SPEC-003 §3.8.1-§3.8.3, R5/R9/R10)
	edgePolV3 := computePolicyHashV3(protocol.DefaultEdgePolicy(), mainnetSunsetDefaults)
	testnetPolV3 := computePolicyHashV3(protocol.InterimDevnetDesktopPolicy(), testnetSunsetDefaults)
	fmt.Printf("PolicyHash_v3_Edge        = %x\n", edgePolV3)
	fmt.Printf("PolicyHash_v3_InterimDev  = %x\n", testnetPolV3)
	info, err := buildCanonicalGenesisGolden()
	if err != nil {
		panic(err)
	}
	genSum := sha256.Sum256(info.raw)
	fmt.Printf("Genesis_PolicyHash_v3     = %s\n", info.spec.PolicyHash)
	fmt.Printf("Genesis_BaselineArchHash  = %s\n", info.spec.BaselineArchHash)
	fmt.Printf("Genesis_BaselineWeightRt  = %s\n", info.spec.BaselineWeightRoot)
	fmt.Printf("Genesis_CommitteeHash     = %s\n", info.spec.GenesisCommitteeHash)
	fmt.Printf("Genesis_DocHash           = %s\n", info.spec.GenesisDocHash)
	fmt.Printf("Genesis_StateRoot_v1      = %s\n", info.spec.GenesisStateRoot)
	fmt.Printf("Genesis_Hash              = %s\n", info.spec.GenesisHash)
	for i, v := range info.spec.GenesisCommittee {
		fmt.Printf("Genesis_Val[%d]_Seed       = %x\n", i, info.seeds[i])
		fmt.Printf("Genesis_Val[%d]_Address    = %s\n", i, v.Address)
		fmt.Printf("Genesis_Val[%d]_Power      = %d\n", i, v.VotingPower)
		fmt.Printf("Genesis_Val[%d]_GentxDig   = %x\n", i, info.gentxDigs[i])
	}
	fmt.Printf("GenesisJSON_golden (%dB) = %x\n", len(info.raw), genSum)
	if *writeGenesis != "" {
		if err := os.WriteFile(*writeGenesis, info.raw, 0o644); err != nil {
			panic(err)
		}
		if err := verifyGenesisGoldenFile(*writeGenesis); err != nil {
			panic(fmt.Errorf("self-verify written genesis golden: %w", err))
		}
		fmt.Printf("Wrote & verified canonical genesis golden to %s\n", *writeGenesis)
	}
}
