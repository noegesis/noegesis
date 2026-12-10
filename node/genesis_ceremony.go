package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

const (
	DomainFairLaunchGenesis = "noegesis/v0/fair-launch-genesis"
	GenesisFileSpecVersion  = "noegesis/genesis/v1"
	maxGenesisHeadlineBytes = 256
)

var (
	ErrEmptyGenesisAnchor       = errors.New("node: fair-launch genesis requires a non-empty public external anchor (e.g. btc:<height>:<64hex> | <headline>)")
	ErrInvalidGenesisAnchor     = errors.New("node: invalid external_anchor format (expected \"btc:<height>:<64-lowercase-hex-blockhash> | <headline>\")")
	ErrGenesisRequires0         = errors.New("node: fair-launch genesis ceremony is only valid for zero-premine networks (testnet or mainnet)")
	ErrGenesisRequiresCommittee = errors.New("node: zero-premine network (testnet/mainnet) requires a non-empty BFT genesis_committee (committee-less single-proposer mode is restricted to devnet)")
	ErrGenesisFileMismatch      = errors.New("node: genesis.json verification failed (recomputed GenesisHash or fields disagree)")
)

// GenesisFileSpec is a portable, cryptographically reproducible fair-launch
// genesis specification anchored to an unpredictable public external event
// (a future Bitcoin mainnet block hash + headline), proving zero pre-mining
// before the agreed launch moment and committing the genesis BFT committee into
// GenesisHash (SPEC-003 §3.8).
//
// Note: Every field in GenesisFileSpec is strictly validated by VerifyGenesisFile
// and unknown JSON fields are rejected via DisallowUnknownFields. No unconstrained
// decorative wall-clock timestamp (such as genesis_unix) is carried here; launch
// timing is proven independently by the Bitcoin block referenced in ExternalAnchor,
// and block-1+ timestamps are enforced by CometBFT PBTS.
type GenesisFileSpec struct {
	SpecVersion          string              `json:"spec_version"`
	Network              string              `json:"network"`
	NetworkID            string              `json:"network_id"`
	ExternalAnchor       string              `json:"external_anchor"`
	ZeroPremine          bool                `json:"zero_premine"`
	EpochDurationBlocks  uint64              `json:"epoch_duration_blocks"`
	FreeSlotsPerEpoch    int                 `json:"free_slots_per_epoch"`
	CorpusRoot           string              `json:"corpus_root"`
	BaselineArchHash     string              `json:"baseline_arch_hash"`
	BaselineWeightRoot   string              `json:"baseline_weight_root"`
	PolicyHash           string              `json:"policy_hash"`
	GenesisCommittee     []ValidatorPubEntry `json:"genesis_committee"`
	GenesisCommitteeHash string              `json:"genesis_committee_hash"`
	GenesisHash          string              `json:"genesis_hash"`
}

// ValidateExternalAnchor performs offline structural validation (zero network I/O)
// on a fair-launch external anchor string, requiring the canonical structured format:
//
//	btc:<height>:<64-lowercase-hex-blockhash> | <headline>
//
// where <height> is a positive base-10 uint64, <blockhash> is exactly 64 lowercase
// hex characters, and <headline> is 1..256 bytes of single-line valid UTF-8.
func ValidateExternalAnchor(anchor string) error {
	if strings.TrimSpace(anchor) == "" {
		return ErrEmptyGenesisAnchor
	}
	if anchor != strings.TrimSpace(anchor) {
		return fmt.Errorf("%w: leading or trailing whitespace is not allowed", ErrInvalidGenesisAnchor)
	}
	sepIdx := strings.Index(anchor, "|")
	if sepIdx < 0 {
		return fmt.Errorf("%w: missing \" | <headline>\" separator", ErrInvalidGenesisAnchor)
	}
	left := strings.TrimSpace(anchor[:sepIdx])
	headline := strings.TrimSpace(anchor[sepIdx+1:])
	if anchor != left+" | "+headline {
		return fmt.Errorf("%w: use canonical single-space \" | \" separator", ErrInvalidGenesisAnchor)
	}
	if headline == "" || len(headline) > maxGenesisHeadlineBytes || !utf8.ValidString(headline) {
		return fmt.Errorf("%w: headline must be 1..%d bytes of valid UTF-8", ErrInvalidGenesisAnchor, maxGenesisHeadlineBytes)
	}
	if strings.ContainsAny(headline, "\r\n\x00") {
		return fmt.Errorf("%w: headline must not contain CR/LF/NUL control characters", ErrInvalidGenesisAnchor)
	}
	parts := strings.Split(left, ":")
	if len(parts) != 3 || parts[0] != "btc" {
		return fmt.Errorf("%w: prefix must be btc:<height>:<64hex>", ErrInvalidGenesisAnchor)
	}
	heightStr, hashStr := parts[1], parts[2]
	if heightStr == "" || heightStr[0] == '0' && len(heightStr) > 1 {
		return fmt.Errorf("%w: invalid Bitcoin block height %q", ErrInvalidGenesisAnchor, heightStr)
	}
	for i := 0; i < len(heightStr); i++ {
		if heightStr[i] < '0' || heightStr[i] > '9' {
			return fmt.Errorf("%w: invalid Bitcoin block height %q", ErrInvalidGenesisAnchor, heightStr)
		}
	}
	height, err := strconv.ParseUint(heightStr, 10, 64)
	if err != nil || height == 0 {
		return fmt.Errorf("%w: Bitcoin block height must be >= 1", ErrInvalidGenesisAnchor)
	}
	if len(hashStr) != 64 {
		return fmt.Errorf("%w: Bitcoin block hash must be 64 lowercase hex chars, got %d", ErrInvalidGenesisAnchor, len(hashStr))
	}
	for i := 0; i < len(hashStr); i++ {
		c := hashStr[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("%w: Bitcoin block hash must be lowercase hex", ErrInvalidGenesisAnchor)
		}
	}
	return nil
}

// deriveFairLaunchProposer derives the deterministic Wire v10 Block #0 anchor
// commitment keypair from (networkID, externalAnchor). Because both inputs are
// public, this keypair MUST NEVER be authorized to produce Block #1+ on any
// ZeroPremine network (testnet/mainnet unconditionally require a non-empty BFT
// genesis_committee, and NewDevnetNodeWithConfig discards node.Proposer after
// sealing Block #0). Removal of Block #0 signing altogether is proposed in the
// Wire v11 specification (SPEC-003 §3.8).
func deriveFairLaunchProposer(networkID, externalAnchor string) (*ncrypto.KeyPair, error) {
	seed := ncrypto.DomainHashFields(
		DomainFairLaunchGenesis,
		[]byte(networkID),
		[]byte(externalAnchor),
	)
	return ncrypto.KeyPairFromSeed(seed)
}

// BuildFairLaunchGenesisWithCommittee constructs a deterministic, zero-premine
// GenesisFileSpec anchored to externalAnchor and cryptographically binding a
// mandatory non-empty genesis BFT committee (pubkeys + voting powers) into
// GenesisHash (SPEC-003 §3.8).
func BuildFairLaunchGenesisWithCommittee(mode, externalAnchor string, committee []ValidatorPubEntry) (*GenesisFileSpec, error) {
	if err := ValidateExternalAnchor(externalAnchor); err != nil {
		return nil, err
	}
	netSpec, err := ResolveNetwork(mode)
	if err != nil {
		return nil, err
	}
	if !netSpec.ZeroPremine {
		return nil, ErrGenesisRequires0
	}
	if len(committee) == 0 {
		return nil, ErrGenesisRequiresCommittee
	}

	vs, err := ParseBFTCommittee(committee)
	if err != nil {
		return nil, fmt.Errorf("node: invalid genesis_committee: %w", err)
	}
	committeeHash := vs.Hash().Hex()
	canonicalEntries := make([]ValidatorPubEntry, 0, len(vs.Validators))
	for _, v := range vs.Validators {
		canonicalEntries = append(canonicalEntries, ValidatorPubEntry{
			Address:     v.Address.String(),
			PubKeyHex:   hex.EncodeToString(v.PubKey),
			VotingPower: v.VotingPower,
		})
	}

	dn, err := NewDevnetNodeWithConfig(Config{
		Network:          netSpec.Mode,
		GenesisAnchor:    externalAnchor,
		GenesisCommittee: canonicalEntries,
	})
	if err != nil {
		return nil, err
	}
	defer dn.Close()

	if dn.Chain.TotalGenesis() != 0 || dn.Chain.CirculatingSupply() != 0 {
		return nil, ErrGenesisRequires0
	}
	g0, ok := dn.Chain.BlockAt(0)
	if !ok {
		return nil, errors.New("genesis block #0 missing")
	}
	return &GenesisFileSpec{
		SpecVersion:          GenesisFileSpecVersion,
		Network:              netSpec.Mode,
		NetworkID:            netSpec.NetworkID,
		ExternalAnchor:       externalAnchor,
		ZeroPremine:          true,
		EpochDurationBlocks:  netSpec.Schedule.EpochDuration(),
		FreeSlotsPerEpoch:    protocol.MaxFreeEntrySlotsPerEpoch,
		CorpusRoot:           dn.CorpusRoot.Hex(),
		BaselineArchHash:     g0.Header.BaselineArchHash.Hex(),
		BaselineWeightRoot:   g0.Header.BaselineWeightRoot.Hex(),
		PolicyHash:           dn.Chain.Policy().PolicyHash().Hex(),
		GenesisCommittee:     canonicalEntries,
		GenesisCommitteeHash: committeeHash,
		GenesisHash:          g0.Hash().Hex(),
	}, nil
}

// VerifyGenesisFile independently recomputes every field and cryptographic root
// in spec (including GenesisCommittee, GenesisCommitteeHash, PolicyHash, and
// GenesisHash) and rejects any committee-less, malformed, or tampered genesis.json
// before booting a node.
func VerifyGenesisFile(spec *GenesisFileSpec) error {
	if spec == nil {
		return ErrGenesisFileMismatch
	}
	if !spec.ZeroPremine {
		return ErrGenesisRequires0
	}
	if len(spec.GenesisCommittee) == 0 {
		return ErrGenesisRequiresCommittee
	}
	if err := ValidateExternalAnchor(spec.ExternalAnchor); err != nil {
		return err
	}
	recomputed, err := BuildFairLaunchGenesisWithCommittee(spec.Network, spec.ExternalAnchor, spec.GenesisCommittee)
	if err != nil {
		return err
	}
	if spec.SpecVersion != recomputed.SpecVersion ||
		spec.Network != recomputed.Network ||
		spec.NetworkID != recomputed.NetworkID ||
		spec.ExternalAnchor != recomputed.ExternalAnchor ||
		spec.ZeroPremine != recomputed.ZeroPremine ||
		spec.EpochDurationBlocks != recomputed.EpochDurationBlocks ||
		spec.FreeSlotsPerEpoch != recomputed.FreeSlotsPerEpoch ||
		spec.CorpusRoot != recomputed.CorpusRoot ||
		spec.BaselineArchHash != recomputed.BaselineArchHash ||
		spec.BaselineWeightRoot != recomputed.BaselineWeightRoot ||
		spec.PolicyHash != recomputed.PolicyHash ||
		spec.GenesisCommitteeHash != recomputed.GenesisCommitteeHash ||
		spec.GenesisHash != recomputed.GenesisHash {
		return fmt.Errorf("%w: file fields/roots disagree with canonical recomputation (file genesis=%s policy=%s committee=%s spec=%q free_slots=%d != recomputed genesis=%s policy=%s committee=%s spec=%q free_slots=%d)",
			ErrGenesisFileMismatch,
			spec.GenesisHash, spec.PolicyHash, spec.GenesisCommitteeHash, spec.SpecVersion, spec.FreeSlotsPerEpoch,
			recomputed.GenesisHash, recomputed.PolicyHash, recomputed.GenesisCommitteeHash, recomputed.SpecVersion, recomputed.FreeSlotsPerEpoch)
	}
	if len(spec.GenesisCommittee) != len(recomputed.GenesisCommittee) {
		return fmt.Errorf("%w: genesis_committee length mismatch", ErrGenesisFileMismatch)
	}
	for i := range spec.GenesisCommittee {
		if spec.GenesisCommittee[i] != recomputed.GenesisCommittee[i] {
			return fmt.Errorf("%w: genesis_committee[%d] is not in canonical sorted format or disagrees with derived address/pubkey", ErrGenesisFileMismatch, i)
		}
	}
	return nil
}

// LoadGenesisFile strictly parses (rejecting unknown JSON fields and trailing
// tokens) and cryptographically verifies a genesis.json file.
func LoadGenesisFile(path string) (*GenesisFileSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var spec GenesisFileSpec
	if err := dec.Decode(&spec); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGenesisFileMismatch, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing JSON data", ErrGenesisFileMismatch)
	}
	if err := VerifyGenesisFile(&spec); err != nil {
		return nil, err
	}
	return &spec, nil
}
