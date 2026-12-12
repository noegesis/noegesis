package node

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

const DomainFairLaunchGenesis = "noegesis/v0/fair-launch-genesis"

var (
	ErrEmptyGenesisAnchor  = errors.New("node: fair-launch genesis requires a non-empty public external anchor (e.g. Bitcoin block hash + headline)")
	ErrGenesisRequires0    = errors.New("node: fair-launch genesis ceremony is only valid for zero-premine networks (testnet or mainnet)")
	ErrCommitteeRequired   = errors.New("node: testnet and mainnet require a non-empty genesis_committee (single-proposer mode is restricted to devnet)")
	ErrGenesisFileMismatch = errors.New("node: genesis.json verification failed (recomputed GenesisHash or roots disagree)")
)

// GenesisFileSpec is a portable, cryptographically reproducible fair-launch
// genesis specification anchored to an unpredictable public external event
// (e.g. a future Bitcoin block hash + headline), proving zero pre-mining before
// the agreed launch moment.
type GenesisFileSpec struct {
	SpecVersion          string              `json:"spec_version"`
	Network              string              `json:"network"`
	NetworkID            string              `json:"network_id"`
	ExternalAnchor       string              `json:"external_anchor"`
	GenesisUnix          int64               `json:"genesis_unix"`
	ZeroPremine          bool                `json:"zero_premine"`
	EpochDurationBlocks  uint64              `json:"epoch_duration_blocks"`
	FreeSlotsPerEpoch    int                 `json:"free_slots_per_epoch"`
	CorpusRoot           string              `json:"corpus_root"`
	BaselineArchHash     string              `json:"baseline_arch_hash"`
	BaselineWeightRoot   string              `json:"baseline_weight_root"`
	PolicyHash           string              `json:"policy_hash"`
	GenesisCommittee     []ValidatorPubEntry `json:"genesis_committee,omitempty"`
	GenesisCommitteeHash string              `json:"genesis_committee_hash,omitempty"`
	GenesisHash          string              `json:"genesis_hash"`
}

// deriveFairLaunchProposer deterministically derives the Wire v10 Block #0
// anchor header proposer key from (networkID, externalAnchor). Because both
// inputs are public, this key MUST NEVER be retained as a live block-signing
// key on testnet/mainnet; it is used exclusively to reproduce Block #0's
// bit-identical GenesisHash on committee-governed zero-premine chains.
func deriveFairLaunchProposer(networkID, externalAnchor string) (*ncrypto.KeyPair, error) {
	seed := ncrypto.DomainHashFields(
		DomainFairLaunchGenesis,
		[]byte(networkID),
		[]byte(externalAnchor),
	)
	return ncrypto.KeyPairFromSeed(seed)
}

// BuildFairLaunchGenesis attempts to construct a zero-premine GenesisFileSpec
// without a genesis BFT committee. On testnet and mainnet this is rejected with
// ErrCommitteeRequired because single-proposer mode is restricted to devnet.
func BuildFairLaunchGenesis(mode, externalAnchor string, genesisUnix int64) (*GenesisFileSpec, error) {
	return BuildFairLaunchGenesisWithCommittee(mode, externalAnchor, genesisUnix, nil)
}

// BuildFairLaunchGenesisWithCommittee constructs a deterministic, zero-premine
// GenesisFileSpec anchored to externalAnchor and cryptographically binding a
// required non-empty genesis BFT committee (pubkeys + voting powers) into
// GenesisHash (SPEC-003 §3.8).
func BuildFairLaunchGenesisWithCommittee(mode, externalAnchor string, genesisUnix int64, committee []ValidatorPubEntry) (*GenesisFileSpec, error) {
	externalAnchor = strings.TrimSpace(externalAnchor)
	if externalAnchor == "" {
		return nil, ErrEmptyGenesisAnchor
	}
	netSpec, err := ResolveNetwork(mode)
	if err != nil {
		return nil, err
	}
	if !netSpec.ZeroPremine {
		return nil, ErrGenesisRequires0
	}
	if len(committee) == 0 {
		return nil, fmt.Errorf("%w: network=%s", ErrCommitteeRequired, netSpec.Mode)
	}

	var canonicalEntries []ValidatorPubEntry
	var committeeHash string
	if len(committee) > 0 {
		vs, err := ParseBFTCommittee(committee)
		if err != nil {
			return nil, fmt.Errorf("node: invalid genesis_committee: %w", err)
		}
		committeeHash = vs.Hash().Hex()
		canonicalEntries = make([]ValidatorPubEntry, 0, len(vs.Validators))
		for _, v := range vs.Validators {
			canonicalEntries = append(canonicalEntries, ValidatorPubEntry{
				Address:     v.Address.String(),
				PubKeyHex:   hex.EncodeToString(v.PubKey),
				VotingPower: v.VotingPower,
			})
		}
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
		SpecVersion:          "noegesis/genesis/v1",
		Network:              netSpec.Mode,
		NetworkID:            netSpec.NetworkID,
		ExternalAnchor:       externalAnchor,
		GenesisUnix:          genesisUnix,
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

// VerifyGenesisFile independently recomputes every cryptographic root in spec
// (including GenesisCommitteeHash and GenesisHash) and rejects any tampered or
// inconsistent genesis.json before booting a node.
func VerifyGenesisFile(spec *GenesisFileSpec) error {
	if spec == nil {
		return ErrGenesisFileMismatch
	}
	if !spec.ZeroPremine {
		return ErrGenesisRequires0
	}
	if len(spec.GenesisCommittee) == 0 {
		return fmt.Errorf("%w: genesis.json has empty genesis_committee", ErrCommitteeRequired)
	}
	recomputed, err := BuildFairLaunchGenesisWithCommittee(spec.Network, spec.ExternalAnchor, spec.GenesisUnix, spec.GenesisCommittee)
	if err != nil {
		return err
	}
	if spec.Network != recomputed.Network ||
		spec.NetworkID != recomputed.NetworkID ||
		spec.GenesisHash != recomputed.GenesisHash ||
		spec.PolicyHash != recomputed.PolicyHash ||
		spec.GenesisCommitteeHash != recomputed.GenesisCommitteeHash ||
		spec.CorpusRoot != recomputed.CorpusRoot ||
		spec.BaselineArchHash != recomputed.BaselineArchHash ||
		spec.BaselineWeightRoot != recomputed.BaselineWeightRoot ||
		spec.EpochDurationBlocks != recomputed.EpochDurationBlocks {
		return fmt.Errorf("%w: file genesis=%s (policy=%s committee=%s) != recomputed=%s (policy=%s committee=%s)",
			ErrGenesisFileMismatch, spec.GenesisHash, spec.PolicyHash, spec.GenesisCommitteeHash, recomputed.GenesisHash, recomputed.PolicyHash, recomputed.GenesisCommitteeHash)
	}
	return nil
}

// LoadGenesisFile reads and cryptographically verifies a genesis.json file.
func LoadGenesisFile(path string) (*GenesisFileSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var spec GenesisFileSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGenesisFileMismatch, err)
	}
	if err := VerifyGenesisFile(&spec); err != nil {
		return nil, err
	}
	return &spec, nil
}
