package node

import (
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
	ErrEmptyGenesisAnchor = errors.New("node: fair-launch genesis requires a non-empty public external anchor (e.g. Bitcoin block hash + headline)")
	ErrGenesisRequires0   = errors.New("node: fair-launch genesis ceremony is only valid for zero-premine networks (testnet or mainnet)")
	ErrGenesisFileMismatch = errors.New("node: genesis.json verification failed (recomputed GenesisHash or roots disagree)")
)

// GenesisFileSpec is a portable, cryptographically reproducible fair-launch
// genesis specification anchored to an unpredictable public external event
// (e.g. a future Bitcoin block hash + headline), proving zero pre-mining before
// the agreed launch moment.
type GenesisFileSpec struct {
	SpecVersion         string `json:"spec_version"`
	Network             string `json:"network"`
	NetworkID           string `json:"network_id"`
	ExternalAnchor      string `json:"external_anchor"`
	GenesisUnix         int64  `json:"genesis_unix"`
	ZeroPremine         bool   `json:"zero_premine"`
	EpochDurationBlocks uint64 `json:"epoch_duration_blocks"`
	FreeSlotsPerEpoch   int    `json:"free_slots_per_epoch"`
	CorpusRoot          string `json:"corpus_root"`
	BaselineArchHash    string `json:"baseline_arch_hash"`
	BaselineWeightRoot  string `json:"baseline_weight_root"`
	GenesisHash         string `json:"genesis_hash"`
}

func deriveFairLaunchProposer(networkID, externalAnchor string) (*ncrypto.KeyPair, error) {
	seed := ncrypto.DomainHash(
		DomainFairLaunchGenesis,
		[]byte(networkID),
		[]byte(externalAnchor),
	)
	return ncrypto.KeyPairFromSeed(seed)
}

// BuildFairLaunchGenesis constructs a deterministic, zero-premine GenesisFileSpec
// anchored to externalAnchor so any independent operator worldwide computes the
// exact same 32-byte GenesisHash without trusting any central coordinator.
func BuildFairLaunchGenesis(mode, externalAnchor string, genesisUnix int64) (*GenesisFileSpec, error) {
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

	dn, err := NewDevnetNodeWithConfig(Config{
		Network:       netSpec.Mode,
		GenesisAnchor: externalAnchor,
	})
	if err != nil {
		return nil, err
	}
	defer dn.Close()

	if dn.Chain.Ledger.TotalGenesis != 0 || dn.Chain.Ledger.CirculatingSupply() != 0 {
		return nil, ErrGenesisRequires0
	}
	g0 := dn.Chain.Blocks[0]
	return &GenesisFileSpec{
		SpecVersion:         "noegesis/genesis/v1",
		Network:             netSpec.Mode,
		NetworkID:           netSpec.NetworkID,
		ExternalAnchor:      externalAnchor,
		GenesisUnix:         genesisUnix,
		ZeroPremine:         true,
		EpochDurationBlocks: netSpec.Schedule.EpochDuration(),
		FreeSlotsPerEpoch:   protocol.MaxFreeEntrySlotsPerEpoch,
		CorpusRoot:          dn.CorpusRoot.Hex(),
		BaselineArchHash:    g0.Header.BaselineArchHash.Hex(),
		BaselineWeightRoot:  g0.Header.BaselineWeightRoot.Hex(),
		GenesisHash:         g0.Hash().Hex(),
	}, nil
}

// VerifyGenesisFile independently recomputes every cryptographic root in spec
// and rejects any tampered or inconsistent genesis.json before booting a node.
func VerifyGenesisFile(spec *GenesisFileSpec) error {
	if spec == nil {
		return ErrGenesisFileMismatch
	}
	if !spec.ZeroPremine {
		return ErrGenesisRequires0
	}
	recomputed, err := BuildFairLaunchGenesis(spec.Network, spec.ExternalAnchor, spec.GenesisUnix)
	if err != nil {
		return err
	}
	if spec.NetworkID != recomputed.NetworkID ||
		spec.GenesisHash != recomputed.GenesisHash ||
		spec.CorpusRoot != recomputed.CorpusRoot ||
		spec.BaselineArchHash != recomputed.BaselineArchHash ||
		spec.BaselineWeightRoot != recomputed.BaselineWeightRoot ||
		spec.EpochDurationBlocks != recomputed.EpochDurationBlocks {
		return fmt.Errorf("%w: file genesis=%s != recomputed=%s",
			ErrGenesisFileMismatch, spec.GenesisHash, recomputed.GenesisHash)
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
