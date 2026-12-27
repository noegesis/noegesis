package node

import (
	"errors"
	"fmt"
	"strings"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// NetworkMode selects the chain isolation domain, genesis supply model,
// and epoch cadence.
const (
	NetworkTechtest = "techtest"
	NetworkDevnet   = "devnet"
	NetworkTestnet  = "testnet"
	NetworkMainnet  = "mainnet"
)

var ErrUnknownNetwork = errors.New("node: unknown network mode (expected devnet, testnet, or mainnet)")

// NetworkSpec defines deterministic consensus parameters for a Noegesis network.
type NetworkSpec struct {
	Mode            string               `json:"mode"`
	NetworkID       string               `json:"network_id"`
	ZeroPremine     bool                 `json:"zero_premine"`
	DefaultDNSSeeds []string             `json:"default_dns_seeds,omitempty"`
	Schedule        ledger.EpochSchedule `json:"-"`
	Policy          protocol.NichePolicy `json:"-"`
	ProposerKey     string               `json:"-"`
}

// ResolveNetworkV11 keeps the technical network out of legacy constructors.
func ResolveNetworkV11(mode string) (NetworkSpec, error) {
	if mode != NetworkTechtest {
		return ResolveNetwork(mode)
	}
	policy, _ := protocol.PolicyForNetwork(protocol.TechTestnetID)
	return NetworkSpec{Mode: mode, NetworkID: protocol.TechTestnetID, ZeroPremine: true, Policy: policy, Schedule: ledger.EpochSchedule(policy.PhaseDurations)}, nil
}

// ResolveNetwork maps a CLI/config network flag onto its deterministic NetworkSpec,
// sourcing NichePolicy from the single registry protocol.PolicyForNetwork.
// Empty string defaults to NetworkDevnet to keep local development ergonomic.
func ResolveNetwork(mode string) (NetworkSpec, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", NetworkDevnet:
		pol, _ := protocol.PolicyForNetwork(p2p.DefaultNetworkID)
		return NetworkSpec{
			Mode:        NetworkDevnet,
			NetworkID:   p2p.DefaultNetworkID,
			ZeroPremine: false,
			Schedule:    ledger.DefaultTestnetSchedule(),
			Policy:      pol,
			ProposerKey: "proposer",
		}, nil
	case NetworkTestnet:
		pol, _ := protocol.PolicyForNetwork("noegesis-testnet-1")
		return NetworkSpec{
			Mode:            NetworkTestnet,
			NetworkID:       "noegesis-testnet-1",
			ZeroPremine:     true,
			DefaultDNSSeeds: []string{"seed1.noegesis.com:9090", "seed2.noegesis.com:9090"},
			Schedule:        ledger.DefaultTestnetSchedule(),
			Policy:          pol,
			ProposerKey:     "noegesis-testnet-1/genesis-proposer",
		}, nil
	case NetworkMainnet:
		pol, _ := protocol.PolicyForNetwork("noegesis-mainnet-1")
		return NetworkSpec{
			Mode:        NetworkMainnet,
			NetworkID:   "noegesis-mainnet-1",
			ZeroPremine: true,
			// DefaultDNSSeeds stays empty until official mainnet seed nodes are
			// live and publicly verifiable; pass explicit -peers or -dns-seeds.
			DefaultDNSSeeds: nil,
			Schedule:        ledger.DefaultMainnetSchedule(),
			Policy:          pol,
			ProposerKey:     "noegesis-mainnet-1/genesis-proposer",
		}, nil
	default:
		return NetworkSpec{}, fmt.Errorf("%w: %q", ErrUnknownNetwork, mode)
	}
}

// CorpusHash computes the canonical domain-separated SHA-256 commitment of an
// exam reality corpus so nodes can verify identical exam substrate across hosts.
func CorpusHash(data []byte) ncrypto.Hash {
	return ncrypto.DomainHash("noegesis/v0/reality-corpus", data)
}

// CanonicalTrainCorpus returns a CWD-independent baseline training corpus.
func CanonicalTrainCorpus() []byte {
	var out []byte
	for len(out) < 8192 {
		out = append(out, []byte(canonicalTrainSeed)...)
	}
	return out
}

const canonicalTrainSeed = `Noegesis: A Peer-to-Peer Perpetually Evolving Open-Source Intelligence.
Compression is intelligence: minimizing cross-entropy loss on unseen future reality is equivalent to approaching the true world model P*.
Miners train arbitrary architectures off-chain using any hardware or learning paradigm and compile them into pure-integer SPEC-001/SPEC-002 brains.
Verification executes bit-identically across arm64, amd64, and riscv64 with zero IEEE-754 floating-point instructions.
The Open-Source Ratchet enforces irreversible publication: every winning brain becomes the permanent free starting line for the next epoch.
P2MR dual-leaf accounts commit to both FIPS 204 ML-DSA-65 and pure SHA-256 WOTS+ Merkle fallback paths guarded by a consensus Lattice Tripwire.
Zero premine, zero ICO, zero founder allocation: circulating supply starts at 0 NOE and unlocks strictly through verifiable Proof of Intelligence.
`
