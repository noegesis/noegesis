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
	NetworkDevnet  = "devnet"
	NetworkTestnet = "testnet"
	NetworkMainnet = "mainnet"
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

// CanonicalRealityCorpus returns a CWD-independent, bit-identical byte stream
// compiled directly into the node binary for offline devnet/determinism fixtures.
//
// WARNING: Because this fixture repeats a static ~1.5 KiB seed string, it is
// trivially memorizable and MUST NEVER be used for production mainnet minting.
// In Phase B (SPEC-004), consensus removes this fallback entirely and fails
// safe to 0 NOE minted whenever on-chain TxExamData is below MinL1Bytes.
func CanonicalRealityCorpus() []byte {
	var out []byte
	for len(out) < 8192 {
		out = append(out, []byte(canonicalRealitySeed)...)
	}
	return out
}

// CanonicalTrainCorpus returns a CWD-independent baseline training corpus.
func CanonicalTrainCorpus() []byte {
	var out []byte
	for len(out) < 8192 {
		out = append(out, []byte(canonicalTrainSeed)...)
	}
	return out
}

const canonicalTrainSeed = `Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence.
Compression is intelligence: minimizing cross-entropy loss on unseen future reality is equivalent to approaching the true world model P*.
Miners train arbitrary architectures off-chain using any hardware or learning paradigm and compile them into pure-integer SPEC-001/SPEC-002 brains.
Verification executes bit-identically across arm64, amd64, and riscv64 with zero IEEE-754 floating-point instructions.
The Open-Source Ratchet enforces irreversible publication: every winning brain becomes the permanent free starting line for the next epoch.
P2MR dual-leaf accounts commit to both FIPS 204 ML-DSA-65 and pure SHA-256 WOTS+ Merkle fallback paths guarded by a consensus Lattice Tripwire.
Zero premine, zero ICO, zero founder allocation: circulating supply starts at 0 NOE and unlocks strictly through verifiable Proof of Intelligence.
`

const canonicalRealitySeed = `SPEC-001 Pure-Integer Deterministic Evaluation Virtual Machine & SPEC-002 Block-Quantized Tensor ISA.
1. Arithmetic Determinism: Every activation, weight, and accumulator uses signed 32-bit Q16.16 or block-quantized INT8/INT4 integers accumulated in exact int64 order.
2. Causal Separation (Arrow of Time): Candidate brains commit their SHA-256 digest before cutoff height H_commit; evaluation exams are seeded by blockhash(H_commit + k) strictly after freeze.
3. Fixed-Point Cross-Entropy: Loss_int64 is computed in integer micro-nats via deterministic lookup-interpolated log-sum-exp, eliminating hardware-dependent float drift.
4. Optimistic Bisection Fraud Proofs: Any disputed full-evaluation loss isolates the single diverging token step t* in ceil(log2 T) interactive rounds over SHA-256 state checkpoints.
5. Merkle Data Availability Sampling (DAS): Winning submissions must serve randomized FutureBlockHash-seeded tensor chunks; withholding a single chunk triggers immediate bond slashing.
6. Non-Concave Elastic Issuance: Reward scales monotonically with marginal entropy reduction DeltaL_t >= DeltaL_min across Edge, Desktop, and Flagship Pareto compute niches.
7. Zero-Premine Genesis Bootstrap: When circulating supply is below 1,000 NOE, CPU micro-PoW anti-Sybil tickets substitute for NOE bonds, then transition to 8 bounded permanent free-entry slots per epoch (upgraded to best-work selection in SPEC-005).
8. Decentralized Upgrade Signaling: Peers exchange NetworkID, ProtocolVersion, and MinPeerVersion in P2P Hello handshakes without any centralized forced auto-update killswitch.
`
