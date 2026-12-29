// Package node provides a zero-dependency local Noegesis full node hosting the
// deterministic 256-byte baseline brain (SPEC-001 TierDesktop), open
// external-miner HTTP APIs (.noe binary download/inspection), pure-integer
// inference, and the local node dashboard UI.
package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/counted"
	"github.com/noegesis/noegesis/internal/legacytest"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

const DefaultBaseFee uint64 = 1_000 // 1,000 noets burned per fast-layer tx

var (
	ErrUnknownAccount       = errors.New("node: unknown miner account")
	ErrUnknownBrain         = errors.New("node: unknown trainer preset")
	ErrRealityFeedsRequired = errors.New("node: testnet/mainnet proposer requires configured -reality-feeds to assemble an exam")
)

// BrainGeneration records a permanently open-sourced winning brain in the lineage.
type BrainGeneration struct {
	Generation             int           `json:"generation"`
	Epoch                  uint64        `json:"epoch"`
	Name                   string        `json:"name"`
	Winner                 string        `json:"winner"`
	IncumbentLossMicroNats int64         `json:"incumbent_loss_micro_nats"`
	IncumbentBitsPerByte   float64       `json:"incumbent_bits_per_byte"`
	LossMicroNats          int64         `json:"loss_micro_nats"`
	BitsPerByte            float64       `json:"bits_per_byte"`
	DeltaLMicroNats        int64         `json:"delta_l_micro_nats"`
	DeltaLBitsPerByte      float64       `json:"delta_l_bits_per_byte"`
	GasPerToken            uint64        `json:"gas_per_token"`
	MemoryKiB              float64       `json:"memory_kib"`
	ArchHash               string        `json:"arch_hash"`
	WeightRoot             string        `json:"weight_root"`
	MintedNOE              float64       `json:"minted_noe"`
	Brain                  *evalvm.Brain `json:"-"`
}

// PendingSubmission remembers an internal trainer's pre-cutoff secret for reveal.
type PendingSubmission struct {
	MinerName string
	Epoch     uint64
	Brain     *evalvm.Brain
	Nonce     [ncrypto.NonceSize]byte
}

// Config controls network mode, persistent disk storage, and multi-node TCP P2P sync.
type Config struct {
	Network                       string // "devnet" (default), "testnet" (zero-premine), or "mainnet" (zero-premine, 7d epoch)
	GenesisAnchor                 string // Optional public external timestamp/Bitcoin-blockhash anchor for fair-launch Block #0
	GenesisFile                   string // Optional verified genesis.json path (overrides Network & GenesisAnchor)
	NodeID                        string
	DataDir                       string
	P2PAddr                       string
	P2PAdvertise                  string // Optional public/service host:port advertised to peers for PEX (e.g. seed1.noegesis.com:9090)
	P2PAllowPrivateAddrs          bool   // Optional operator opt-in to admit RFC1918/ULA private IPs into PEX addrman (e.g. Docker/LAN clusters)
	Peers                         []string
	DNSSeeds                      []string            // Optional DNS seed hostnames (e.g. "seed1.noegesis.com:9090")
	RealityFeeds                  map[string]string   // Optional Layer 1 public Atom feeds (source -> https://...) fetched at H_exam
	RealityCutoffHours            int                 // Optional Arrow-of-Time lookback window in hours for RealityFeeds (default 168)
	ProtocolVersion               uint32              // Optional override for testing/version signaling (0 = p2p.CurrentProtocolVersion)
	MinPeerVersion                uint32              // Optional minimum accepted peer protocol version (0 = p2p.DefaultMinPeerVersion)
	ClientVersion                 string              // Optional client version string ("" = p2p.CurrentClientVersion)
	ValidatorKeyFile              string              // Optional local ML-DSA-65 validator key file (noegesis-wallet JSON or 64-hex seed)
	ValidatorSeed                 string              // Optional deterministic validator seed label (devnet or testnet AllowInsecureDemoSeeds ONLY)
	InitValidatorSignState        bool                // Explicit operator opt-in to initialize a missing priv_validator_state.json WAL (P0 #2)
	SkipValidatorHeight           uint64              // Optional explicit height to skip when initializing WAL (defaults to tip+1 when tip>0)
	GenesisCommittee              []ValidatorPubEntry // Internal/genesis.json BFT committee committed into GenesisHash (SPEC-003 §3.8)
	BFTCommitteeFile              string              // Devnet-only public-key-only BFT committee JSON path (testnet/mainnet MUST embed in genesis.json)
	BFTCommitteeSeeds             []string            // Optional deterministic BFT committee seed labels (devnet or testnet AllowInsecureDemoSeeds ONLY)
	AllowInsecureDemoSeeds        bool                // Explicit opt-in for local-only demo label seeds on testnet/mainnet (NEVER use in production)
	BFTInterval                   time.Duration       // Optional autonomous cross-process BFT proposer tick interval (e.g. 2s)
	DynamicStakedBFT              bool                // Optional permissionless TxValidatorStake BFT activation
	SynapseRelayURL               string              // Optional outbound Synapse Pulse relay URL (e.g. https://noegesis.com/synapse/ingest)
	SynapseToken                  string              // Optional Bearer token for Synapse Pulse relay publishing
	CORSOrigins                   []string            // Optional explicit CORS origin allowlist (default empty = cross-origin blocked; '*' is forbidden)
	AllowedHosts                  []string            // Optional extra allowed HTTP Host hostnames (loopback localhost/127.0.0.1/::1 always allowed)
	TxLookupLimit                 uint64              // Optional height window for txID lookup index (0 = ledger.DefaultTxLookupLimit; ledger.TxLookupUnlimited = unbounded)
	DisallowTornBlocksLogRecovery bool                // If true (e.g. init-validator-state), refuse torn blocks.log without repairing or modifying any file
	Stderr                        io.Writer           // Optional diagnostic writer for startup recovery/warnings (defaults to os.Stderr)
}

// TxStatusRecord exposes the operational lifecycle of a transaction seen by
// this node via GET /api/tx?id=<hex> ("pending", "included", or "rejected").
type TxStatusRecord struct {
	TxID        string `json:"tx_id"`
	Type        string `json:"type"`
	Sender      string `json:"sender"`
	Nonce       uint64 `json:"nonce"`
	Status      string `json:"status"` // "pending", "included", "rejected"
	Reason      string `json:"reason,omitempty"`
	BlockHeight uint64 `json:"block_height,omitempty"`
	BlockHash   string `json:"block_hash,omitempty"`
	Epoch       uint64 `json:"epoch,omitempty"`
}

const (
	// Canonical torn-tail recovery stderr templates (verified verbatim against docs/OPERATOR-RUNBOOK.md by unit tests).
	tornRecoveryLogFmt        = "[NOEGESIS RECOVERY] blocks.log incomplete trailing record recovered: height=%d offset=%d bytes=%d backup=%s\n"
	tornSignStateAheadWarnFmt = "[NOEGESIS WARNING] priv_validator_state.json last_height=%d > recovered blocks.log torn height=%d: this validator will NOT sign until it catches up past height %d (signing protection is never automatically skipped). If validators holding one-third or more of voting power show this warning, disk lost already-committed data and operators must restore blocks.log from another node.\n"
)

// DevnetNode runs a local Noegesis full node.
type DevnetNode struct {
	mu            sync.RWMutex
	Network       NetworkSpec
	GenesisAnchor string // Public external anchor (if configured via -genesis-anchor or -genesis-file)
	CorpusRoot    ncrypto.Hash
	Chain         *ledger.Chain
	Proposer      *ncrypto.KeyPair
	AccountAddrs  map[string]ncrypto.Address // Public-only devnet genesis address labels (ZERO user private keys held by node)
	AccOrder      []string

	// Real-world byte corpora: TrainCorpus for built-in miners, RealityCorpus for
	// post-cutoff exams (strictly held-out and sliced by blockhash(H_exam)).
	TrainCorpus   []byte
	RealityCorpus []byte

	// Latest post-cutoff exams keyed by epoch (populated strictly at H_exam)
	CanaryExams  map[uint64]*evalvm.Exam
	FullExams    map[uint64]*evalvm.Exam
	ExamBundles  map[uint64]*miner.RealityBundle
	RealityFeeds map[string]string

	// Content-addressed tensor store with cross-gen dedup, Merkle DAS & epoch GC
	// (unexported to uphold Consensus Invariant #5 — external packages cannot mutate CASStore).
	store *storage.CASStore

	// Optional crash-safe disk WAL (<DataDir>/blocks.log + brains/*.noe) and P2P peer
	Disk            *DiskStore
	TornLogRecovery *TornRecoveryReport
	dirLock         *DataDirLock
	shutdownCh      chan struct{}
	shutdownOnce    sync.Once
	closeOnce       sync.Once
	closeErr        error
	closeStep       atomic.Value // string describing current Close phase for shutdown timeout diagnostics
	Identity        *ncrypto.P2MRAccount
	IdentityPath    string
	Peer            *p2p.PeerNode
	ValidatorKey    *ncrypto.KeyPair
	bftMu           sync.Mutex
	bftStop         chan struct{}
	synapseStop     chan struct{}
	synapseCancel   context.CancelFunc
	bftWG           sync.WaitGroup
	recordedEpochs  int

	// Single authoritative fatal latch shared with PeerNode and SignStateStore
	// (Round-14 P0 #1: first-error-wins across all layers, zero drift).
	// fatalCh is a pure notification channel closed via fatalLatch.SetOnFirstFatal.
	fatalLatch     *p2p.FatalLatch
	fatalCh        chan struct{}
	fatalCloseOnce sync.Once

	// Evolutionary lineage of permanently open-sourced brains
	Lineage []BrainGeneration

	// Off-chain miner secret store for one-click studio trainers
	Pending map[string]*PendingSubmission

	// HTTP security policy (AGENTS.md §2.8: no wildcard CORS, DNS rebinding guard)
	CORSOrigins        []string
	AllowedHosts       []string
	sseClients         atomic.Int32
	maxSSEClients      int32 // defaults to DefaultMaxSSEClients when <= 0
	sseIPMu            sync.Mutex
	sseClientsByIP     map[string]int
	maxSSEClientsPerIP int           // defaults to DefaultMaxSSEClientsPerIP when <= 0
	sseWriteTimeout    time.Duration // defaults to DefaultSSEWriteTimeout when <= 0
	bodyReadTimeout    time.Duration // defaults to DefaultBodyReadTimeout when <= 0

	// Bounded validator-set cache for provenance light-client proofs (heights 1..MaxProvenanceBlockRange).
	provenanceValSets map[uint64]*ledger.ValidatorSet

	// Operational transaction lifecycle tracker for GET /api/tx
	txStatuses            map[ncrypto.Hash]*TxStatusRecord
	txStatusRing          [maxTrackedTxStatuses]ncrypto.Hash
	txStatusRingPos       int
	txStatusRingLen       int
	recentTxRing          [maxRecentTxStatuses]*TxStatusRecord
	recentTxRingPos       int
	recentTxRingLen       int
	recentTxStatusesDirty bool
	recentTxStatuses      []*TxStatusRecord
	txStatusesTrie        *ncrypto.Trie32[*TxStatusRecord]

	// Incremental O(1) persistent mempool state tries + O(1) writer-side mirrors (Round-9/10 P0 #4)
	memPendingByID         *counted.HashMap[*memPendingEntry]
	memPendingSenderCounts *counted.AddressMap[uint64]
	memPendingTrie         *ncrypto.Trie32[*memPendingEntry]
	memPendingBySenderTrie *ncrypto.Trie32[uint64]
	memPendingFreeSlots    int
	memTrieInitialized     bool

	// Lock-free immutable HTTP snapshots (Round-8 P0 #3):
	//   - snap: committed chain state, published ONLY on startup, block commit, or exam bundle update.
	//   - memSnap: independent small mempool + recent tx-status snapshot updated on POST /api/tx/submit,
	//     P2P OnTxDropped, and block commit (NEVER republishes committed state).
	snap                      atomic.Pointer[nodeSnapshot]
	memSnap                   atomic.Pointer[mempoolSnapshot]
	committedPublishSeq       atomic.Uint64
	chainVerified             bool
	cachedEpochHistory        []*protocol.EpochSummary
	cachedDedupSaved          uint64
	cachedGCBytes             uint64
	cachedGCChunks            int
	cachedLineage             []BrainGeneration
	cachedProvenances         []brainProvenanceStatic
	cachedRecentBlocks        []BlockDTO
	cachedRecentSynapse       []synapseBlockView
	cachedRecentBlockCnt      int
	examVersion               uint64
	cachedExamVersion         uint64
	cachedExams               *nodeExamsSnapshot
	acctTrie                  *ncrypto.Trie32[accountStateEntry]
	acctIndexedHeight         uint64
	acctTrieInitialized       bool
	txIndexTrie               *ncrypto.Trie32[txIndexEntry]
	txIndexQueue              *counted.FIFOQueue[nodeTxIndexSegment]
	txLookupLimit             uint64
	txIndexedHeight           uint64
	blockCommitPages          []*[blockCommitmentPageSize]blockCommitmentEntry
	blockCommitCount          uint64
	validatorLastSignedHeight map[ncrypto.Address]uint64
	lastSealedFormalEp        uint64
	lastSealedFormalHExam     uint64
	lastSealedFormalSeed      ncrypto.Hash

	BaseTime int64
}

// DevnetDemoWalletSeed returns the deterministic 32-byte P2MR master seed for a
// named devnet demo account (Alice, Carol, PyTorchMiner, Spammer, VerifierBob).
// Used client-side by `noegesis-wallet devnet-key` and tests; the node NEVER
// stores these private keys in memory (Consensus Invariant #8).
func DevnetDemoWalletSeed(label string) [32]byte {
	return ncrypto.DomainHash("noegesis/v0/devnet-demo-wallet", []byte(label))
}

// DevnetDemoKeyPair derives the ML-DSA-65 signing keypair matching
// `noegesis-wallet devnet-key -name <label>` for client-side devnet signing.
func DevnetDemoKeyPair(label string) (*ncrypto.KeyPair, error) {
	masterSeed := DevnetDemoWalletSeed(label)
	latSeed := ncrypto.DomainHash("noegesis/v0/p2mr-seed-lattice", masterSeed[:])
	return ncrypto.KeyPairFromSeed(latSeed)
}

// genesisAccounts supplies the same deterministic demo allocation to both
// local startup and independent genesis verification.
func genesisAccounts(zeroPremine bool) ([]string, map[string]ncrypto.Address, map[ncrypto.Address]uint64, error) {
	var names []string
	accountAddrs := make(map[string]ncrypto.Address)
	genesisBalances := make(map[ncrypto.Address]uint64)
	if !zeroPremine {
		// Devnet-only ergonomic genesis balances. Per AGENTS.md §2.8, ONLY the
		// public addresses are stored on the node (zero user private keys in node
		// memory); clients sign locally via `noegesis-wallet devnet-key -name <Name>`.
		names = []string{"Alice", "Carol", "PyTorchMiner", "Spammer", "VerifierBob"}
		for _, n := range names {
			kp, err := DevnetDemoKeyPair(n)
			if err != nil {
				return nil, nil, nil, err
			}
			accountAddrs[n] = kp.Address
			genesisBalances[kp.Address] = 1_000 * protocol.NoetsPerNOE
		}
	}

	return names, accountAddrs, genesisBalances, nil
}

func devnetKey(label string) (*ncrypto.KeyPair, error) {
	return ncrypto.KeyPairFromSeed(ncrypto.DomainHash("noegesis/v0/devnet-key", []byte(label)))
}

func loadCorpusOrFallback(paths []string, fallback string) []byte {
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil && len(b) >= 512 {
			return b
		}
	}
	// Repeat fallback so slice lengths always satisfy exam sizes even if launched from another cwd
	var out []byte
	for len(out) < 4096 {
		out = append(out, []byte(fallback)...)
	}
	return out
}

const fallbackTrainText = `Noegesis: A Peer-to-Peer Perpetually Evolving Open-Source Intelligence.
Compression is intelligence: reducing cross-entropy loss on unseen future reality is equivalent to approximating the true world model.
Miners train arbitrary architectures off-chain using GPUs, PyTorch, JAX, or symbolic search, and compile them into SPEC-001 pure-integer Q16.16 weights.
Verification runs bit-identically across arm64, amd64, and riscv64 with zero floating-point drift.
The Open-Source Ratchet ensures every winning brain becomes the permanent free public starting line for the next epoch.
`

const fallbackRealityText = `SPEC-001 Pure-Integer Deterministic Evaluation VM.
All activations and weights use signed 32-bit Q16.16 fixed-point integers with exact int64 accumulation.
Cross-entropy loss Loss_int64 is measured in integer micro-nats with zero IEEE-754 floating-point instructions.
Interactive bisection fraud proofs isolate any disputed token step in ceil(log2 T) rounds using SHA-256 checkpoints.
When a submission beats the global baseline by at least DeltaL_min, NOE is minted and the winning brain is permanently open-sourced.
`

// NewDevnetNode initializes an ephemeral in-memory 256-byte full node.
func NewDevnetNode() (*DevnetNode, error) {
	return NewDevnetNodeWithConfig(Config{})
}

// NewDevnetNodeWithConfig initializes a 256-byte Noegesis full node
// with optional network mode (devnet/testnet/mainnet), crash-safe disk persistence
// (DataDir), and multi-node TCP P2P sync (P2PAddr/Peers).
func NewDevnetNodeWithConfig(cfg Config) (*DevnetNode, error) {
	expectedGenesisHex := ""
	genesisCommitteeEntries := cfg.GenesisCommittee
	if cfg.GenesisFile != "" {
		gSpec, err := LoadGenesisFile(cfg.GenesisFile)
		if err != nil {
			return nil, err
		}
		cfg.Network = gSpec.Network
		cfg.GenesisAnchor = gSpec.ExternalAnchor
		expectedGenesisHex = gSpec.GenesisHash
		genesisCommitteeEntries = gSpec.GenesisCommittee
	}

	netSpec, err := ResolveNetwork(cfg.Network)
	if err != nil {
		return nil, err
	}

	// P0-2 & P1-a security invariants (validated BEFORE sealing Block #0):
	//  - Mainnet UNCONDITIONALLY forbids label-derived demo seeds and -allow-insecure-demo-seeds.
	//  - Testnet rejects label seeds by default unless explicitly opting into local demo mode.
	//  - Standalone -bft-committee is restricted to devnet; testnet/mainnet MUST embed
	//    the genesis committee in genesis.json so GenesisHash prevents silent committee splits.
	if netSpec.Mode == NetworkMainnet && (cfg.ValidatorSeed != "" || len(cfg.BFTCommitteeSeeds) > 0 || cfg.AllowInsecureDemoSeeds) {
		return nil, errors.New("node: deterministic label validator seeds and -allow-insecure-demo-seeds are unconditionally forbidden on mainnet (cannot be overridden by any flag); generate 0600 wallets via `noegesis-wallet keygen`, embed pubkeys in genesis.json via `noegesis-node genesis -committee ...`, and boot with -genesis-file + -validator-key")
	}
	if netSpec.Mode != NetworkDevnet && cfg.BFTCommitteeFile != "" {
		return nil, fmt.Errorf("node: -bft-committee is restricted to -network devnet; on %s the genesis committee MUST be embedded in genesis.json (run `noegesis-node genesis -network %s -anchor ... -committee %s -out genesis.json` and boot with -genesis-file genesis.json) so GenesisHash commits the committee and prevents silent forks", netSpec.Mode, netSpec.Mode, cfg.BFTCommitteeFile)
	}
	if netSpec.Mode != NetworkDevnet && (cfg.ValidatorSeed != "" || len(cfg.BFTCommitteeSeeds) > 0) {
		if !cfg.AllowInsecureDemoSeeds {
			return nil, fmt.Errorf("node: deterministic label validator seeds (-validator-seed / NOEGESIS_VALIDATOR_SEED / -bft-committee-seeds) are forbidden on %s because anyone can derive the private key from public labels; generate 0600 wallets via `noegesis-wallet keygen`, embed pubkeys in genesis.json, and boot with -genesis-file + -validator-key (or pass -allow-insecure-demo-seeds strictly for local single-machine demos)", netSpec.Mode)
		}
		fmt.Fprintf(os.Stderr, "[SECURITY WARNING] -allow-insecure-demo-seeds enabled on %s — LOCAL DEMO ONLY! Validator private keys are derivable from public labels.\n", netSpec.Mode)
	}

	// Resolve genesis bootstrap BFT committee BEFORE sealing Block #0 so
	// GenesisHash commits the exact committee (SPEC-003 §3.8). If both
	// genesis.json committee AND -bft-committee / -bft-committee-seeds are
	// provided, any disagreement MUST error (never silently override, P1 #6).
	var bootstrapVS *ledger.ValidatorSet
	if len(genesisCommitteeEntries) > 0 {
		vs, err := ParseBFTCommittee(genesisCommitteeEntries)
		if err != nil {
			return nil, err
		}
		bootstrapVS = vs
	}
	if cfg.BFTCommitteeFile != "" {
		vs, err := LoadBFTCommitteeFile(cfg.BFTCommitteeFile)
		if err != nil {
			return nil, err
		}
		if bootstrapVS != nil && vs.Hash() != bootstrapVS.Hash() {
			return nil, fmt.Errorf("node: -bft-committee (%s) disagrees with genesis.json committee (%s); refusing silent override", vs.Hash().Short(), bootstrapVS.Hash().Short())
		}
		bootstrapVS = vs
	}
	if len(cfg.BFTCommitteeSeeds) > 0 {
		vs, err := BuildBFTCommitteeFromSeeds(cfg.BFTCommitteeSeeds, 100*protocol.NoetsPerNOE)
		if err != nil {
			return nil, err
		}
		if bootstrapVS != nil && vs.Hash() != bootstrapVS.Hash() {
			return nil, fmt.Errorf("node: -bft-committee-seeds (%s) disagrees with configured committee (%s); refusing silent override", vs.Hash().Short(), bootstrapVS.Hash().Short())
		}
		bootstrapVS = vs
	}

	// Zero-premine public networks (testnet/mainnet) MUST boot with a non-empty
	// genesis BFT committee; single-proposer mode is restricted to devnet so no
	// publicly-derivable genesis proposer key can ever authorize blocks on public chains.
	if netSpec.ZeroPremine && bootstrapVS == nil {
		return nil, fmt.Errorf("%w: network=%s", ledger.ErrEmptyValidatorSet, netSpec.Mode)
	}

	var genesisProposer *ncrypto.KeyPair
	if cfg.GenesisAnchor != "" || netSpec.ZeroPremine {
		// Only historical test binaries install the old genesis fixture.
		if legacytest.Signer == nil {
			return nil, errors.New("node: legacy genesis disabled; use a pinned Wire v11 genesis")
		}
		genesisProposer, err = legacytest.Signer(netSpec.NetworkID, cfg.GenesisAnchor)
	} else {
		genesisProposer, err = devnetKey(netSpec.ProposerKey)
	}
	if err != nil {
		return nil, err
	}
	var retainedProposer *ncrypto.KeyPair
	if !netSpec.ZeroPremine {
		retainedProposer = genesisProposer
	}

	names, accountAddrs, genesisBalances, err := genesisAccounts(netSpec.ZeroPremine)
	if err != nil {
		return nil, err
	}

	errOut := cfg.Stderr
	if errOut == nil {
		errOut = os.Stderr
	}

	var dirLock *DataDirLock
	initOK := false
	if cfg.DataDir != "" {
		dirLock, err = AcquireDataDirLock(cfg.DataDir)
		if err != nil {
			return nil, err
		}
		defer func() {
			if !initOK && dirLock != nil {
				_ = dirLock.Close()
			}
		}()
	}

	// Defer all directory/file creation (brains/, exams/, node-identity.json,
	// reality_corpus.bin, gen-*.noe) until AFTER blocks.log is strictly scanned,
	// replayed, and verified by VerifyHeaders(), so any rejected blocks.log leaves
	// every existing file in DataDir byte-for-byte untouched.
	var ds *DiskStore
	if cfg.DataDir != "" {
		ds = &DiskStore{Dir: cfg.DataDir}
	}

	var trainCorpus, realityCorpus, initialReality []byte
	if netSpec.Mode == NetworkDevnet {
		trainCorpus = loadCorpusOrFallback(
			[]string{"WHITEPAPER.md", "../WHITEPAPER.md"},
			fallbackTrainText,
		)
		initialReality = loadCorpusOrFallback(
			[]string{"spec/SPEC-001-DETERMINISTIC-VM.md", "../spec/SPEC-001-DETERMINISTIC-VM.md"},
			fallbackRealityText,
		)
		realityCorpus = ds.ReadRealityCorpusReadOnly(initialReality)
	} else {
		// P0 #3: Testnet & Mainnet NEVER use a compiled-in static corpus as an
		// exam source. Live -reality-feeds are required for proposing exams;
		// TrainCorpus stays deterministic for local baseline tooling only.
		trainCorpus = CanonicalTrainCorpus()
		realityCorpus = nil
	}

	policy := netSpec.Policy

	genesisBrain := miner.NewByteUniformBrain()
	node := &DevnetNode{
		Network:       netSpec,
		GenesisAnchor: cfg.GenesisAnchor,
		CorpusRoot:    CorpusHash(realityCorpus),
		Proposer:      retainedProposer,
		AccountAddrs:  accountAddrs,
		AccOrder:      names,
		TrainCorpus:   trainCorpus,
		RealityCorpus: realityCorpus,
		Disk:          nil, // attached after blocks.log verification & torn-tail recovery
		dirLock:       dirLock,
		shutdownCh:    make(chan struct{}),
		CanaryExams:   make(map[uint64]*evalvm.Exam),
		FullExams:     make(map[uint64]*evalvm.Exam),
		ExamBundles:   make(map[uint64]*miner.RealityBundle),
		RealityFeeds:  cfg.RealityFeeds,
		Pending:       make(map[string]*PendingSubmission),
		CORSOrigins:   append([]string(nil), cfg.CORSOrigins...),
		AllowedHosts:  append([]string(nil), cfg.AllowedHosts...),
		txStatuses:    make(map[ncrypto.Hash]*TxStatusRecord),
		txLookupLimit: cfg.TxLookupLimit,
		BaseTime:      time.Now().Unix(),
		Lineage: []BrainGeneration{
			{
				Generation:    0,
				Epoch:         0,
				Name:          genesisBrain.Name,
				Winner:        "Genesis",
				LossMicroNats: 5_545_166, // ln(256) = 8.000 bits/byte
				BitsPerByte:   8.0,
				GasPerToken:   256,
				MemoryKiB:     float64(genesisBrain.Program.RegisterBytes()+genesisBrain.Weights.TotalBytes()) / 1024.0,
				ArchHash:      genesisBrain.ArchHash().Hex(),
				WeightRoot:    genesisBrain.WeightRoot().Hex(),
				Brain:         genesisBrain,
			},
		},
	}

	chain, err := ledger.NewChainWithCommittee(
		netSpec.Schedule,
		policy,
		genesisProposer,
		genesisBalances,
		genesisBrain,
		bootstrapVS,
	)
	if err != nil {
		return nil, err
	}
	if expectedGenesisHex != "" && chain.GenesisHash().Hex() != expectedGenesisHex {
		return nil, fmt.Errorf("%w: booted genesis=%s != genesis.json=%s",
			ErrGenesisFileMismatch, chain.GenesisHash().Hex(), expectedGenesisHex)
	}
	cas := storage.NewCASStore()
	if err := chain.EnableDAS(cas, 4); err != nil {
		return nil, err
	}
	chain.InstallPackingPolicy(p2p.WirePackingPolicy{})
	node.Chain = chain
	node.store = cas
	node.fatalLatch = p2p.NewFatalLatch()
	node.fatalCh = make(chan struct{})
	node.fatalLatch.SetOnFirstFatal(func() {
		node.fatalCloseOnce.Do(func() {
			close(node.fatalCh)
		})
	})

	// Load optional local BFT validator signing key BEFORE WAL replay
	if cfg.ValidatorKeyFile != "" {
		vk, err := ValidatorKeyFromFile(cfg.ValidatorKeyFile)
		if err != nil {
			return nil, err
		}
		node.ValidatorKey = vk
	} else if cfg.ValidatorSeed != "" {
		vk, err := ValidatorKeyFromSeed(cfg.ValidatorSeed)
		if err != nil {
			return nil, err
		}
		node.ValidatorKey = vk
	}
	if node.ValidatorKey != nil && cfg.DataDir == "" {
		return nil, fmt.Errorf("node: validator mode requires non-empty -data-dir for crash-safe WAL: %w", p2p.ErrSignStateRequired)
	}
	// P0 #5: Fail-fast at startup if a testnet/mainnet validator has no Layer 1
	// -reality-feeds configured, rather than booting and stalling later at H_exam+1.
	if node.ValidatorKey != nil && netSpec.Mode != NetworkDevnet && len(cfg.RealityFeeds) == 0 {
		return nil, fmt.Errorf("node: %s validator refuses to start without configured -reality-feeds: %w", netSpec.Mode, ErrRealityFeedsRequired)
	}
	if cfg.P2PAdvertise != "" {
		node.AllowedHosts = append(node.AllowedHosts, cfg.P2PAdvertise)
	}
	if cfg.NodeID != "" {
		node.AllowedHosts = append(node.AllowedHosts, cfg.NodeID)
	}
	if cfg.MinPeerVersion != 0 && cfg.MinPeerVersion < p2p.DefaultMinPeerVersion {
		return nil, fmt.Errorf("node: min-peer version %d must be >= %d (Wire v%d hard cutover)",
			cfg.MinPeerVersion, p2p.DefaultMinPeerVersion, p2p.DefaultMinPeerVersion)
	}
	if cfg.DynamicStakedBFT {
		if err := chain.EnableDynamicStakedBFT(); err != nil {
			return nil, fmt.Errorf("node: -dynamic-bft requires a non-empty genesis committee: %w", err)
		}
	}
	// Round-7 P1 #5: BFT validator mode MUST start with a non-empty genesis committee.
	if (node.ValidatorKey != nil || cfg.BFTInterval > 0) && !chain.HasValidators() {
		return nil, fmt.Errorf("node: BFT validator mode requires a non-empty genesis committee: %w", ledger.ErrEmptyValidatorSet)
	}

	// Deterministically scan & replay any prior persisted blocks purely in memory
	// BEFORE committing any torn-tail backup/truncation or writing any disk files.
	var tornTail *TornBlocksTail
	if ds != nil {
		persisted, torn, err := ds.ScanBlocksReadOnly()
		if err != nil {
			return nil, err
		}
		if torn != nil && cfg.DisallowTornBlocksLogRecovery {
			return nil, fmt.Errorf("node: blocks.log has incomplete trailing record at height %d (offset %d, %d bytes); start once as a plain full node to complete recovery before running init-validator-state: %w",
				torn.Height, torn.Offset, len(torn.RawBytes), ErrTornBlocksLog)
		}
		tornTail = torn
		for _, blk := range persisted {
			if err := node.Chain.ApplyBlock(blk); err != nil {
				return nil, fmt.Errorf("node: replay persisted block %d: %w", blk.Header.Height, err)
			}
			node.recordProvenanceValSetLocked(blk.Header.Height)
			node.recordBlockExamLocked(blk)
			if err := node.syncLineageLocked(); err != nil {
				return nil, fmt.Errorf("node: replay lineage at height %d: %w", blk.Header.Height, err)
			}
		}
	}

	// Verify full header linkage/signatures/conservation ONCE on startup load
	// BEFORE touching blocks.log (so a corrupt prefix never triggers truncation).
	if err := node.Chain.VerifyHeaders(); err != nil {
		return nil, fmt.Errorf("node: startup chain header verification failed: %w", err)
	}
	node.chainVerified = true

	// Step 2 & 3 of torn blocks.log recovery (after dirLock, replay, and VerifyHeaders;
	// strictly BEFORE loading priv_validator_state.json or starting P2P).
	if ds != nil {
		if tornTail != nil {
			rep, err := ds.CommitTornBlocksRecovery(tornTail, node.Chain.Height())
			if err != nil {
				return nil, err
			}
			node.TornLogRecovery = rep
			fmt.Fprintf(errOut, tornRecoveryLogFmt,
				rep.Height, rep.Offset, rep.TornBytes, rep.BackupPath)
			// Read-only check of priv_validator_state.json (NEVER modify, rebuild, or relax it):
			// warn clearly if last_height > torn record height.
			walPath := filepath.Join(cfg.DataDir, "priv_validator_state.json")
			if st, serr := p2p.OpenSignStateStore(walPath, node.Chain.GenesisHash()); serr == nil {
				walLastH := st.State().LastHeight
				if walLastH > rep.Height {
					fmt.Fprintf(errOut, tornSignStateAheadWarnFmt,
						walLastH, rep.Height, walLastH)
				}
			}
		} else {
			ds.MarkLoadedHeight(node.Chain.Height())
		}

		// Replay, VerifyHeaders, and any torn-tail recovery have all succeeded:
		// now prepare subdirectories and persist identity, corpus, and brain lineage.
		if err := ds.EnsureDirs(); err != nil {
			return nil, err
		}
		node.Disk = ds
		if netSpec.Mode == NetworkDevnet {
			if _, err := ds.LoadOrSaveRealityCorpus(initialReality); err != nil {
				return nil, err
			}
		}
		for genIdx, gen := range node.Lineage {
			if _, err := ds.SaveBrainNOE(genIdx, gen.Brain); err != nil {
				return nil, fmt.Errorf("node: persist brain gen %d: %w", genIdx, err)
			}
		}
		// Restore optional telemetry provenance bundles for /api/exam/bundle (NOT needed for consensus replay!)
		for ep, full := range node.FullExams {
			if full == nil {
				continue
			}
			_, _, hExam, _, _ := node.Chain.Schedule().Bounds(ep)
			if b, ok := node.Chain.BlockAt(hExam); ok {
				if cached, ok := node.Disk.LoadExamBundle(ep, b.Hash()); ok {
					node.ExamBundles[ep] = cached
					node.examVersion++
				}
			}
		}
	}

	identity, identityPath, err := node.Disk.LoadOrCreateNodeIdentity()
	if err != nil {
		return nil, err
	}
	node.Identity = identity
	node.IdentityPath = identityPath
	// Seed last sealed formal-exam seed once on startup if active epoch hasn't sealed H_exam yet.
	if ep := node.Chain.ActiveEpochNumber(); node.Chain.ActiveEpochFutureBlockHash().IsZero() && ep > 1 {
		for prevEp := ep - 1; prevEp >= 1; prevEp-- {
			_, _, prevHExam, _, _ := node.Chain.Schedule().Bounds(prevEp)
			if b, ok := node.Chain.BlockAt(prevHExam); ok {
				node.lastSealedFormalEp = prevEp
				node.lastSealedFormalHExam = prevHExam
				node.lastSealedFormalSeed = b.Hash()
				break
			}
		}
	}
	node.Chain.SetTxLookupLimit(cfg.TxLookupLimit)
	node.publishCommittedSnapshotLocked()
	node.publishMempoolSnapshotLocked()

	// Start optional TCP P2P networking and dial configured static + DNS seed peers
	// (also started on loopback 127.0.0.1:0 when running an autonomous solo validator).
	if cfg.P2PAddr != "" || len(cfg.Peers) > 0 || len(cfg.DNSSeeds) > 0 || (node.ValidatorKey != nil && cfg.BFTInterval > 0) {
		nodeID := cfg.NodeID
		if nodeID == "" {
			nodeID = "noegesis-node"
		}
		peer, err := p2p.TryNewPeerNodeWithLock(nodeID, node.Chain, &node.mu)
		if err != nil {
			return nil, fmt.Errorf("node: init p2p node: %w", err)
		}
		peer.SetFatalLatch(node.fatalLatch)
		peer.AdvertiseAddr = cfg.P2PAdvertise
		peer.AllowPrivateAddrs = cfg.P2PAllowPrivateAddrs
		peer.SetProtocolIdentity(netSpec.NetworkID, cfg.ProtocolVersion, cfg.MinPeerVersion, cfg.ClientVersion)
		if cfg.DataDir != "" {
			if err := peer.SetPeersFilePath(filepath.Join(cfg.DataDir, "peers.dat")); err != nil {
				return nil, fmt.Errorf("node: load peers.dat addrman: %w", err)
			}
		}
		if node.ValidatorKey != nil {
			peer.SetValidatorKey(node.ValidatorKey)
			walPath := filepath.Join(cfg.DataDir, "priv_validator_state.json")
			if err := peer.SetSignStatePath(walPath); err != nil {
				if errors.Is(err, p2p.ErrSignStateMissing) && cfg.InitValidatorSignState {
					skipH := cfg.SkipValidatorHeight
					if skipH == 0 && node.Chain.Height() > 0 {
						// P0 #2: explicit init on a live chain skips the current in-progress height (tip+1).
						skipH = node.Chain.Height() + 1
					}
					if ierr := peer.InitSignStatePath(walPath, skipH); ierr != nil {
						return nil, fmt.Errorf("node: init validator sign state WAL: %w", ierr)
					}
				} else {
					return nil, fmt.Errorf("node: load validator sign state WAL: %w", err)
				}
			}
		}
		peer.OnUpgradeSignal = func(st p2p.UpgradeStatus) {
			fmt.Fprintf(os.Stderr, "\n[NOEGESIS P2P ADVISORY] %s\n\n", st.Notice)
		}
		peer.OnExamBundle = func(b *miner.RealityBundle) {
			if b == nil {
				return
			}
			node.mu.Lock()
			if node.Disk != nil {
				if serr := node.Disk.SaveExamBundle(b); serr != nil {
					persistErr := fmt.Errorf("%w: node disk SaveExamBundle epoch %d: %w", p2p.ErrFatalConsensusStop, b.Epoch, serr)
					node.recordFatalError(persistErr)
					wrapped := peer.LatchFatalStop(persistErr)
					node.mu.Unlock()
					peer.TriggerFatalConsensusStop(wrapped)
					return
				}
			}
			if _, exists := node.ExamBundles[b.Epoch]; !exists {
				node.ExamBundles[b.Epoch] = b
				node.examVersion++
				node.publishCommittedSnapshotLocked()
			}
			node.mu.Unlock()
		}
		peer.BuildExamPayload = func(epoch uint64, hCommitTs int64, futureBlockHash ncrypto.Hash) (*ledger.BlockExamPayload, error) {
			payload, bundle, err := node.assembleExamPayloadOffConsensus(epoch, hCommitTs, futureBlockHash)
			if err != nil {
				return nil, err
			}
			if bundle != nil {
				node.mu.Lock()
				node.ExamBundles[epoch] = bundle
				node.examVersion++
				node.publishCommittedSnapshotLocked()
				disk := node.Disk
				node.mu.Unlock()
				if disk != nil {
					if serr := disk.SaveExamBundle(bundle); serr != nil {
						return nil, fmt.Errorf("node: persist exam bundle epoch %d: %w", epoch, serr)
					}
				}
				_, _ = peer.PutExamBundle(bundle)
				go peer.BroadcastExamBundle(bundle, nil)
			}
			return payload, nil
		}
		// Round-13 P0 #1 (CometBFT ordering under single node.mu == peer.chainMu lock):
		// Persist block to disk BEFORE CommitPreparedBlock advances in-memory tip.
		// Any persistence failure records node fatal error and returns a unified
		// p2p.ErrFatalConsensusStop error so PeerNode latches halted BEFORE unlocking.
		peer.OnPersistBlockLocked = func(blk *ledger.Block) error {
			if node.Disk == nil {
				return nil
			}
			if err := node.Disk.AppendBlock(blk); err != nil {
				persistErr := fmt.Errorf("%w: node disk AppendBlock at height %d: %w", p2p.ErrFatalConsensusStop, blk.Header.Height, err)
				node.recordFatalError(persistErr)
				return persistErr
			}
			return nil
		}
		// Invoked under node.mu immediately AFTER CommitPreparedBlock.
		peer.OnBlockCommittedLocked = func(blk *ledger.Block) error {
			node.recordBlockExamLocked(blk)
			node.recordBlockTxsLocked(blk)
			if err := node.syncLineageLocked(); err != nil {
				persistErr := fmt.Errorf("%w: node disk SaveBrainNOE at height %d: %w", p2p.ErrFatalConsensusStop, blk.Header.Height, err)
				node.recordFatalError(persistErr)
				return persistErr
			}
			node.publishCommittedSnapshotLocked()
			node.storeMempoolSnapshotLocked()
			return nil
		}
		peer.OnFatalConsensusError = func(ferr error) {
			node.recordFatalError(ferr)
			fmt.Fprintf(os.Stderr, "\n[NOEGESIS FATAL CONSENSUS STOP] %v\n", ferr)
			go func() {
				_ = node.Close()
			}()
		}
		peer.OnTxDropped = func(dropped []ledger.TxRejection) {
			node.mu.Lock()
			defer node.mu.Unlock()
			node.recordDroppedTxsLocked("BFT/P2P", dropped)
			node.storeMempoolSnapshotLocked()
		}
		peer.OnMempoolChanged = func() {
			node.mu.Lock()
			defer node.mu.Unlock()
			node.storeMempoolSnapshotLocked()
		}
		// Seed P2P exam cache with any bundles restored from disk WAL before listening
		for _, b := range node.ExamBundles {
			_, _ = peer.PutExamBundle(b)
		}
		listen := cfg.P2PAddr
		if listen == "" {
			listen = "127.0.0.1:0"
		}
		if err := peer.Start(listen); err != nil {
			return nil, err
		}
		node.Peer = peer
		peer.AddPersistentPeers(cfg.Peers)
		for _, remote := range cfg.Peers {
			// Best-effort immediate connect: never abort startup if a seed neuron is still booting;
			// the Synapse self-healing reconnect loop automatically connects once reachable.
			if err := peer.Connect(remote); err != nil {
				fmt.Fprintf(os.Stderr, "[SYNAPSE] Peer %s not yet reachable (%v); background auto-reconnect active\n", remote, err)
			}
		}
		if len(cfg.DNSSeeds) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			resolved := p2p.ResolveDNSSeeds(ctx, nil, cfg.DNSSeeds, p2p.DefaultP2PPort)
			cancel()
			if len(resolved) == 0 {
				fmt.Fprintf(os.Stderr, "[WARN] [P2P] DNS seeds (%s) resolved 0 reachable addresses; check DNS or pass -peers <host:port>\n", strings.Join(cfg.DNSSeeds, ", "))
			} else {
				peer.AddPersistentPeers(resolved)
				for _, remote := range resolved {
					_ = peer.Connect(remote)
				}
			}
		}
		if len(cfg.Peers) > 0 || len(cfg.DNSSeeds) > 0 || cfg.P2PAddr != "" {
			peer.StartReconnectLoop(1*time.Second, 30*time.Second)
		}
		if node.ValidatorKey != nil && cfg.BFTInterval > 0 {
			node.StartBFTLoop(cfg.BFTInterval)
		}
	}

	if cfg.SynapseRelayURL != "" {
		node.StartSynapseRelay(cfg.SynapseRelayURL, cfg.SynapseToken, 20*time.Second)
	}

	initOK = true
	return node, nil
}

// BeginShutdown signals long-lived SSE streams, outbound relays, and blocking
// P2P consensus waits to exit immediately before Close() drains goroutines.
func (n *DevnetNode) BeginShutdown() {
	if n == nil {
		return
	}
	n.shutdownOnce.Do(func() {
		if n.shutdownCh != nil {
			close(n.shutdownCh)
		}
	})
	n.bftMu.Lock()
	cancel := n.synapseCancel
	n.synapseCancel = nil
	n.bftMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if n.Peer != nil {
		n.Peer.SignalClose()
	}
}

func (n *DevnetNode) setCloseStep(step string) {
	if n != nil {
		n.closeStep.Store(step)
	}
}

// CloseStep returns the last recorded shutdown phase inside Close(), used to
// report where shutdown stalled if the graceful timeout expires.
func (n *DevnetNode) CloseStep() string {
	if n == nil {
		return ""
	}
	if s, ok := n.closeStep.Load().(string); ok {
		return s
	}
	return ""
}

// Close shuts down SSE/relay/BFT loops, P2P TCP listener & timer callbacks,
// saves peers.dat, and releases any OS-enforced exclusive data-directory lock
// strictly last after all background writers have exited.
func (n *DevnetNode) Close() error {
	if n == nil {
		return nil
	}
	n.closeOnce.Do(func() {
		n.setCloseStep("signaling shutdown")
		n.BeginShutdown()
		n.setCloseStep("stopping BFT and relay loops")
		n.stopBFTLoop()
		var peerErr, lockErr error
		if n.Peer != nil {
			n.setCloseStep("closing P2P, BFT timers, and saving peers.dat")
			peerErr = n.Peer.Close()
		}
		if n.dirLock != nil {
			n.setCloseStep("releasing data-dir lock")
			lockErr = n.dirLock.Close()
		}
		n.closeErr = errors.Join(peerErr, lockErr)
		n.setCloseStep("done")
	})
	return n.closeErr
}

// FatalError returns the unrecoverable consensus error that stopped this node, if any.
// Reads strictly from the single authoritative FatalLatch shared with PeerNode and SignStateStore.
func (n *DevnetNode) FatalError() error {
	if n == nil || n.fatalLatch == nil {
		return nil
	}
	return n.fatalLatch.Err()
}

// FatalCh returns a channel closed immediately when an unrecoverable consensus
// commit error halts the node (Round-8 P0 #1 / Round-14 P0 #1).
func (n *DevnetNode) FatalCh() <-chan struct{} {
	if n == nil {
		return nil
	}
	return n.fatalCh
}

func (n *DevnetNode) recordFatalError(err error) {
	if n == nil || err == nil || n.fatalLatch == nil {
		return
	}
	n.fatalLatch.Latch(err)
}

// P2PAddr returns the active TCP listen address, or "" if P2P is disabled.
func (n *DevnetNode) P2PAddr() string {
	if n.Peer == nil {
		return ""
	}
	return n.Peer.Addr()
}

// PeerCount returns the number of currently connected P2P peers.
func (n *DevnetNode) PeerCount() int {
	if n.Peer == nil {
		return 0
	}
	return n.Peer.PeerCount()
}

// syncLineageLocked records any newly finalized ratcheted epochs into Lineage
// and exports their canonical .noe binaries to Disk if configured.
func (n *DevnetNode) syncLineageLocked() error {
	for n.recordedEpochs < n.Chain.EpochHistoryLen() {
		sum, ok := n.Chain.EpochSummaryAt(n.recordedEpochs)
		n.recordedEpochs++
		if !ok || sum == nil || !sum.Ratcheted || sum.WinnerAddr == nil {
			continue
		}
		newBrain := n.Chain.ActiveEpochBaseline()
		gas, _ := newBrain.Validate(n.Chain.Policy().Tier)
		winnerName := sum.WinnerAddr.Short()
		for name, a := range n.AccountAddrs {
			if a == *sum.WinnerAddr {
				winnerName = name
				break
			}
		}
		genIdx := len(n.Lineage)
		incLoss := sum.WinnerFullLoss + sum.DeltaLMicroNats
		incBpb := miner.MicroNatsToBitsPerByte(incLoss)
		winBpb := miner.MicroNatsToBitsPerByte(sum.WinnerFullLoss)
		n.Lineage = append(n.Lineage, BrainGeneration{
			Generation:             genIdx,
			Epoch:                  sum.Epoch,
			Name:                   newBrain.Name,
			Winner:                 winnerName,
			IncumbentLossMicroNats: incLoss,
			IncumbentBitsPerByte:   incBpb,
			LossMicroNats:          sum.WinnerFullLoss,
			BitsPerByte:            winBpb,
			DeltaLMicroNats:        sum.DeltaLMicroNats,
			DeltaLBitsPerByte:      incBpb - winBpb,
			GasPerToken:            gas,
			MemoryKiB:              float64(newBrain.Program.RegisterBytes()+newBrain.Weights.TotalBytes()) / 1024.0,
			ArchHash:               newBrain.ArchHash().Hex(),
			WeightRoot:             newBrain.WeightRoot().Hex(),
			MintedNOE:              noetsToNOE(sum.MintedNoets),
			Brain:                  newBrain,
		})
		if n.Disk != nil {
			if _, err := n.Disk.SaveBrainNOE(genIdx, newBrain); err != nil {
				return fmt.Errorf("save brain gen %d: %w", genIdx, err)
			}
		}
	}
	return nil
}

func (n *DevnetNode) recordBlockExamLocked(blk *ledger.Block) {
	if blk == nil || blk.ExamPayload == nil {
		return
	}
	n.CanaryExams[blk.Header.Epoch] = blk.ExamPayload.CanaryExam()
	n.FullExams[blk.Header.Epoch] = blk.ExamPayload.FullExam()
	n.examVersion++
}

// assembleExamPayloadOffConsensus runs strictly OUTSIDE consensus (proposer-side
// before proposing H_exam+1). Fetches live Atom feeds if configured (filtered
// strictly by PublishedUnix > hCommitTs per Phase A3) or falls back to the local
// devnet/offline corpus fixture, returning a self-contained BlockExamPayload.
func (n *DevnetNode) assembleExamPayloadOffConsensus(epoch uint64, hCommitTs int64, futureBlockHash ncrypto.Hash) (*ledger.BlockExamPayload, *miner.RealityBundle, error) {
	n.mu.RLock()
	netMode := n.Network.Mode
	feeds := make(map[string]string, len(n.RealityFeeds))
	for k, v := range n.RealityFeeds {
		feeds[k] = v
	}
	corpus := append([]byte(nil), n.RealityCorpus...)
	n.mu.RUnlock()

	return assembleExamPayload(context.Background(), netMode, feeds, corpus, epoch, hCommitTs, futureBlockHash)
}

func liveRealityPolicy(hCommitTs int64, sources, canaryLenDefault, fullLenDefault int) miner.RealityPolicy {
	rPolicy := miner.DefaultRealityPolicy(hCommitTs, 0, canaryLenDefault, fullLenDefault)
	if sources >= 2 {
		rPolicy.MinDistinctSources = 2
		if sources == 2 {
			rPolicy.MaxSourceShareBps = 5_500
		}
	} else {
		rPolicy.MinDistinctSources = 1
		rPolicy.MaxSourceShareBps = 10_000
	}
	return rPolicy
}

func assembleExamPayload(parent context.Context, netMode string, feeds map[string]string, corpus []byte, epoch uint64, hCommitTs int64, futureBlockHash ncrypto.Hash) (*ledger.BlockExamPayload, *miner.RealityBundle, error) {
	const fullLenDefault = 1536
	const canaryLenDefault = 192
	if netMode != NetworkDevnet && len(feeds) == 0 {
		// P0 #3: On testnet/mainnet, a node without configured -reality-feeds
		// MUST NOT propose an exam (and must never fall back to static text).
		return nil, nil, ErrRealityFeedsRequired
	}

	if len(feeds) > 0 && hCommitTs > 0 {
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		var arts []miner.RealityArtifact
		feedNames := make([]string, 0, len(feeds))
		for k := range feeds {
			feedNames = append(feedNames, k)
		}
		sort.Strings(feedNames)
		for _, src := range feedNames {
			url := strings.TrimSpace(feeds[src])
			if url == "" {
				continue
			}
			if fetched, ferr := miner.FetchLiveAtomFeed(ctx, src, url); ferr == nil {
				arts = append(arts, fetched...)
			}
		}
		cancel()

		rPolicy := liveRealityPolicy(hCommitTs, len(feedNames), canaryLenDefault, fullLenDefault)
		if bundle, berr := miner.AssembleLayer1RealityBundle(epoch, futureBlockHash, arts, rPolicy); berr == nil {
			if miner.VerifyRealityBundle(bundle, rPolicy) == nil {
				payload := ledger.ExamPayloadFromExams(fmt.Sprintf("ep%d-layer1-reality", epoch), bundle.CanaryExam, bundle.FullExam)
				return payload, bundle, nil
			}
		}
		// P0 #3 (Axiom 2): NEVER silently fall back to the static built-in corpus
		// when live RealityFeeds fail or yield insufficient post-cutoff material.
		// Returning nil signals a fail-safe stagnant epoch (0 NOE minted, bonds refunded).
		return nil, nil, nil
	}

	// Only offline local devnet fixtures without RealityFeeds use RealityCorpus;
	// testnet/mainnet already returned ErrRealityFeedsRequired above.
	if netMode != NetworkDevnet || len(corpus) == 0 {
		return nil, nil, nil
	}
	fullLen := fullLenDefault
	canaryLen := canaryLenDefault
	if len(corpus) < fullLen {
		fullLen = len(corpus)
	}
	if canaryLen > fullLen {
		canaryLen = fullLen
	}
	canary, full, err := miner.BuildPostCutoffExam(
		fmt.Sprintf("ep%d-reality", epoch),
		futureBlockHash,
		corpus,
		canaryLen,
		fullLen,
	)
	if err != nil {
		return nil, nil, err
	}
	return ledger.ExamPayloadFromExams(fmt.Sprintf("ep%d-reality", epoch), canary, full), nil, nil
}

// ProduceBlocks seals n consecutive Fast Layer blocks (1 <= n <= 50), persists
// them to disk if DataDir is set, broadcasts them to connected P2P peers, and
// records any newly ratcheted winning brain into the open Lineage registry.
func (n *DevnetNode) ProduceBlocks(count int) ([]*ledger.Block, error) {
	if count < 1 {
		count = 1
	}
	if count > 50 {
		count = 50
	}

	produced := make([]*ledger.Block, 0, count)
	for i := 0; i < count; i++ {
		// Phase A2: Assemble exam payload strictly OUTSIDE consensus and outside n.mu
		// lock when the next block to produce is height H_exam+1.
		n.mu.RLock()
		nextH := n.Chain.Height() + 1
		epBefore := n.Chain.ActiveEpochNumber()
		_, hCommit, hExam, _, _ := n.Chain.Schedule().Bounds(epBefore)
		tipHash := n.Chain.Tip().Hash()
		var hCommitTs int64
		if b, ok := n.Chain.BlockAt(hCommit); ok {
			hCommitTs = b.Header.TimestampUnix
		}
		n.mu.RUnlock()

		var examPayload *ledger.BlockExamPayload
		var newBundle *miner.RealityBundle
		if nextH == hExam+1 {
			var aerr error
			examPayload, newBundle, aerr = n.assembleExamPayloadOffConsensus(epBefore, hCommitTs, tipHash)
			if aerr != nil {
				return produced, aerr
			}
		}

		n.mu.Lock()
		peer := n.Peer
		if ferr := n.FatalError(); ferr != nil {
			n.mu.Unlock()
			return produced, ferr
		}
		if peer != nil && (peer.IsBFTHalted() || peer.FatalError() != nil) {
			ferr := peer.FatalError()
			if ferr == nil {
				ferr = p2p.ErrFatalConsensusStop
			}
			n.mu.Unlock()
			return produced, ferr
		}
		ts := n.BaseTime + int64(n.Chain.Height()+1)
		if prevTs := n.Chain.Tip().Header.TimestampUnix; prevTs > 0 && ts <= prevTs {
			ts = prevTs + 1
		}
		var blk *ledger.Block
		var prepared *ledger.Chain
		var err error
		if n.Chain.Validators() != nil {
			blk, prepared, err = n.prepareBFTBlockLocked(ts, examPayload)
		} else if n.Proposer == nil {
			err = ledger.ErrEmptyValidatorSet
		} else {
			blk, prepared, err = n.Chain.PrepareProducedBlockWithExam(n.Proposer, 0, ts, examPayload)
		}
		if err != nil {
			n.mu.Unlock()
			return produced, err
		}
		if serr := p2p.CheckProducedBlockSize(blk, n.Chain.ValidatorCount()); serr != nil {
			n.mu.Unlock()
			return produced, serr
		}
		// CometBFT ordering: persist exam bundle & block BEFORE advancing in-memory tip.
		var persistErr error
		if newBundle != nil && n.Disk != nil {
			if serr := n.Disk.SaveExamBundle(newBundle); serr != nil {
				persistErr = fmt.Errorf("%w: node disk SaveExamBundle at height %d: %w", p2p.ErrFatalConsensusStop, blk.Header.Height, serr)
			}
		}
		if persistErr == nil && n.Disk != nil {
			if werr := n.Disk.AppendBlock(blk); werr != nil {
				persistErr = fmt.Errorf("%w: node disk AppendBlock at height %d: %w", p2p.ErrFatalConsensusStop, blk.Header.Height, werr)
			}
		}
		if persistErr != nil {
			n.recordFatalError(persistErr)
			var wrapped error
			if peer != nil {
				wrapped = peer.LatchFatalStop(persistErr)
			}
			n.mu.Unlock()
			if peer != nil {
				peer.TriggerFatalConsensusStop(wrapped)
			}
			return produced, persistErr
		}
		n.Chain.CommitPreparedBlock(prepared)
		n.recordBlockExamLocked(blk)
		n.recordBlockTxsLocked(blk)
		if newBundle != nil {
			n.ExamBundles[epBefore] = newBundle
			n.examVersion++
		}
		if lerr := n.syncLineageLocked(); lerr != nil {
			persistErr = fmt.Errorf("%w: node disk SaveBrainNOE at height %d: %w", p2p.ErrFatalConsensusStop, blk.Header.Height, lerr)
			n.recordFatalError(persistErr)
			var wrapped error
			if peer != nil {
				wrapped = peer.LatchFatalStop(persistErr)
			}
			n.mu.Unlock()
			if peer != nil {
				peer.TriggerFatalConsensusStop(wrapped)
			}
			return produced, persistErr
		}
		n.publishCommittedSnapshotLocked()
		n.storeMempoolSnapshotLocked()
		n.mu.Unlock()

		if peer != nil {
			if newBundle != nil {
				_, _ = peer.PutExamBundle(newBundle)
				peer.BroadcastExamBundle(newBundle, nil)
			}
			peer.MarkSeen(blk.Hash())
			peer.BroadcastBlock(blk, nil)
		}
		produced = append(produced, blk.Clone())
	}
	return produced, nil
}

// SubmitSignedTx validates a client-signed ML-DSA-65 transaction (zero private
// keys sent over HTTP, zero node-hosted user accounts), admits it into the
// mempool, and gossips it across all connected P2P peers via MsgTx (0x0F).
//
// Round-9 P0 #2 / Round-11 P0 #3: Performs O(k log N) incremental snapshot
// maintenance under n.mu (k = mempool events processed, persistent Trie32
// updates + indexed min-heap eviction; never scanning the full mempool or
// copying txStatuses) and computes tx.ID() once before acquiring n.mu.
func (n *DevnetNode) SubmitSignedTx(tx *ledger.Tx) (int, error) {
	if tx == nil {
		return 0, errors.New("node: nil signed transaction")
	}
	txID := tx.ID()
	txIDHex := txID.Hex()
	txTypeStr := tx.Type.String()
	senderStr := tx.Sender.String()

	n.mu.Lock()
	defer n.mu.Unlock()

	switch tx.Type {
	case ledger.TxTransfer:
		total := tx.Amount + tx.Fee
		if total < tx.Amount || n.Chain.BalanceOf(tx.Sender) < total {
			return 0, fmt.Errorf("%w: balance=%.4f NOE, need=%.4f NOE (amount+fee)",
				ledger.ErrInsufficientFunds, noetsToNOE(n.Chain.BalanceOf(tx.Sender)), noetsToNOE(total))
		}
	case ledger.TxValidatorStake:
		total := tx.Amount + tx.Fee
		if total < tx.Amount || n.Chain.BalanceOf(tx.Sender) < total {
			return 0, fmt.Errorf("%w: balance=%.4f NOE, need=%.4f NOE (stake+fee); acquire >=100 NOE via zero-NOE micro-PoW mining first",
				ledger.ErrInsufficientFunds, noetsToNOE(n.Chain.BalanceOf(tx.Sender)), noetsToNOE(total))
		}
		newStake := n.Chain.ValidatorStakeOf(tx.Sender) + tx.Amount
		if newStake < tx.Amount || newStake < ledger.MinValidatorStakeNoets {
			return 0, fmt.Errorf("%w: total stake %.4f NOE < min %.0f NOE",
				ledger.ErrInsufficientStake, noetsToNOE(newStake), noetsToNOE(ledger.MinValidatorStakeNoets))
		}
	case ledger.TxValidatorUnstake:
		curStake := n.Chain.ValidatorStakeOf(tx.Sender)
		if curStake < tx.Amount {
			return 0, fmt.Errorf("%w: staked=%.4f NOE, requested=%.4f NOE",
				ledger.ErrInsufficientStakedAmount, noetsToNOE(curStake), noetsToNOE(tx.Amount))
		}
	}

	ep := n.Chain.ActiveEpochNumber()
	if err := n.Chain.SubmitTx(tx); err != nil {
		// Round-8 P0 #3 & Round-9 P0 #2: Never overwrite an already-included transaction
		// status with "rejected", and update mempoolSnapshot incrementally in O(1).
		if !n.isTxIncludedLocked(txID) {
			n.recordTxStatusLocked(txID, &TxStatusRecord{
				TxID:   txIDHex,
				Type:   txTypeStr,
				Sender: senderStr,
				Nonce:  tx.Nonce,
				Status: "rejected",
				Reason: err.Error(),
				Epoch:  ep,
			})
			n.storeMempoolSnapshotLocked()
		}
		fmt.Fprintf(os.Stderr, "[MEMPOOL] Rejected tx %s (%s, sender=%s, nonce=%d): %v\n",
			txID.Short(), txTypeStr, tx.Sender.Short(), tx.Nonce, err)
		return 0, err
	}
	pendingRec := TxStatusRecord{
		TxID:   txIDHex,
		Type:   txTypeStr,
		Sender: senderStr,
		Nonce:  tx.Nonce,
		Status: "pending",
		Epoch:  ep,
	}
	if !n.isTxIncludedLocked(txID) {
		n.recordTxStatusLocked(txID, &pendingRec)
	}
	n.storeMempoolSnapshotLocked()
	memCount := n.Chain.MempoolCount()
	if n.Peer != nil {
		go n.Peer.BroadcastTx(tx, nil)
	}
	return memCount, nil
}

const (
	maxTrackedTxStatuses = 1024
	maxRecentTxStatuses  = 50
)

func (n *DevnetNode) isTxIncludedLocked(id ncrypto.Hash) bool {
	if _, ok := n.txIndexTrie.Get(id); ok {
		return true
	}
	if n.Chain != nil {
		if _, ok := n.Chain.TxLocation(id); ok {
			return true
		}
	}
	if cur, ok := n.txStatuses[id]; ok && cur != nil && cur.Status == "included" {
		return true
	}
	return false
}

func (n *DevnetNode) recordTxStatusLocked(id ncrypto.Hash, rec *TxStatusRecord) {
	if n.txStatuses == nil {
		n.txStatuses = make(map[ncrypto.Hash]*TxStatusRecord)
	}
	if rec != nil && rec.Status != "included" && n.isTxIncludedLocked(id) {
		return
	}
	cp := *rec
	recPtr := &cp
	if _, exists := n.txStatuses[id]; !exists {
		if n.txStatusRingLen == maxTrackedTxStatuses {
			evict := n.txStatusRing[n.txStatusRingPos]
			delete(n.txStatuses, evict)
			n.txStatusesTrie = n.txStatusesTrie.Delete(evict)
		} else {
			n.txStatusRingLen++
		}
		n.txStatusRing[n.txStatusRingPos] = id
		n.txStatusRingPos = (n.txStatusRingPos + 1) % maxTrackedTxStatuses
	}
	n.txStatuses[id] = recPtr
	n.txStatusesTrie = n.txStatusesTrie.Set(id, recPtr)
	n.recentTxRing[n.recentTxRingPos] = recPtr
	n.recentTxRingPos = (n.recentTxRingPos + 1) % maxRecentTxStatuses
	if n.recentTxRingLen < maxRecentTxStatuses {
		n.recentTxRingLen++
	}
	n.recentTxStatusesDirty = true
}

func (n *DevnetNode) materializeRecentTxStatusesLocked() {
	if !n.recentTxStatusesDirty {
		return
	}
	n.recentTxStatusesDirty = false
	if n.recentTxRingLen == 0 {
		n.recentTxStatuses = nil
		return
	}
	out := make([]*TxStatusRecord, n.recentTxRingLen)
	for i := 0; i < n.recentTxRingLen; i++ {
		idx := (n.recentTxRingPos - 1 - i + maxRecentTxStatuses) % maxRecentTxStatuses
		out[i] = n.recentTxRing[idx]
	}
	n.recentTxStatuses = out
}

func (n *DevnetNode) recordBlockTxsLocked(blk *ledger.Block) {
	if blk == nil {
		return
	}
	blkHash := blk.Hash().Hex()
	for _, tx := range blk.Txs {
		txID := tx.ID()
		n.removeMempoolPendingLocked(txID)
		n.recordTxStatusLocked(txID, &TxStatusRecord{
			TxID:        txID.Hex(),
			Type:        tx.Type.String(),
			Sender:      tx.Sender.String(),
			Nonce:       tx.Nonce,
			Status:      "included",
			BlockHeight: blk.Header.Height,
			BlockHash:   blkHash,
			Epoch:       blk.Header.Epoch,
		})
	}
	if len(n.Chain.LastDroppedTxs) > 0 {
		n.recordDroppedTxsLocked("MEMPOOL", n.Chain.LastDroppedTxs)
	}
}

func (n *DevnetNode) recordDroppedTxsLocked(tag string, dropped []ledger.TxRejection) {
	for _, rej := range dropped {
		n.removeMempoolPendingLocked(rej.TxID)
		// Round-8 P0 #3: Never overwrite an already-included transaction status
		// (checks both the persistent txID index and recent txStatuses ring).
		if n.isTxIncludedLocked(rej.TxID) {
			continue
		}
		n.recordTxStatusLocked(rej.TxID, &TxStatusRecord{
			TxID:        rej.TxID.Hex(),
			Type:        rej.Type.String(),
			Sender:      rej.Sender.String(),
			Nonce:       rej.Nonce,
			Status:      "rejected",
			Reason:      rej.Reason,
			BlockHeight: rej.Height,
			Epoch:       rej.Epoch,
		})
		fmt.Fprintf(os.Stderr, "[%s] Dropped/evicted tx %s (%s, sender=%s, nonce=%d, height=#%d, epoch=%d): %s\n",
			tag, rej.TxID.Short(), rej.Type.String(), rej.Sender.Short(), rej.Nonce, rej.Height, rej.Epoch, rej.Reason)
	}
}

func (n *DevnetNode) keyPairByAddressLocked(addr ncrypto.Address) *ncrypto.KeyPair {
	if n.ValidatorKey != nil && n.ValidatorKey.Address == addr {
		return n.ValidatorKey
	}
	if n.Proposer != nil && n.Proposer.Address == addr {
		return n.Proposer
	}
	return nil
}

func (n *DevnetNode) prepareBFTBlockLocked(ts int64, examPayload *ledger.BlockExamPayload) (*ledger.Block, *ledger.Chain, error) {
	vs := n.Chain.Validators()
	nextH := n.Chain.Height() + 1
	sched, err := vs.ProposerForHeight(nextH, n.Chain.TipHash())
	if err != nil {
		return nil, nil, err
	}
	propKP := n.keyPairByAddressLocked(sched.Address)
	if propKP == nil {
		return nil, nil, fmt.Errorf("node: scheduled BFT proposer %s not held locally", sched.Address.Short())
	}
	signers := make([]*ncrypto.KeyPair, 0, len(vs.Validators))
	for _, v := range vs.Validators {
		if kp := n.keyPairByAddressLocked(v.Address); kp != nil {
			signers = append(signers, kp)
		}
	}
	return n.Chain.PrepareBFTBlockWithExam(propKP, signers, ts, examPayload)
}

func (n *DevnetNode) nextMempoolNonce(addr ncrypto.Address) uint64 {
	nonce := n.Chain.NextNonce(addr)
	for _, tx := range n.Chain.MempoolSnapshot() {
		if tx.Sender == addr {
			nonce++
		}
	}
	return nonce
}

func bytesToTokens(s string) []uint32 {
	b := []byte(s)
	out := make([]uint32, len(b))
	for i, ch := range b {
		out[i] = uint32(ch)
	}
	return out
}
