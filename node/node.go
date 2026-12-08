// Package node provides a zero-dependency local Noegesis Superintelligence Node
// hosting the live evolving 256-byte open-source brain (SPEC-001 TierDesktop),
// open external-miner Commit/Reveal HTTP APIs (.noe binary upload/download),
// live pure-integer inference, and the Superintelligence Evolution Studio UI.
package node

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

const DefaultBaseFee uint64 = 1_000 // 1,000 noets burned per fast-layer tx

var (
	ErrUnknownAccount = errors.New("node: unknown miner account")
	ErrUnknownBrain   = errors.New("node: unknown trainer preset")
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

type bountySecret struct {
	Suite *protocol.BountySuite
	Nonce [ncrypto.NonceSize]byte
}

// Config controls network mode, persistent disk storage, and multi-node TCP P2P sync.
type Config struct {
	Network         string   // "devnet" (default), "testnet" (zero-premine), or "mainnet" (zero-premine, 7d epoch)
	GenesisAnchor   string   // Optional public external timestamp/Bitcoin-blockhash anchor for fair-launch Block #0
	GenesisFile     string   // Optional verified genesis.json path (overrides Network & GenesisAnchor)
	NodeID          string
	DataDir         string
	P2PAddr         string
	P2PAdvertise       string            // Optional public/service host:port advertised to peers for PEX (e.g. seed1.noegesis.com:9090)
	Peers              []string
	DNSSeeds           []string          // Optional DNS seed hostnames (e.g. "seed1.noegesis.com:9090")
	RealityFeeds       map[string]string // Optional Layer 1 public Atom feeds (source -> https://...) fetched at H_exam
	RealityCutoffHours int               // Optional Arrow-of-Time lookback window in hours for RealityFeeds (default 168)
	ProtocolVersion    uint32            // Optional override for testing/version signaling (0 = p2p.CurrentProtocolVersion)
	MinPeerVersion     uint32            // Optional minimum accepted peer protocol version (0 = p2p.DefaultMinPeerVersion)
	ClientVersion      string            // Optional client version string ("" = p2p.CurrentClientVersion)
	ValidatorKeyFile       string        // Optional local ML-DSA-65 validator key file (noegesis-wallet JSON or 64-hex seed)
	ValidatorSeed          string        // Optional deterministic validator seed label (devnet or AllowInsecureDemoSeeds ONLY)
	BFTCommitteeFile       string        // Optional public-key-only BFT committee JSON path
	BFTCommitteeSeeds      []string      // Optional deterministic BFT committee seed labels (devnet or AllowInsecureDemoSeeds ONLY)
	AllowInsecureDemoSeeds bool          // Explicit opt-in for local-only demo label seeds on testnet/mainnet (NEVER use in production)
	BFTInterval            time.Duration // Optional autonomous cross-process BFT proposer tick interval (e.g. 2s)
	DynamicStakedBFT       bool          // Optional permissionless TxValidatorStake BFT activation
	SynapseRelayURL    string            // Optional outbound Synapse Pulse relay URL (e.g. https://noegesis.com/synapse/ingest)
	SynapseToken       string            // Optional Bearer token for Synapse Pulse relay publishing
}

// DevnetNode runs a living Noegesis open-superintelligence node.
type DevnetNode struct {
	mu         sync.RWMutex
	Network    NetworkSpec
	CorpusRoot ncrypto.Hash
	Chain      *ledger.Chain
	Proposer   *ncrypto.KeyPair
	Accounts   map[string]*ncrypto.KeyPair
	AccOrder   []string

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
	Store *storage.CASStore

	// Optional crash-safe disk WAL (<DataDir>/blocks.log + brains/*.noe) and P2P peer
	Disk           *DiskStore
	Identity       *ncrypto.P2MRAccount
	IdentityPath   string
	Peer           *p2p.PeerNode
	ValidatorKey   *ncrypto.KeyPair
	bftMu          sync.Mutex
	bftStop        chan struct{}
	synapseStop    chan struct{}
	bftWG          sync.WaitGroup
	recordedEpochs int

	// Layer 3 NOE-escrowed market bounties (Compression + Functional ExactMatch)
	Bounties      *protocol.BountyMarket
	BountyOrder   []uint64
	NextBountyID  uint64
	BountySecrets map[uint64]bountySecret

	// Evolutionary lineage of permanently open-sourced brains
	Lineage []BrainGeneration

	// Off-chain miner secret store for one-click studio trainers
	Pending map[string]*PendingSubmission

	BaseTime int64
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

const fallbackTrainText = `Noegesis: A Peer-to-Peer Perpetually Evolving Superintelligence.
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

// NewDevnetNode initializes an ephemeral in-memory 256-byte open-superintelligence node.
func NewDevnetNode() (*DevnetNode, error) {
	return NewDevnetNodeWithConfig(Config{})
}

// NewDevnetNodeWithConfig initializes a living 256-byte open-superintelligence node
// with optional network mode (devnet/testnet/mainnet), crash-safe disk persistence
// (DataDir), and multi-node TCP P2P sync (P2PAddr/Peers).
func NewDevnetNodeWithConfig(cfg Config) (*DevnetNode, error) {
	expectedGenesisHex := ""
	if cfg.GenesisFile != "" {
		gSpec, err := LoadGenesisFile(cfg.GenesisFile)
		if err != nil {
			return nil, err
		}
		cfg.Network = gSpec.Network
		cfg.GenesisAnchor = gSpec.ExternalAnchor
		expectedGenesisHex = gSpec.GenesisHash
	}

	netSpec, err := ResolveNetwork(cfg.Network)
	if err != nil {
		return nil, err
	}

	var proposer *ncrypto.KeyPair
	if cfg.GenesisAnchor != "" {
		proposer, err = deriveFairLaunchProposer(netSpec.NetworkID, cfg.GenesisAnchor)
	} else {
		proposer, err = devnetKey(netSpec.ProposerKey)
	}
	if err != nil {
		return nil, err
	}

	var names []string
	accounts := make(map[string]*ncrypto.KeyPair)
	genesisBalances := make(map[ncrypto.Address]uint64)
	if !netSpec.ZeroPremine {
		// Devnet-only ergonomic test accounts. Testnet & Mainnet strictly enforce
		// TotalGenesis = 0 NOE (zero premine, zero team/founder allocation).
		names = []string{"Alice", "Carol", "PyTorchMiner", "Spammer", "VerifierBob"}
		for _, n := range names {
			kp, err := devnetKey(n)
			if err != nil {
				return nil, err
			}
			accounts[n] = kp
			genesisBalances[kp.Address] = 1_000 * protocol.NoetsPerNOE
		}
	}

	var ds *DiskStore
	if cfg.DataDir != "" {
		ds, err = OpenDiskStore(cfg.DataDir)
		if err != nil {
			return nil, err
		}
	}

	identity, identityPath, err := ds.LoadOrCreateNodeIdentity()
	if err != nil {
		return nil, err
	}

	var trainCorpus, realityCorpus []byte
	if netSpec.Mode == NetworkDevnet {
		trainCorpus = loadCorpusOrFallback(
			[]string{"WHITEPAPER.md", "../WHITEPAPER.md"},
			fallbackTrainText,
		)
		initialReality := loadCorpusOrFallback(
			[]string{"spec/SPEC-001-DETERMINISTIC-VM.md", "../spec/SPEC-001-DETERMINISTIC-VM.md"},
			fallbackRealityText,
		)
		realityCorpus, err = ds.LoadOrSaveRealityCorpus(initialReality)
		if err != nil {
			return nil, err
		}
	} else {
		// Testnet & Mainnet NEVER depend on process working directory (CWD):
		// canonical corpus is compiled into the binary and content-addressed.
		trainCorpus = CanonicalTrainCorpus()
		realityCorpus = CanonicalRealityCorpus()
	}

	policy := protocol.NichePolicy{
		Tier:                      evalvm.TierDesktop,
		WeightBps:                 3_500, // 35% Desktop niche share
		AlphaDenom:                protocol.DefaultAlphaDenom,
		MinBreakthroughMicroNats:  20_000,  // 0.02 nats minimum breakthrough
		RefBreakthroughMicroNats:  500_000, // 0.50 nats full-envelope leap
		CanarySpamMarginMicroNats: 150_000,
		MinBondNoets:              100 * protocol.NoetsPerNOE,
		ChallengeBondNoets:        50 * protocol.NoetsPerNOE,
		NonRevealPenaltyBps:       5_000,
	}

	genesisBrain := miner.NewByteUniformBrain()
	node := &DevnetNode{
		Network:       netSpec,
		CorpusRoot:    CorpusHash(realityCorpus),
		Proposer:      proposer,
		Accounts:      accounts,
		AccOrder:      names,
		TrainCorpus:   trainCorpus,
		RealityCorpus: realityCorpus,
		Disk:          ds,
		Identity:      identity,
		IdentityPath:  identityPath,
		CanaryExams:   make(map[uint64]*evalvm.Exam),
		FullExams:     make(map[uint64]*evalvm.Exam),
		ExamBundles:   make(map[uint64]*miner.RealityBundle),
		RealityFeeds:  cfg.RealityFeeds,
		Pending:       make(map[string]*PendingSubmission),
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

	cutoffHours := cfg.RealityCutoffHours
	if cutoffHours <= 0 {
		cutoffHours = 168
	}
	examProvider := func(epoch uint64, futureBlockHash ncrypto.Hash) (*evalvm.Exam, *evalvm.Exam, error) {
		fullLen := 1536
		canaryLen := 192

		// 1. Check persisted historical Layer 1 bundle first so offline cold WAL replay is 100% bit-exact!
		if cached, ok := node.Disk.LoadExamBundle(epoch, futureBlockHash); ok {
			node.CanaryExams[epoch] = cached.CanaryExam
			node.FullExams[epoch] = cached.FullExam
			node.ExamBundles[epoch] = cached
			if node.Peer != nil {
				_, _ = node.Peer.PutExamBundle(cached)
			}
			return cached.CanaryExam, cached.FullExam, nil
		}

		// 2. Check P2P-synced canonical Layer 1 RealityBundle (received via FIFO prefetch,
		// proactive MsgExamBundle gossip, or on-demand MsgGetExamBundle pull) so all peers
		// converge on the exact same ExamRoot even if external HTTP feeds drift across pull times.
		if node.Peer != nil {
			synced, ok := node.Peer.GetExamBundle(epoch, futureBlockHash)
			if !ok {
				synced, ok = node.Peer.FetchExamBundleFromPeers(epoch, futureBlockHash)
			}
			if ok && synced != nil {
				node.CanaryExams[epoch] = synced.CanaryExam
				node.FullExams[epoch] = synced.FullExam
				node.ExamBundles[epoch] = synced
				_ = node.Disk.SaveExamBundle(synced)
				return synced.CanaryExam, synced.FullExam, nil
			}
		}

		// 3. If live Layer 1 public Atom feeds are configured, fetch & assemble a verified multi-source bundle
		if len(node.RealityFeeds) > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			var arts []miner.RealityArtifact
			feedNames := make([]string, 0, len(node.RealityFeeds))
			for k := range node.RealityFeeds {
				feedNames = append(feedNames, k)
			}
			sort.Strings(feedNames)
			for _, src := range feedNames {
				url := strings.TrimSpace(node.RealityFeeds[src])
				if url == "" {
					continue
				}
				if fetched, ferr := miner.FetchLiveAtomFeed(ctx, src, url); ferr == nil {
					arts = append(arts, fetched...)
				}
			}
			cancel()

			// Derive Arrow-of-Time cutoff deterministically from the H_exam block timestamp
			// (never wall-clock time.Now()) so validators fetching feeds at slightly different
			// instants compute identical CutoffUnix.
			anchorUnix := time.Now().Unix()
			if node.Chain != nil && len(node.Chain.Blocks) > 0 && node.Chain.Tip().Hash() == futureBlockHash {
				anchorUnix = node.Chain.Tip().Header.TimestampUnix
			}
			cutoffUnix := anchorUnix - int64(cutoffHours)*3600
			rPolicy := miner.DefaultRealityPolicy(cutoffUnix, 0, canaryLen, fullLen)
			if len(feedNames) >= 2 {
				rPolicy.MinDistinctSources = 2
				if len(feedNames) == 2 {
					rPolicy.MaxSourceShareBps = 5_500 // 55% cap for 2-feed deployments
				}
			} else {
				rPolicy.MinDistinctSources = 1
				rPolicy.MaxSourceShareBps = 10_000
			}
			if bundle, berr := miner.AssembleLayer1RealityBundle(epoch, futureBlockHash, arts, rPolicy); berr == nil {
				if miner.VerifyRealityBundle(bundle, rPolicy) == nil {
					node.CanaryExams[epoch] = bundle.CanaryExam
					node.FullExams[epoch] = bundle.FullExam
					node.ExamBundles[epoch] = bundle
					_ = node.Disk.SaveExamBundle(bundle)
					if node.Peer != nil {
						_, _ = node.Peer.PutExamBundle(bundle)
						go node.Peer.BroadcastExamBundle(bundle, nil)
					}
					return bundle.CanaryExam, bundle.FullExam, nil
				}
			}
		}

		// 4. Deterministic canonical fallback corpus
		if len(node.RealityCorpus) < fullLen {
			fullLen = len(node.RealityCorpus)
		}
		if canaryLen > fullLen {
			canaryLen = fullLen
		}
		canary, full, err := miner.BuildPostCutoffExam(
			fmt.Sprintf("ep%d-reality", epoch),
			futureBlockHash,
			node.RealityCorpus,
			canaryLen,
			fullLen,
		)
		if err != nil {
			return nil, nil, err
		}
		node.CanaryExams[epoch] = canary
		node.FullExams[epoch] = full
		return canary, full, nil
	}

	chain, err := ledger.NewChain(
		netSpec.Schedule,
		policy,
		proposer,
		genesisBalances,
		genesisBrain,
		examProvider,
	)
	if err != nil {
		return nil, err
	}
	chain.ExamRootLookup = func(ep uint64) (ncrypto.Hash, bool) {
		if b, ok := node.ExamBundles[ep]; ok && b != nil && !b.ExamRoot.IsZero() {
			return b.ExamRoot, true
		}
		return ncrypto.Hash{}, false
	}
	if expectedGenesisHex != "" && chain.Blocks[0].Hash().Hex() != expectedGenesisHex {
		return nil, fmt.Errorf("%w: booted genesis=%s != genesis.json=%s",
			ErrGenesisFileMismatch, chain.Blocks[0].Hash().Hex(), expectedGenesisHex)
	}
	cas := storage.NewCASStore()
	if err := chain.EnableDAS(cas, 4); err != nil {
		return nil, err
	}
	node.Chain = chain
	node.Store = cas
	node.Bounties = protocol.NewBountyMarket(chain.Ledger)
	node.BountySecrets = make(map[uint64]bountySecret)

	// P0-1 security invariant: NEVER allow publicly derivable label-based validator
	// seeds on testnet/mainnet unless explicitly opting into local demo mode.
	if netSpec.Mode != NetworkDevnet && (cfg.ValidatorSeed != "" || len(cfg.BFTCommitteeSeeds) > 0) {
		if !cfg.AllowInsecureDemoSeeds {
			return nil, fmt.Errorf("node: deterministic label validator seeds (-validator-seed / NOEGESIS_VALIDATOR_SEED / -bft-committee-seeds) are forbidden on %s because anyone can derive the private key from public labels; generate 0600 wallets via `noegesis-wallet keygen` and use -validator-key + -bft-committee (or pass -allow-insecure-demo-seeds strictly for local single-machine demos)", netSpec.Mode)
		}
		fmt.Fprintf(os.Stderr, "[SECURITY WARNING] -allow-insecure-demo-seeds enabled on %s — LOCAL DEMO ONLY! Validator private keys are derivable from public labels.\n", netSpec.Mode)
	}

	// Load optional local BFT validator signing key and public BFT committee BEFORE WAL replay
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
	if cfg.BFTCommitteeFile != "" {
		vs, err := LoadBFTCommitteeFile(cfg.BFTCommitteeFile)
		if err != nil {
			return nil, err
		}
		chain.EnableBFT(vs)
	} else if len(cfg.BFTCommitteeSeeds) > 0 {
		vs, err := BuildBFTCommitteeFromSeeds(cfg.BFTCommitteeSeeds, 100*protocol.NoetsPerNOE)
		if err != nil {
			return nil, err
		}
		chain.EnableBFT(vs)
	}
	if cfg.DynamicStakedBFT {
		chain.EnableDynamicStakedBFT()
	}

	// Deterministically replay any prior persisted blocks from Genesis
	if ds != nil {
		_, _ = ds.SaveBrainNOE(0, genesisBrain)

		persisted, err := ds.LoadBlocks()
		if err != nil {
			return nil, err
		}
		for _, blk := range persisted {
			if err := node.Chain.ApplyBlock(blk); err != nil {
				return nil, fmt.Errorf("node: replay persisted block %d: %w", blk.Header.Height, err)
			}
			node.syncLineageLocked()
		}
	}

	// Start optional TCP P2P networking and dial configured static + DNS seed peers
	if cfg.P2PAddr != "" || len(cfg.Peers) > 0 || len(cfg.DNSSeeds) > 0 {
		nodeID := cfg.NodeID
		if nodeID == "" {
			nodeID = "noegesis-node"
		}
		peer := p2p.NewPeerNodeWithLock(nodeID, node.Chain, &node.mu)
		peer.AdvertiseAddr = cfg.P2PAdvertise
		peer.SetProtocolIdentity(netSpec.NetworkID, cfg.ProtocolVersion, cfg.MinPeerVersion, cfg.ClientVersion)
		if node.ValidatorKey != nil {
			peer.SetValidatorKey(node.ValidatorKey)
		}
		peer.OnUpgradeSignal = func(st p2p.UpgradeStatus) {
			fmt.Fprintf(os.Stderr, "\n[NOEGESIS P2P ADVISORY] %s\n\n", st.Notice)
		}
		peer.OnExamBundle = func(b *miner.RealityBundle) {
			if b == nil {
				return
			}
			node.mu.Lock()
			if _, exists := node.ExamBundles[b.Epoch]; !exists {
				node.ExamBundles[b.Epoch] = b
				node.CanaryExams[b.Epoch] = b.CanaryExam
				node.FullExams[b.Epoch] = b.FullExam
				// If this node previously fell back to local RealityCorpus at H_exam while a peer
				// was still fetching live external feeds, upgrade ActiveEpoch before H_exam+1 commits.
				if node.Chain != nil && node.Chain.ActiveEpoch.Epoch == b.Epoch {
					_ = node.Chain.OverrideActiveExam(b.FutureBlockHash, b.CanaryExam, b.FullExam, b.ExamRoot)
				}
			}
			disk := node.Disk
			node.mu.Unlock()
			if disk != nil {
				_ = disk.SaveExamBundle(b)
			}
		}
		peer.OnCanonicalExamAdopted = func(b *miner.RealityBundle) {
			if b == nil {
				return
			}
			node.mu.Lock()
			node.ExamBundles[b.Epoch] = b
			node.CanaryExams[b.Epoch] = b.CanaryExam
			node.FullExams[b.Epoch] = b.FullExam
			disk := node.Disk
			node.mu.Unlock()
			if disk != nil {
				_ = disk.SaveExamBundle(b)
			}
		}
		peer.OnBlockApplied = func(blk *ledger.Block) {
			node.mu.Lock()
			defer node.mu.Unlock()
			if node.Disk != nil {
				_ = node.Disk.AppendBlock(blk)
			}
			node.syncLineageLocked()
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
				fmt.Fprintf(os.Stderr, "[P2P] DNS seeds (%s) resolved 0 reachable addresses; check DNS or pass -peers <host:port>\n", strings.Join(cfg.DNSSeeds, ", "))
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

	return node, nil
}

// Close shuts down the autonomous BFT loop and optional P2P TCP listener cleanly.
func (n *DevnetNode) Close() error {
	n.stopBFTLoop()
	if n.Peer != nil {
		return n.Peer.Close()
	}
	return nil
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
func (n *DevnetNode) syncLineageLocked() {
	for n.recordedEpochs < len(n.Chain.EpochHistory) {
		sum := n.Chain.EpochHistory[n.recordedEpochs]
		n.recordedEpochs++
		if !sum.Ratcheted || sum.WinnerAddr == nil {
			continue
		}
		newBrain := n.Chain.ActiveEpoch.Baseline
		gas, _ := newBrain.Validate(n.Chain.Policy.Tier)
		winnerName := sum.WinnerAddr.Short()
		for name, kp := range n.Accounts {
			if kp.Address == *sum.WinnerAddr {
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
			_, _ = n.Disk.SaveBrainNOE(genIdx, newBrain)
		}
	}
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
		n.mu.Lock()
		ts := n.BaseTime + int64(n.Chain.Height()+1)
		epBefore := n.Chain.ActiveEpoch.Epoch
		_, hadBundleBefore := n.ExamBundles[epBefore]
		var blk *ledger.Block
		var err error
		if n.Chain.Validators != nil {
			blk, err = n.produceBFTBlockLocked(ts)
		} else {
			blk, err = n.Chain.ProduceBlock(n.Proposer, ts)
		}
		if err != nil {
			n.mu.Unlock()
			return produced, err
		}
		var newBundle *miner.RealityBundle
		if !hadBundleBefore {
			if b, ok := n.ExamBundles[epBefore]; ok && b != nil {
				newBundle = b
			}
		}
		if n.Disk != nil {
			if werr := n.Disk.AppendBlock(blk); werr != nil {
				n.mu.Unlock()
				return produced, werr
			}
		}
		n.syncLineageLocked()
		peer := n.Peer
		n.mu.Unlock()

		if peer != nil {
			if newBundle != nil {
				_, _ = peer.PutExamBundle(newBundle)
				// Broadcast canonical Layer 1 ExamBundle on the same FIFO TCP stream BEFORE
				// broadcasting the H_exam block so peers hold the exact ExamRoot prior to ApplyBlock.
				peer.BroadcastExamBundle(newBundle, nil)
			}
			peer.MarkSeen(blk.Hash())
			peer.BroadcastBlock(blk, nil)
		}
		produced = append(produced, blk)
	}
	return produced, nil
}

// SubmitSignedTx validates a client-signed ML-DSA-65 transaction (zero private
// keys sent over HTTP, zero node-hosted user accounts), admits it into the
// mempool, and gossips it across all connected P2P peers via MsgTx (0x0F).
func (n *DevnetNode) SubmitSignedTx(tx *ledger.Tx) (int, error) {
	if tx == nil {
		return 0, errors.New("node: nil signed transaction")
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	switch tx.Type {
	case ledger.TxTransfer:
		total := tx.Amount + tx.Fee
		if total < tx.Amount || n.Chain.Ledger.Balances[tx.Sender] < total {
			return 0, fmt.Errorf("%w: balance=%.4f NOE, need=%.4f NOE (amount+fee)",
				ledger.ErrInsufficientFunds, noetsToNOE(n.Chain.Ledger.Balances[tx.Sender]), noetsToNOE(total))
		}
	case ledger.TxValidatorStake:
		total := tx.Amount + tx.Fee
		if total < tx.Amount || n.Chain.Ledger.Balances[tx.Sender] < total {
			return 0, fmt.Errorf("%w: balance=%.4f NOE, need=%.4f NOE (stake+fee); acquire >=100 NOE via zero-NOE micro-PoW mining first",
				ledger.ErrInsufficientFunds, noetsToNOE(n.Chain.Ledger.Balances[tx.Sender]), noetsToNOE(total))
		}
		newStake := n.Chain.ValidatorStakes[tx.Sender] + tx.Amount
		if newStake < tx.Amount || newStake < ledger.MinValidatorStakeNoets {
			return 0, fmt.Errorf("%w: total stake %.4f NOE < min %.0f NOE",
				ledger.ErrInsufficientStake, noetsToNOE(newStake), noetsToNOE(ledger.MinValidatorStakeNoets))
		}
	case ledger.TxValidatorUnstake:
		curStake := n.Chain.ValidatorStakes[tx.Sender]
		if curStake < tx.Amount {
			return 0, fmt.Errorf("%w: staked=%.4f NOE, requested=%.4f NOE",
				ledger.ErrInsufficientStakedAmount, noetsToNOE(curStake), noetsToNOE(tx.Amount))
		}
	}

	if err := n.Chain.SubmitTx(tx); err != nil {
		return 0, err
	}
	memCount := len(n.Chain.Mempool)
	if n.Peer != nil {
		go n.Peer.BroadcastTx(tx, nil)
	}
	return memCount, nil
}

func (n *DevnetNode) keyPairByAddressLocked(addr ncrypto.Address) *ncrypto.KeyPair {
	if n.Proposer != nil && n.Proposer.Address == addr {
		return n.Proposer
	}
	for _, name := range n.AccOrder {
		if kp := n.Accounts[name]; kp != nil && kp.Address == addr {
			return kp
		}
	}
	return nil
}

func (n *DevnetNode) produceBFTBlockLocked(ts int64) (*ledger.Block, error) {
	vs := n.Chain.Validators
	nextH := n.Chain.Height() + 1
	sched := vs.ProposerForHeight(nextH, n.Chain.Tip().Hash())
	propKP := n.keyPairByAddressLocked(sched.Address)
	if propKP == nil {
		return nil, fmt.Errorf("node: scheduled BFT proposer %s not held locally", sched.Address.Short())
	}
	signers := make([]*ncrypto.KeyPair, 0, len(vs.Validators))
	for _, v := range vs.Validators {
		if kp := n.keyPairByAddressLocked(v.Address); kp != nil {
			signers = append(signers, kp)
		}
	}
	return n.Chain.ProduceBFTBlock(propKP, signers, ts)
}

// StakeValidator submits an authenticated TxValidatorStake for a named local
// account and seals 1 block so the bonded validator enters the live BFT committee.
func (n *DevnetNode) StakeValidator(accountName string, amountNoets uint64) (*ledger.Tx, error) {
	n.mu.Lock()
	kp, ok := n.Accounts[accountName]
	if !ok {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrUnknownAccount, accountName)
	}
	nonce := n.Chain.NextNonce(kp.Address)
	tx, err := ledger.NewValidatorStakeTx(kp, amountNoets, DefaultBaseFee, nonce)
	if err != nil {
		n.mu.Unlock()
		return nil, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		n.mu.Unlock()
		return nil, err
	}
	peer := n.Peer
	n.mu.Unlock()
	if peer != nil {
		go peer.BroadcastTx(tx, nil)
	}
	if _, err := n.ProduceBlocks(1); err != nil {
		return nil, err
	}
	return tx, nil
}

// UnstakeValidator submits an authenticated TxValidatorUnstake for a named local
// account and seals 1 block to release bonded validator stake back to liquid balance.
func (n *DevnetNode) UnstakeValidator(accountName string, amountNoets uint64) (*ledger.Tx, error) {
	n.mu.Lock()
	kp, ok := n.Accounts[accountName]
	if !ok {
		n.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrUnknownAccount, accountName)
	}
	nonce := n.Chain.NextNonce(kp.Address)
	tx, err := ledger.NewValidatorUnstakeTx(kp, amountNoets, DefaultBaseFee, nonce)
	if err != nil {
		n.mu.Unlock()
		return nil, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		n.mu.Unlock()
		return nil, err
	}
	peer := n.Peer
	n.mu.Unlock()
	if peer != nil {
		go peer.BroadcastTx(tx, nil)
	}
	if _, err := n.ProduceBlocks(1); err != nil {
		return nil, err
	}
	return tx, nil
}

// SubmitExternalCommit allows ANY external miner (Python/PyTorch/Rust/Go/Agent)
// to anchor a blind commitment hash before H_commit without revealing weights.
func (n *DevnetNode) SubmitExternalCommit(minerName string, archHash, weightRoot ncrypto.Hash, nonce [ncrypto.NonceSize]byte) (ncrypto.Hash, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	kp, ok := n.Accounts[minerName]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownAccount, minerName)
	}
	return n.submitCommitLocked(kp, archHash, weightRoot, nonce)
}

// SubmitExternalCommitWithKey anchors a standard NOE-bonded blind commitment
// using an arbitrary external ML-DSA-65 miner keypair (e.g. after minting NOE on testnet/mainnet).
func (n *DevnetNode) SubmitExternalCommitWithKey(kp *ncrypto.KeyPair, archHash, weightRoot ncrypto.Hash, nonce [ncrypto.NonceSize]byte) (ncrypto.Hash, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.submitCommitLocked(kp, archHash, weightRoot, nonce)
}

func (n *DevnetNode) submitCommitLocked(kp *ncrypto.KeyPair, archHash, weightRoot ncrypto.Hash, nonce [ncrypto.NonceSize]byte) (ncrypto.Hash, error) {
	ep := n.Chain.ActiveEpoch.Epoch
	tier := n.Chain.Policy.Tier.TierID

	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  kp.Address,
		Tier:       tier,
		Epoch:      ep,
		ArchHash:   archHash,
		WeightRoot: weightRoot,
		Nonce:      nonce,
	})
	sc, err := ncrypto.SignCommitment(kp, tier, ep, n.Chain.Policy.MinBondNoets, commitHash)
	if err != nil {
		return ncrypto.Hash{}, err
	}
	tx, err := ledger.NewCommitTx(kp, sc, DefaultBaseFee, n.nextMempoolNonce(kp.Address))
	if err != nil {
		return ncrypto.Hash{}, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		return ncrypto.Hash{}, err
	}
	if n.Peer != nil {
		go n.Peer.BroadcastTx(tx, nil)
	}
	return tx.ID(), nil
}

// SubmitBootstrapCommitWithKey admits a zero-NOE-bond, zero-fee adaptive micro-PoW
// commitment for an arbitrary miner under the permanent per-epoch bounded free-entry
// quota (max 8 slots/epoch, +1 bit exponential ramp per slot). If powNonce is nil,
// a valid anti-Sybil ticket is mined automatically; otherwise powNonce is verified strictly.
func (n *DevnetNode) SubmitBootstrapCommitWithKey(
	kp *ncrypto.KeyPair,
	archHash, weightRoot ncrypto.Hash,
	nonce [ncrypto.NonceSize]byte,
	powNonce *uint64,
) (txID ncrypto.Hash, ticket protocol.GenesisTicket, diffBits uint8, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	baseBits := n.Chain.BootstrapDifficultyBits
	if baseBits == 0 {
		baseBits = ledger.DefaultBootstrapDifficultyBits
	}
	// Account for any free-slot commits already queued in mempool for this epoch
	pendingFree := 0
	for _, tx := range n.Chain.Mempool {
		if tx.Type == ledger.TxBootstrapCommit {
			pendingFree++
		}
	}
	if n.Chain.ActiveEpoch.FreeSlotsUsed+pendingFree >= protocol.MaxFreeEntrySlotsPerEpoch {
		return ncrypto.Hash{}, protocol.GenesisTicket{}, 0, protocol.ErrFreeSlotsExhausted
	}
	reqBits, _, err := n.Chain.ActiveEpoch.RequiredFreeEntryDifficulty(baseBits)
	if err != nil {
		return ncrypto.Hash{}, protocol.GenesisTicket{}, 0, err
	}
	if int(reqBits)+pendingFree > 255 {
		diffBits = 255
	} else {
		diffBits = reqBits + uint8(pendingFree)
	}

	ep := n.Chain.ActiveEpoch.Epoch
	tier := n.Chain.Policy.Tier.TierID

	commitHash := ncrypto.ComputeCommitment(ncrypto.CommitmentPayload{
		MinerAddr:  kp.Address,
		Tier:       tier,
		Epoch:      ep,
		ArchHash:   archHash,
		WeightRoot: weightRoot,
		Nonce:      nonce,
	})

	if powNonce != nil {
		ticket = protocol.GenesisTicket{
			MinerAddr:  kp.Address,
			Epoch:      ep,
			Tier:       tier,
			CommitHash: commitHash,
			PowNonce:   *powNonce,
		}
		if !protocol.VerifyGenesisTicket(ticket, diffBits) {
			return ncrypto.Hash{}, protocol.GenesisTicket{}, diffBits, protocol.ErrInvalidGenesisTicket
		}
	} else {
		ticket = protocol.MineGenesisTicket(kp.Address, ep, tier, commitHash, diffBits)
	}

	sc, err := ncrypto.SignCommitment(kp, tier, ep, 0, commitHash)
	if err != nil {
		return ncrypto.Hash{}, protocol.GenesisTicket{}, diffBits, err
	}
	tx, err := ledger.NewBootstrapCommitTx(kp, sc, &ticket, 0, n.nextMempoolNonce(kp.Address))
	if err != nil {
		return ncrypto.Hash{}, protocol.GenesisTicket{}, diffBits, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		return ncrypto.Hash{}, protocol.GenesisTicket{}, diffBits, err
	}
	if n.Peer != nil {
		go n.Peer.BroadcastTx(tx, nil)
	}
	return tx.ID(), ticket, diffBits, nil
}

// SubmitExternalReveal accepts a compiled .noe brain binary trained off-chain
// (e.g. from PyTorch/Python/CUDA), decodes it, computes its exact SPEC-001
// Loss_int64 & TraceRoot on the current post-cutoff exam, signs the reveal, and
// queues it into the active epoch Reveal window!
func (n *DevnetNode) SubmitExternalReveal(minerName string, brainNOE []byte, nonce [ncrypto.NonceSize]byte) (txID ncrypto.Hash, canaryLoss, fullLoss int64, err error) {
	brain, err := miner.DecodeBrain(brainNOE)
	if err != nil {
		return ncrypto.Hash{}, 0, 0, err
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	kp, ok := n.Accounts[minerName]
	if !ok {
		return ncrypto.Hash{}, 0, 0, fmt.Errorf("%w: %s", ErrUnknownAccount, minerName)
	}
	return n.submitExternalRevealLocked(kp, brain, nonce)
}

// SubmitExternalRevealWithKey reveals a compiled .noe brain using an arbitrary
// external ML-DSA-65 miner keypair (works with 0 NOE during the zero-premine
// Genesis bootstrap window).
func (n *DevnetNode) SubmitExternalRevealWithKey(kp *ncrypto.KeyPair, brainNOE []byte, nonce [ncrypto.NonceSize]byte) (txID ncrypto.Hash, canaryLoss, fullLoss int64, err error) {
	brain, err := miner.DecodeBrain(brainNOE)
	if err != nil {
		return ncrypto.Hash{}, 0, 0, err
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	return n.submitExternalRevealLocked(kp, brain, nonce)
}

func (n *DevnetNode) submitExternalRevealLocked(kp *ncrypto.KeyPair, brain *evalvm.Brain, nonce [ncrypto.NonceSize]byte) (txID ncrypto.Hash, canaryLoss, fullLoss int64, err error) {
	ep := n.Chain.ActiveEpoch.Epoch
	canary, ok1 := n.CanaryExams[ep]
	full, ok2 := n.FullExams[ep]
	if !ok1 || !ok2 {
		return ncrypto.Hash{}, 0, 0, fmt.Errorf("node: epoch %d post-cutoff exam not finalized yet (advance to H_exam)", ep)
	}

	cRes, err := evalvm.Evaluate(brain, canary, n.Chain.Policy.Tier)
	if err != nil {
		return ncrypto.Hash{}, 0, 0, fmt.Errorf("node: SPEC-001 canary eval rejected brain: %w", err)
	}
	fRes, err := evalvm.Evaluate(brain, full, n.Chain.Policy.Tier)
	if err != nil {
		return ncrypto.Hash{}, 0, 0, fmt.Errorf("node: SPEC-001 full eval rejected brain: %w", err)
	}

	rev, err := protocol.SignReveal(kp, n.Chain.Policy.Tier.TierID, ep, brain, nonce, cRes.LossInt64, fRes.LossInt64, fRes.TraceRoot, fRes.StepCheckpoints)
	if err != nil {
		return ncrypto.Hash{}, 0, 0, err
	}
	fee := DefaultBaseFee
	if rec, ok := n.Chain.ActiveEpoch.Candidates[kp.Address]; ok && rec.Commitment.Bond == 0 && n.Chain.Ledger.Balances[kp.Address] < fee {
		fee = 0 // Free-entry 0-NOE miners may reveal with 0 fee so they never need to buy NOE first
	}
	tx, err := ledger.NewRevealTx(kp, rev, fee, n.nextMempoolNonce(kp.Address))
	if err != nil {
		return ncrypto.Hash{}, 0, 0, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		return ncrypto.Hash{}, 0, 0, err
	}
	if n.Peer != nil {
		go n.Peer.BroadcastTx(tx, nil)
	}
	return tx.ID(), cRes.LossInt64, fRes.LossInt64, nil
}

// TrainAndRunEpoch trains a real byte-level SPEC-001 brain off-chain ("unigram",
// "bigram", "recurrent", or "spam") on TrainCorpus (optionally appended with
// customText), then runs a COMPLETE 10-block epoch (Commit -> H_exam -> Reveal
// -> Canary -> Deterministic Eval -> Ratchet & Mint) so users can immediately
// watch the open superintelligence evolve live!
func (n *DevnetNode) TrainAndRunEpoch(minerName, archPreset, customText string) (*protocol.EpochSummary, error) {
	n.mu.RLock()
	kp, ok := n.Accounts[minerName]
	if !ok {
		n.mu.RUnlock()
		return nil, fmt.Errorf("%w: %s", ErrUnknownAccount, minerName)
	}
	corpus := append([]byte(nil), n.TrainCorpus...)
	if len(customText) > 0 {
		corpus = append(corpus, '\n')
		corpus = append(corpus, []byte(customText)...)
	}
	ep := n.Chain.ActiveEpoch.Epoch
	n.mu.RUnlock()

	// Off-chain unconstrained float64 training -> Q16.16 quantization (outside lock!)
	var brain *evalvm.Brain
	switch archPreset {
	case "unigram":
		brain = miner.TrainByteUnigram(fmt.Sprintf("ByteM%d-Unigram", ep), corpus, 0.5)
	case "bigram":
		brain = miner.TrainByteBigram(fmt.Sprintf("ByteM%d-Bigram", ep), corpus, 1.5)
	case "recurrent":
		cfg := miner.DefaultRecurrentConfig()
		cfg.StateDim = 16
		cfg.Epochs = 4
		cfg.LearningRate = 0.4
		cfg.MaxTrainPos = 24_000
		brain = miner.TrainByteRecurrentResidual(fmt.Sprintf("ByteM%d-RecurrentStateSpace", ep), corpus, cfg)
	case "spam":
		// Anti-correlated garbage byte model (will be slashed at Canary Screening!)
		badBias := make([]int32, miner.ByteVocabSize)
		for i := range badBias {
			badBias[i] = -6 * evalvm.Scale
		}
		badBias[255] = 8 * evalvm.Scale // predicts rare byte 0xFF with huge confidence
		brain = &evalvm.Brain{
			Name: fmt.Sprintf("Spam-Garbage-Ep%d", ep),
			Program: &evalvm.Program{
				VocabSize:    miner.ByteVocabSize,
				RegisterDims: []uint32{miner.ByteVocabSize},
				OutputReg:    0,
				Instructions: []evalvm.Instruction{{Op: evalvm.OpAddBias, Dst: 0, WeightID: 0}},
			},
			Weights: &evalvm.Weights{
				Tensors: []evalvm.WeightTensor{{Rows: 1, Cols: miner.ByteVocabSize, Values: badBias}},
			},
		}
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnknownBrain, archPreset)
	}

	// Ensure we are at the start of a commit window; if currently mid-epoch, finish remaining blocks first
	n.mu.RLock()
	curH := n.Chain.Height()
	_, hCommit, _, _, hFinal := n.Chain.Schedule.Bounds(n.Chain.ActiveEpoch.Epoch)
	n.mu.RUnlock()
	if curH >= hCommit {
		if _, err := n.ProduceBlocks(int(hFinal - curH)); err != nil {
			return nil, err
		}
	}

	// Stage 1: Blind commit before H_commit
	n.mu.RLock()
	activeEp := n.Chain.ActiveEpoch.Epoch
	var hExam, hReveal uint64
	_, _, hExam, hReveal, hFinal = n.Chain.Schedule.Bounds(activeEp)
	n.mu.RUnlock()

	nonce := ncrypto.DomainHash("studio-nonce", []byte(fmt.Sprintf("%d:%s:%s:%d:%d", activeEp, minerName, archPreset, n.BaseTime, n.Chain.Height())))
	if _, err := n.SubmitExternalCommit(minerName, brain.ArchHash(), brain.WeightRoot(), nonce); err != nil {
		return nil, err
	}

	// Advance to H_exam so post-cutoff reality exam is causally seeded by blockhash(H_exam)
	n.mu.RLock()
	curH = n.Chain.Height()
	n.mu.RUnlock()
	if _, err := n.ProduceBlocks(int(hExam - curH)); err != nil {
		return nil, err
	}

	// Stage 3: Encode as canonical .noe binary and submit reveal
	noeBytes, err := miner.EncodeBrain(brain)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := n.SubmitExternalReveal(minerName, noeBytes, nonce); err != nil {
		return nil, err
	}

	// Advance through H_reveal (Canary + Ranking) to H_final (Ratchet + Mint)
	_ = hReveal
	_ = kp
	n.mu.RLock()
	curH = n.Chain.Height()
	n.mu.RUnlock()
	if _, err := n.ProduceBlocks(int(hFinal - curH)); err != nil {
		return nil, err
	}

	n.mu.RLock()
	defer n.mu.RUnlock()
	if len(n.Chain.EpochHistory) == 0 {
		return nil, errors.New("node: epoch did not finalize")
	}
	return n.Chain.EpochHistory[len(n.Chain.EpochHistory)-1], nil
}

// SubmitTransfer creates, signs (ML-DSA-65), and queues a fast-layer transfer.
func (n *DevnetNode) SubmitTransfer(fromName, toName string, amountNoets uint64) (ncrypto.Hash, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	fromKP, ok := n.Accounts[fromName]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownAccount, fromName)
	}
	toKP, ok := n.Accounts[toName]
	if !ok {
		return ncrypto.Hash{}, fmt.Errorf("%w: %s", ErrUnknownAccount, toName)
	}
	tx, err := ledger.NewTransferTx(fromKP, toKP.Address, amountNoets, DefaultBaseFee, n.nextMempoolNonce(fromKP.Address))
	if err != nil {
		return ncrypto.Hash{}, err
	}
	if err := n.Chain.SubmitTx(tx); err != nil {
		return ncrypto.Hash{}, err
	}
	if n.Peer != nil {
		go n.Peer.BroadcastTx(tx, nil)
	}
	return tx.ID(), nil
}

func (n *DevnetNode) nextMempoolNonce(addr ncrypto.Address) uint64 {
	nonce := n.Chain.NextNonce(addr)
	for _, tx := range n.Chain.Mempool {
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

// CreateBounty signs and escrows a Layer 3 NOE Market Bounty with a committed
// hidden deterministic test suite ("compression" or "exact_match").
func (n *DevnetNode) CreateBounty(
	sponsorName, title, mode string,
	rewardNOE float64,
	maxLossMicroNats int64,
	examText, prompt, expected string,
) (*protocol.MarketBounty, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	sponsorKP, ok := n.Accounts[sponsorName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownAccount, sponsorName)
	}
	if rewardNOE <= 0 {
		return nil, protocol.ErrInvalidBounty
	}
	rewardNoets := uint64(rewardNOE * float64(protocol.NoetsPerNOE))
	if rewardNoets == 0 {
		return nil, protocol.ErrInvalidBounty
	}

	var bMode protocol.BountyMode
	var suite *protocol.BountySuite
	switch mode {
	case "compression":
		if len(examText) < 4 {
			return nil, fmt.Errorf("%w: compression exam_text must be >= 4 bytes", protocol.ErrInvalidBounty)
		}
		bMode = protocol.BountyModeCompression
		suite = &protocol.BountySuite{
			Exam: &evalvm.Exam{Name: title, Tokens: bytesToTokens(examText)},
		}
	case "exact_match":
		if len(prompt) == 0 || len(expected) == 0 {
			return nil, fmt.Errorf("%w: exact_match requires prompt and expected bytes", protocol.ErrInvalidBounty)
		}
		bMode = protocol.BountyModeExactMatch
		suite = &protocol.BountySuite{
			ExactMatchCases: []protocol.ExactMatchCase{
				{Prompt: bytesToTokens(prompt), Expected: bytesToTokens(expected)},
			},
		}
	default:
		return nil, fmt.Errorf("%w: unknown mode %q", protocol.ErrInvalidBounty, mode)
	}

	n.NextBountyID++
	id := n.NextBountyID
	nonce := ncrypto.DomainHash("studio-bounty-nonce", []byte(fmt.Sprintf("%d:%s:%d:%d", id, title, n.BaseTime, n.Chain.Height())))
	commit := protocol.ComputeBountySuiteCommitment(sponsorKP.Address, id, suite.Hash(), nonce)
	expiry := n.Chain.ActiveEpoch.Epoch + 5

	b, err := protocol.SignMarketBounty(
		sponsorKP, id, title, n.Chain.Policy.Tier, bMode, rewardNoets, maxLossMicroNats, expiry, commit,
	)
	if err != nil {
		n.NextBountyID--
		return nil, err
	}
	if err := n.Bounties.PostBounty(b); err != nil {
		n.NextBountyID--
		return nil, err
	}
	n.BountyOrder = append(n.BountyOrder, id)
	n.BountySecrets[id] = bountySecret{Suite: suite, Nonce: nonce}
	return b, nil
}

// RevealAndSettleBounty reveals a committed Layer 3 hidden test suite and
// evaluates all open-source brains in Lineage deterministically, paying the
// escrowed NOE bounty atomically to the best qualifying contributor.
func (n *DevnetNode) RevealAndSettleBounty(bountyID uint64) (*protocol.MarketBounty, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	b, ok := n.Bounties.Bounties[bountyID]
	if !ok {
		return nil, protocol.ErrBountyNotFound
	}
	if b.Status == protocol.BountyOpen {
		sec, hasSec := n.BountySecrets[bountyID]
		if !hasSec {
			return nil, protocol.ErrBountyNotRevealed
		}
		if err := n.Bounties.RevealBountySuite(bountyID, sec.Suite, sec.Nonce); err != nil {
			return nil, err
		}
	}

	cands := make([]protocol.BountyCandidate, 0, len(n.Lineage))
	for _, g := range n.Lineage {
		if g.Brain == nil {
			continue
		}
		kp, ok := n.Accounts[g.Winner]
		if !ok {
			continue // skip Genesis uniform placeholder without contributor wallet
		}
		cands = append(cands, protocol.BountyCandidate{
			Miner: kp.Address,
			Brain: g.Brain,
		})
	}
	return n.Bounties.SettleBounty(bountyID, cands)
}
