// HTTP API Endpoint & Side-Effect Matrix (split across node/server.go,
// node/server_miner.go, node/openai.go, node/synapse.go):
//
// Security middleware (enforced uniformly on ALL routes in Handler()):
//   - Host header allowlist (loopback localhost/127.0.0.1/::1 + explicit -addr/-allowed-hosts)
//   - No wildcard CORS; cross-origin OPTIONS/POST rejected (403) unless in -cors-origin
//   - Content-Type: application/json required on all POST/PUT/PATCH/DELETE (415)
//   - Request body capped at 8 MiB (http.MaxBytesReader)
//   - Consensus Invariant #8 (zero devnet exception): the node NEVER holds user
//     private keys or signs user transactions over HTTP; all mutations enter
//     exclusively via client-signed transactions on POST /api/tx/submit.
//
// Read-Only Endpoints (node/server.go, node/openai.go, node/synapse.go — zero ledger/state side effects):
//
//	GET  /                      Embedded Studio dashboard HTML
//	GET  /api/status            Node sync, network, epoch, genesis, mempool, and upgrade status
//	GET  /api/blocks            Recent finalized blocks (up to 15)
//	GET  /api/block?height=<h>  Single committed block full hash, full state_root, and genesis_hash (O(1) lock-free)
//	GET  /api/epochs            Historical epoch summaries
//	GET  /api/accounts          Tracked public account addresses & balances (zero private keys)
//	GET  /api/balance           Single account liquid/locked balance & nonce
//	GET  /api/brain/lineage     Evolutionary lineage of open-sourced champion brains
//	GET  /api/brain/download    Download compiled .noe brain binary
//	GET  /api/brain/provenance  On-chain provenance metadata for a brain generation
//	GET  /api/exam/current      Post-cutoff exam bytes (available only after H_exam)
//	GET  /api/exam/bundle       Layer 1 RealityBundle provenance metadata
//	GET  /api/exam/formal       Layer 2 formal math/logic exam tasks (after H_exam)
//	GET  /api/storage/stats     CAS chunk deduplication & GC statistics
//	GET  /api/storage/proof     On-demand 4 KiB WeightRootV2 chunk opening proof
//	GET  /api/bounties          Read-only placeholder list (off-consensus mutations removed in Phase A1)
//	GET  /api/tx                Transaction lifecycle status (?id=<64-hex>) or mempool summary
//	GET  /api/validators        Active/staked BFT validator committee & voting power
//	GET  /v1/models             OpenAI-compatible model catalog (node/openai.go)
//	GET  /synapse/pulse         Sanitized JSON Synapse Pulse snapshot (node/synapse.go)
//	GET  /synapse/stream        Bounded SSE stream (max DefaultMaxSSEClients concurrent; node/synapse.go)
//
// Compute-Only Inference Endpoints (node/openai.go — CPU work, zero ledger mutation; Host+Origin+JSON guarded):
//
//	POST /api/brain/infer       Pure-integer greedy inference (max_tokens capped at 160)
//	POST /v1/chat/completions   OpenAI-compatible chat inference (max_tokens capped at 256)
//
// Client-Signed State-Changing Endpoint (node/server_miner.go — uniform across devnet/testnet/mainnet):
//
//	POST /api/tx/submit         Admits client-signed ML-DSA-65 tx (p2p.EncodeTx) to mempool & gossips via P2P
package node

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// DefaultBodyReadTimeout caps how long a client may take to finish transmitting
// a POST/PUT/PATCH/DELETE request body (defends against body Slowloris stalls).
const DefaultBodyReadTimeout = 15 * time.Second

// Bounded GET /api/status response caps (T3 observability).
const (
	// MaxStatusValidators caps the number of active validators included in
	// GET /api/status validator_signing so response size stays bounded.
	MaxStatusValidators = 256
	// MaxStatusKnownPeers caps known_peers in GET /api/status so a full PEX
	// address book cannot bloat the status payload.
	MaxStatusKnownPeers = 64
	// MaxStatusResponseBytes is the target upper bound on serialized
	// GET /api/status responses under worst-case bounded fields.
	MaxStatusResponseBytes = 64 * 1024
	// MaxBlockCommitmentResponseBytes caps the serialized JSON size of
	// GET /api/block?height=<h> responses.
	MaxBlockCommitmentResponseBytes = 4 * 1024
)

// BlockCommitmentResponse is returned by GET /api/block?height=<h>.
type BlockCommitmentResponse struct {
	Height      uint64 `json:"height"`
	Hash        string `json:"hash"`
	StateRoot   string `json:"state_root"`
	GenesisHash string `json:"genesis_hash"`
}

// ValidatorSigningStatus reports the highest committed block height at which
// this node has observed a cryptographically verified commit signature from an
// active BFT validator, taking the max of persisted block QCs and in-memory
// verified precommits for committed blocks (including late precommits archived
// in LastCommit that missed a block's QC).
//
// LastSignedHeight is nil (JSON null) when this node has not observed a
// verified commit signature from the validator — null does NOT mean the
// validator has never signed. Archived late precommits are in-memory only and
// are not persisted to disk, so after a node restart LastSignedHeight may
// temporarily fall back to the highest height present in persisted block QCs.
type ValidatorSigningStatus struct {
	Address          string  `json:"address"`
	LastSignedHeight *uint64 `json:"last_signed_height"`
}

// StatusResponse is returned by GET /api/status.
type StatusResponse struct {
	Network                   string                   `json:"network"`
	NetworkID                 string                   `json:"network_id"`
	ZeroPremine               bool                     `json:"zero_premine"`
	BootstrapOpen             bool                     `json:"bootstrap_open"`
	BootstrapDifficulty       uint8                    `json:"bootstrap_difficulty_bits"`
	FreeSlotsUsed             int                      `json:"free_slots_used"`
	PendingFreeSlots          int                      `json:"pending_free_slots"`
	FreeSlotsMax              int                      `json:"free_slots_max"`
	TierID                    uint32                   `json:"tier_id"`
	MinBondNoets              uint64                   `json:"min_bond_noets"`
	GenesisHash               string                   `json:"genesis_hash"`
	GenesisAnchor             string                   `json:"genesis_anchor,omitempty"`
	CorpusRoot                string                   `json:"corpus_root"`
	ProtocolVersion           uint32                   `json:"protocol_version"`
	ClientVersion             string                   `json:"client_version"`
	ClientCommit              string                   `json:"client_commit"`
	Height                    uint64                   `json:"height"`
	TipHash                   string                   `json:"tip_hash"`
	StateRoot                 string                   `json:"state_root,omitempty"`
	BFTActive                 bool                     `json:"bft_active"`
	CurrentRound              *uint32                  `json:"current_round,omitempty"`
	CurrentStep               *uint8                   `json:"current_step,omitempty"`
	ValidatorCount            int                      `json:"validator_count,omitempty"`
	ValidatorSigning          []ValidatorSigningStatus `json:"validator_signing,omitempty"`
	ValidatorSigningTruncated bool                     `json:"validator_signing_truncated,omitempty"`
	Epoch                     uint64                   `json:"epoch"`
	Stage                     string                   `json:"stage"`
	HStart                    uint64                   `json:"h_start"`
	HCommit                   uint64                   `json:"h_commit"`
	HExam                     uint64                   `json:"h_exam"`
	HReveal                   uint64                   `json:"h_reveal"`
	HFinal                    uint64                   `json:"h_final"`
	MempoolCount              int                      `json:"mempool_count"`
	Generation                int                      `json:"generation"`
	BaselineName              string                   `json:"baseline_name"`
	BaselineBitsPerByte       float64                  `json:"baseline_bits_per_byte"`
	BaselineLossMicro         int64                    `json:"baseline_loss_micro_nats"`
	BaselineGasPerToken       uint64                   `json:"baseline_gas_per_token"`
	BaselineMemoryKiB         float64                  `json:"baseline_memory_kib"`
	BaselineArchHash          string                   `json:"baseline_arch_hash"`
	BaselineWeightRoot        string                   `json:"baseline_weight_root"`
	CirculatingNOE            float64                  `json:"circulating_noe"`
	TotalMintedNOE            float64                  `json:"total_minted_noe"`
	TotalBurnedNOE            float64                  `json:"total_burned_noe"`
	RemainingReserveNOE       float64                  `json:"remaining_reserve_noe"`
	StorageChunks             int                      `json:"storage_chunks"`
	StorageBytes              uint64                   `json:"storage_bytes"`
	NodeAddress               string                   `json:"node_address,omitempty"`
	NodeAddressHex            string                   `json:"node_address_hex,omitempty"`
	ValidatorAddress          string                   `json:"validator_address,omitempty"`
	ValidatorAddressHex       string                   `json:"validator_address_hex,omitempty"`
	IdentityFile              string                   `json:"identity_file,omitempty"`
	DataDir                   string                   `json:"data_dir,omitempty"`
	P2PAddr                   string                   `json:"p2p_addr,omitempty"`
	PeerCount                 int                      `json:"peer_count"`
	KnownPeersTotal           int                      `json:"known_peers_total,omitempty"`
	KnownPeers                []string                 `json:"known_peers,omitempty"`
	KnownPeersTruncated       bool                     `json:"known_peers_truncated,omitempty"`
	Isolated                  bool                     `json:"isolated"`
	SyncWarning               string                   `json:"sync_warning,omitempty"`
	Upgrade                   *p2p.UpgradeStatus       `json:"upgrade,omitempty"`
	ChainVerified             bool                     `json:"chain_verified"`
}

// BlockDTO is a JSON view of a sealed Fast Layer block.
type BlockDTO struct {
	Height             uint64 `json:"height"`
	Hash               string `json:"hash"`
	PrevHash           string `json:"prev_hash"`
	Epoch              uint64 `json:"epoch"`
	TxCount            int    `json:"tx_count"`
	TxRoot             string `json:"tx_root"`
	StateRoot          string `json:"state_root"`
	BaselineArchHash   string `json:"baseline_arch_hash"`
	BaselineWeightRoot string `json:"baseline_weight_root"`
	ExamRoot           string `json:"exam_root,omitempty"`
}

// AccountDTO is a JSON view of a devnet account.
type AccountDTO struct {
	Name       string  `json:"name"`
	Address    string  `json:"address"`
	BalanceNOE float64 `json:"balance_noe"`
	LockedNOE  float64 `json:"locked_noe"`
	Nonce      uint64  `json:"nonce"`
}

// Handler returns the HTTP handler serving the local node dashboard and open
// external-miner JSON/binary APIs.
func (n *DevnetNode) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", n.handleDashboard)
	mux.HandleFunc("GET /api/status", n.handleStatus)
	mux.HandleFunc("GET /api/blocks", n.handleBlocks)
	mux.HandleFunc("GET /api/block", n.handleBlockByHeight)
	mux.HandleFunc("GET /api/epochs", n.handleEpochs)
	mux.HandleFunc("GET /api/accounts", n.handleAccounts)
	mux.HandleFunc("GET /api/balance", n.handleBalance)

	// Brain, Exam & Inference APIs
	mux.HandleFunc("GET /api/brain/lineage", n.handleBrainLineage)
	mux.HandleFunc("GET /api/brain/download", n.handleBrainDownload)
	mux.HandleFunc("GET /api/brain/provenance", n.handleBrainProvenance)
	mux.HandleFunc("POST /api/brain/infer", n.handleBrainInfer)
	mux.HandleFunc("GET /api/exam/current", n.handleExamCurrent)
	mux.HandleFunc("GET /api/exam/bundle", n.handleExamBundle)
	mux.HandleFunc("GET /api/exam/formal", n.handleExamFormal)

	// Content-addressed Storage & Merkle DAS Audit APIs
	mux.HandleFunc("GET /api/storage/stats", n.handleStorageStats)
	mux.HandleFunc("GET /api/storage/proof", n.handleStorageProof)

	// Layer 3 NOE Market Bounties (read-only placeholder; off-consensus HTTP
	// mutations removed in Phase A1 — on-chain TxBounty* awaits SPEC).
	mux.HandleFunc("GET /api/bounties", n.handleBountiesList)

	// OpenAI-compatible local inference APIs (drop-in for AI Agents & IDEs)
	mux.HandleFunc("GET /v1/models", n.handleOpenAIModels)
	mux.HandleFunc("POST /v1/chat/completions", n.handleOpenAIChatCompletions)

	// Client-signed post-quantum transaction broadcast & status lookup (uniform across devnet/testnet/mainnet; zero custodial signing)
	mux.HandleFunc("POST /api/tx/submit", n.handleSubmitSignedTx)
	mux.HandleFunc("GET /api/tx", n.handleTxStatus)
	mux.HandleFunc("GET /api/validators", n.handleValidators)

	// Native Synapse Pulse & SSE real-time neural stream (replaces pull-only JSON-RPC)
	mux.HandleFunc("GET /synapse/pulse", n.handleSynapsePulse)
	mux.HandleFunc("GET /synapse/stream", n.handleSynapseStream)

	return httpPolicy{n.AllowedHosts, n.CORSOrigins, n.bodyReadTimeout}.guard(mux)
}

type httpPolicy struct {
	allowedHosts, corsOrigins []string
	bodyReadTimeout           time.Duration
}

func (n httpPolicy) guard(mux *http.ServeMux) http.Handler {
	// HTTP security middleware (AGENTS.md §2.8):
	// 1. Validate Host header against loopback / configured allowlist (stops DNS rebinding).
	// 2. Disable wildcard CORS (*) by default; reject disallowed cross-origin OPTIONS/POST.
	// 3. Require Content-Type: application/json on ALL state-changing POST requests
	//    (blocks HTML <form> / text/plain simple-request CSRF).
	// 4. Cap request body size at 8 MiB against OOM streaming attacks.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !n.isAllowedHost(r.Host) {
			writeErr(w, http.StatusForbidden, fmt.Errorf("disallowed Host header %q (DNS rebinding guard; pass -allowed-hosts to permit additional hostnames)", r.Host))
			return
		}

		origins := r.Header.Values("Origin")
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if len(origins) > 1 {
			writeErr(w, http.StatusForbidden, errors.New("expected a single origin"))
			return
		}
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		sameOrigin := strings.EqualFold(origin, scheme+"://"+r.Host)
		allowedCORS := origin != "" && n.isAllowedCORSOrigin(origin)

		if r.Method == http.MethodOptions {
			if origin != "" && (sameOrigin || allowedCORS) {
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			writeErr(w, http.StatusForbidden, errors.New("cross-origin preflight rejected (CORS disabled by default; pass explicit -cors-origin allowlist if needed)"))
			return
		}

		if origin != "" {
			if allowedCORS {
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Origin", origin)
			} else if !sameOrigin {
				if r.Method != http.MethodGet && r.Method != http.MethodHead {
					writeErr(w, http.StatusForbidden, fmt.Errorf("cross-origin %s from Origin %q rejected (CORS disabled by default; pass explicit -cors-origin allowlist if needed)", r.Method, origin))
					return
				}
			}
		}

		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
			ct := strings.TrimSpace(r.Header.Get("Content-Type"))
			mediaType, _, err := mime.ParseMediaType(ct)
			if len(r.Header.Values("Content-Type")) != 1 || err != nil || !strings.EqualFold(mediaType, "application/json") {
				writeErr(w, http.StatusUnsupportedMediaType, errors.New("state-changing requests require Content-Type: application/json"))
				return
			}
			rt := n.bodyReadTimeout
			if rt <= 0 {
				rt = DefaultBodyReadTimeout
			}
			// Never extend a tighter http.Server.ReadTimeout already enforced by the server.
			// Server.ReadTimeout already runs from the start of the headers.
			if srv, _ := r.Context().Value(http.ServerContextKey).(*http.Server); srv == nil || srv.ReadTimeout <= 0 || srv.ReadTimeout > rt {
				_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(rt))
			}
		}

		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

func extractHostName(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	} else {
		h = strings.TrimPrefix(h, "[")
		h = strings.TrimSuffix(h, "]")
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func (n httpPolicy) isAllowedHost(reqHost string) bool {
	h := extractHostName(reqHost)
	if h == "" {
		return false
	}
	switch h {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	for _, entry := range n.allowedHosts {
		if ah := extractHostName(entry); ah != "" && ah != "0.0.0.0" && ah != "::" && h == ah {
			return true
		}
	}
	return false
}

func (n httpPolicy) isAllowedCORSOrigin(origin string) bool {
	for _, allowed := range n.corsOrigins {
		a := strings.TrimRight(strings.TrimSpace(allowed), "/")
		// AGENTS.md §2.8: wildcard CORS is strictly forbidden.
		if a == "" || a == "*" {
			continue
		}
		if strings.EqualFold(strings.TrimRight(origin, "/"), a) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func noetsToNOE(noets uint64) float64 {
	return float64(noets) / float64(protocol.NoetsPerNOE)
}

func (n *DevnetNode) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(dashboardHTML))
}

func (n *DevnetNode) handleStatus(w http.ResponseWriter, _ *http.Request) {
	// Read in-memory observed commit signing heights BEFORE loading nodeSnapshot
	// so a concurrent block commit between the two reads cannot advance observed
	// past snap.Height and momentarily drop a validator's older height on this response.
	var observed map[ncrypto.Address]uint64
	if n.Peer != nil {
		observed = n.Peer.ObservedCommitSignedHeights()
	}
	snap := n.loadSnapshot()
	ms := n.loadMempoolSnapshot()
	latestGen := snap.Lineage[len(snap.Lineage)-1]
	bootstrapOpen, bootstrapDiff := effectiveFreeEntryStatus(snap.BaseBootstrapDifficulty, snap.BaseRemainingFreeSlots, ms.PendingFreeSlots)

	var upgrade *p2p.UpgradeStatus
	var knownPeers []string
	var knownPeersTotal int
	var knownPeersTruncated bool
	var curRound *uint32
	var curStep *uint8
	valSigning := snap.ValidatorSigning
	protoVer := p2p.CurrentProtocolVersion
	clientVer := p2p.CurrentClientVersion
	if n.Peer != nil {
		st := n.Peer.UpgradeStatus()
		upgrade = &st
		protoVer = st.LocalProtocol
		clientVer = st.LocalClient
		knownPeers = n.Peer.KnownPeers()
		knownPeersTotal = len(knownPeers)
		if knownPeersTotal > MaxStatusKnownPeers {
			knownPeers = knownPeers[:MaxStatusKnownPeers]
			knownPeersTruncated = true
		}
		if snap.BFTActive {
			if bftH, bftR, bftS, ok := n.Peer.BFTRoundState(); ok && bftH == snap.Height+1 {
				r := bftR
				s := bftS
				curRound = &r
				curStep = &s
			}
			// Merge in-memory verified commit precommits (including late
			// LastCommit votes that missed a block's QC) via monotonic max
			// without acquiring n.mu or mutating the shared snapshot slice.
			if len(snap.ValidatorSigning) > 0 && len(snap.ValidatorSigningAddrs) == len(snap.ValidatorSigning) && len(observed) > 0 {
				var merged []ValidatorSigningStatus
				for i, addr := range snap.ValidatorSigningAddrs {
					obsH := observed[addr]
					if obsH == 0 || obsH > snap.Height {
						continue
					}
					var curH uint64
					if snap.ValidatorSigning[i].LastSignedHeight != nil {
						curH = *snap.ValidatorSigning[i].LastSignedHeight
					}
					if obsH > curH {
						if merged == nil {
							merged = make([]ValidatorSigningStatus, len(snap.ValidatorSigning))
							copy(merged, snap.ValidatorSigning)
						}
						hCopy := obsH
						merged[i].LastSignedHeight = &hCopy
					}
				}
				if merged != nil {
					valSigning = merged
				}
			}
		}
	}

	peers := n.PeerCount()
	isolated, syncWarn := n.isolationStatusFromHeight(peers, snap.Height)
	var nodeAddr, nodeAddrHex, valAddr, valAddrHex string
	if n.Identity != nil && n.Identity.LatticeKey != nil {
		nodeAddr = n.Identity.LatticeKey.Address.String()
		nodeAddrHex = n.Identity.LatticeKey.Address.Hex()
	}
	if n.ValidatorKey != nil {
		valAddr = n.ValidatorKey.Address.String()
		valAddrHex = n.ValidatorKey.Address.Hex()
	}
	writeJSON(w, http.StatusOK, StatusResponse{
		Network:                   n.Network.Mode,
		NetworkID:                 n.Network.NetworkID,
		ZeroPremine:               n.Network.ZeroPremine,
		BootstrapOpen:             bootstrapOpen,
		BootstrapDifficulty:       bootstrapDiff,
		FreeSlotsUsed:             snap.FreeSlotsUsed,
		PendingFreeSlots:          ms.PendingFreeSlots,
		FreeSlotsMax:              protocol.MaxFreeEntrySlotsPerEpoch,
		TierID:                    snap.TierLimits.TierID,
		MinBondNoets:              snap.MinBondNoets,
		GenesisHash:               snap.GenesisHash,
		GenesisAnchor:             n.GenesisAnchor,
		CorpusRoot:                n.CorpusRoot.Hex(),
		ProtocolVersion:           protoVer,
		ClientVersion:             clientVer,
		ClientCommit:              p2p.ShortCommit(),
		Height:                    snap.Height,
		TipHash:                   snap.TipHash,
		StateRoot:                 snap.StateRoot,
		BFTActive:                 snap.BFTActive,
		CurrentRound:              curRound,
		CurrentStep:               curStep,
		ValidatorCount:            snap.ValidatorCount,
		ValidatorSigning:          valSigning,
		ValidatorSigningTruncated: snap.ValidatorSigningTruncated,
		Epoch:                     snap.Epoch,
		Stage:                     snap.Stage,
		HStart:                    snap.HStart,
		HCommit:                   snap.HCommit,
		HExam:                     snap.HExam,
		HReveal:                   snap.HReveal,
		HFinal:                    snap.HFinal,
		MempoolCount:              ms.MempoolCount,
		Generation:                latestGen.Generation,
		BaselineName:              latestGen.Name,
		BaselineBitsPerByte:       latestGen.BitsPerByte,
		BaselineLossMicro:         latestGen.LossMicroNats,
		BaselineGasPerToken:       latestGen.GasPerToken,
		BaselineMemoryKiB:         latestGen.MemoryKiB,
		BaselineArchHash:          latestGen.ArchHash,
		BaselineWeightRoot:        latestGen.WeightRoot,
		CirculatingNOE:            noetsToNOE(snap.CirculatingNoets),
		TotalMintedNOE:            noetsToNOE(snap.TotalMintedNoets),
		TotalBurnedNOE:            noetsToNOE(snap.TotalBurnedNoets),
		RemainingReserveNOE:       noetsToNOE(snap.RemainingReserve),
		StorageChunks:             snap.StorageChunks,
		StorageBytes:              snap.StorageBytes,
		NodeAddress:               nodeAddr,
		NodeAddressHex:            nodeAddrHex,
		ValidatorAddress:          valAddr,
		ValidatorAddressHex:       valAddrHex,
		IdentityFile:              n.IdentityPath,
		DataDir: func() string {
			if n.Disk != nil {
				return n.Disk.Dir
			}
			return ""
		}(),
		P2PAddr:             n.P2PAddr(),
		PeerCount:           peers,
		KnownPeersTotal:     knownPeersTotal,
		KnownPeers:          knownPeers,
		KnownPeersTruncated: knownPeersTruncated,
		Isolated:            isolated,
		SyncWarning:         syncWarn,
		Upgrade:             upgrade,
		ChainVerified:       snap.ChainVerified,
	})
}

func (n *DevnetNode) isolationStatusFromHeight(peers int, height uint64) (bool, string) {
	if n.Network.Mode == NetworkDevnet {
		return false, ""
	}
	if peers > 0 {
		return false, ""
	}
	return true, fmt.Sprintf("0 peers connected on %s — running an isolated local chain (height stays at #%d by design because a non-validator node does not self-produce blocks). Pass -peers <host:port>, wait for public DNS seeds, use -network devnet for single-node exploration, or run docker-compose.bft.yml for a local 3-node cluster.", n.Network.Mode, height)
}

func (n *DevnetNode) handleStorageStats(w http.ResponseWriter, _ *http.Request) {
	snap := n.loadSnapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"live_chunks":            snap.StorageChunks,
		"live_bytes":             snap.StorageBytes,
		"baseline_chunk_root":    snap.BaselineChunkRoot,
		"baseline_chunk_hashes":  snap.BaselineChunkHashes,
		"cumulative_dedup_bytes": snap.TotalDedupSaved,
		"cumulative_gc_chunks":   snap.TotalGCChunks,
		"cumulative_gc_bytes":    snap.TotalGCBytes,
		"das_samples_per_epoch":  snap.DASSamples,
	})
}

func (n *DevnetNode) handleStorageProof(w http.ResponseWriter, r *http.Request) {
	idx := 0
	if q := r.URL.Query().Get("index"); q != "" {
		parsed, err := strconv.Atoi(q)
		if err != nil || parsed < 0 {
			writeErr(w, http.StatusBadRequest, errors.New("invalid chunk index"))
			return
		}
		idx = parsed
	}

	snap := n.loadSnapshot()
	m := snap.BaselineManifest
	if m == nil {
		writeErr(w, http.StatusNotFound, errors.New("baseline manifest unavailable"))
		return
	}
	cp, err := n.store.ProveChunk(m, idx)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	weightRoot := m.WeightRoot

	verified := storage.VerifyChunkProof(m, idx, cp)
	chunkSiblings := make([]string, len(cp.Chunk.Proof.Siblings))
	for i, s := range cp.Chunk.Proof.Siblings {
		chunkSiblings[i] = s.Hex()
	}
	tensorSiblings := make([]string, len(cp.TensorProof.Siblings))
	for i, s := range cp.TensorProof.Siblings {
		tensorSiblings[i] = s.Hex()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"global_chunk_index":     cp.GlobalChunkIndex,
		"tensor_index":           cp.Tensor.Index,
		"local_chunk_index":      cp.Chunk.ChunkIndex,
		"weight_root_v2":         weightRoot.Hex(),
		"chunk_hash":             evalvm.HashWeightChunk(cp.Chunk.ChunkIndex, cp.Chunk.Data).Hex(),
		"rows":                   cp.Tensor.Rows,
		"cols":                   cp.Tensor.Cols,
		"format":                 cp.Tensor.Format.String(),
		"chunk_byte_len":         len(cp.Chunk.Data),
		"chunk_merkle_siblings":  chunkSiblings,
		"tensor_merkle_siblings": tensorSiblings,
		"verified":               verified,
	})
}

type bountyDTO struct {
	ID               uint64  `json:"id"`
	Title            string  `json:"title"`
	Sponsor          string  `json:"sponsor"`
	Mode             string  `json:"mode"`
	RewardNOE        float64 `json:"reward_noe"`
	MaxLossMicroNats int64   `json:"max_loss_micro_nats"`
	Status           string  `json:"status"`
	SuiteCommitment  string  `json:"suite_commitment"`
	Winner           string  `json:"winner,omitempty"`
	WinnerBrain      string  `json:"winner_brain,omitempty"`
	WinnerLoss       int64   `json:"winner_loss,omitempty"`
	WinnerGas        uint64  `json:"winner_gas,omitempty"`
}

func (n *DevnetNode) accountLabelLocked(addr ncrypto.Address) string {
	for name, a := range n.AccountAddrs {
		if a == addr {
			return name
		}
	}
	return addr.Short()
}

func (n *DevnetNode) handleBountiesList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, []bountyDTO{})
}

func (n *DevnetNode) handleBalance(w http.ResponseWriter, r *http.Request) {
	qName := r.URL.Query().Get("name")
	qAddr := r.URL.Query().Get("address")

	snap := n.loadSnapshot()
	ms := n.loadMempoolSnapshot()

	var addr ncrypto.Address
	label := qName
	found := false

	if qName != "" {
		if a, ok := snap.AccountAddrs[qName]; ok {
			addr = a
			found = true
		}
	} else if qAddr != "" {
		parsed, err := ncrypto.ParseAddress(qAddr)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid checksummed address (expected Bech32m noe1...): %w", err))
			return
		}
		addr = parsed
		label = addr.String()
		if name, ok := snap.AddrLabels[parsed]; ok {
			label = name
		}
		found = true
	}
	if !found {
		writeErr(w, http.StatusNotFound, errors.New("specify ?name=<account> or ?address=<noe1...> (Bech32m checksummed)"))
		return
	}

	acct, _ := snap.AccountsTrie.Get(addr)
	liquid := acct.Balance
	locked := acct.LockedBond
	nonce := acct.Nonce
	pendingCnt, _ := ms.PendingCountBySender.Get(addr)
	pendingNonce := nonce + pendingCnt
	if pendingNonce < nonce {
		pendingNonce = nonce
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":           label,
		"address":        addr.String(),
		"address_hex":    addr.Hex(),
		"liquid_noe":     noetsToNOE(liquid),
		"locked_noe":     noetsToNOE(locked),
		"total_noe":      noetsToNOE(liquid + locked),
		"liquid_noets":   liquid,
		"locked_noets":   locked,
		"nonce":          nonce,
		"pending_nonce":  pendingNonce,
		"height":         snap.Height,
		"tip_hash":       snap.TipHash,
		"chain_verified": snap.ChainVerified,
	})
}

func (n *DevnetNode) handleBrainLineage(w http.ResponseWriter, _ *http.Request) {
	snap := n.loadSnapshot()
	writeJSON(w, http.StatusOK, snap.Lineage)
}

// Only an omitted selector means latest. A malformed query must not silently
// select another model, even if net/url would discard the invalid parameter.
func brainGenerationIndex(r *http.Request, count int) (int, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return 0, fmt.Errorf("invalid query: %w", err)
	}
	values, explicit := query["gen"]
	if !explicit {
		return count - 1, nil
	}
	if len(values) != 1 {
		return 0, fmt.Errorf("expected one generation")
	}
	index, err := strconv.Atoi(values[0])
	if err != nil || index < 0 || index >= count {
		return 0, fmt.Errorf("invalid generation %q (valid: 0..%d)", values[0], count-1)
	}
	return index, nil
}

// handleBrainProvenance returns raw client-verifiable on-chain consensus
// artifacts (header, commit/reveal txs, and BFT QC) for the latest (or ?gen=N)
// open-sourced brain generation with zero node signing (SPEC-003 §5.3).
func (n *DevnetNode) handleBrainProvenance(w http.ResponseWriter, r *http.Request) {
	snap := n.loadSnapshot()

	genIdx, err := brainGenerationIndex(r, len(snap.Provenances))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	prov := snap.Provenances[genIdx]
	gen := prov.Gen

	committeeMode := "static"
	if snap.AutoSyncValidators {
		committeeMode = "dynamic"
	}

	// SPEC-003 §5.3 & AGENTS.md §2.8: NEVER sign GET /api/brain/provenance with
	// the node's validator or identity key. Clients independently verify the
	// returned header, TxRoot Merkle proofs, commitment/reveal transactions,
	// validator-set chain proof, and BFT QuorumCertificate offline.
	writeJSON(w, http.StatusOK, map[string]any{
		"verification_status":       "unverified_node_response",
		"network":                   n.Network.Mode,
		"network_id":                n.Network.NetworkID,
		"genesis_hash":              snap.GenesisHash,
		"policy_hash":               snap.PolicyHash,
		"committee_mode":            committeeMode,
		"genesis_anchor":            n.GenesisAnchor,
		"height":                    snap.Height,
		"tip_hash":                  snap.TipHash,
		"generation":                gen.Generation,
		"epoch":                     gen.Epoch,
		"brain_name":                gen.Name,
		"winner":                    gen.Winner,
		"loss_micro_nats":           gen.LossMicroNats,
		"bits_per_byte":             gen.BitsPerByte,
		"minted_noe":                gen.MintedNOE,
		"arch_hash":                 gen.ArchHash,
		"weight_root":               gen.WeightRoot,
		"commit_tx_id":              prov.CommitTxID,
		"commit_block_height":       prov.CommitBlockHeight,
		"commit_block_hash":         prov.CommitBlockHash,
		"commit_block_header_hex":   prov.CommitBlockHeaderHex,
		"commit_tx_base64":          prov.CommitTxBase64,
		"commit_tx_proof":           prov.CommitTxProof,
		"reveal_tx_id":              prov.RevealTxID,
		"reveal_block_height":       prov.RevealBlockHeight,
		"reveal_block_hash":         prov.RevealBlockHash,
		"reveal_block_header_hex":   prov.RevealBlockHeaderHex,
		"reveal_tx_base64":          prov.RevealTxBase64,
		"reveal_tx_proof":           prov.RevealTxProof,
		"finalized_block_height":    prov.FinalizedBlockHeight,
		"finalized_block_hash":      prov.FinalizedBlockHash,
		"finalized_header_hex":      prov.FinalizedHeaderHex,
		"finalized_qc":              prov.FinalizedQC,
		"validator_set_chain_proof": prov.ValidatorSetChainProof,
		"exam_root":                 prov.ExamRoot,
		"exam_hash":                 prov.ExamHash,
		"exam_base64":               prov.ExamBase64,
	})
}

// handleBrainDownload serves the canonical .noe binary of the active global
// open-source brain (or a specific ?gen=N generation) for any external miner to
// inspect, distill, or fine-tune.
func (n *DevnetNode) handleBrainDownload(w http.ResponseWriter, r *http.Request) {
	snap := n.loadSnapshot()
	genIdx, err := brainGenerationIndex(r, len(snap.Lineage))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	gen := snap.Lineage[genIdx]

	raw, err := miner.EncodeBrain(gen.Brain)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", gen.Name+".noe"))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// ChainHeight returns the current finalized block height from the lock-free snapshot.
func (n *DevnetNode) ChainHeight() uint64 {
	if snap := n.loadSnapshot(); snap != nil {
		return snap.Height
	}
	return 0
}

// handleExamCurrent exposes the post-cutoff exam bytes once H_exam has been sealed.
func (n *DevnetNode) handleExamFormal(w http.ResponseWriter, r *http.Request) {
	snap := n.loadSnapshot()
	ep := snap.Epoch
	futureBH := snap.ActiveEpochFutureBlockHash

	if futureBH.IsZero() {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"epoch":     ep,
			"reason":    "awaiting H_exam (Axiom 2 Arrow of Time)",
		})
		return
	}
	suite, err := miner.GenerateLayer2FormalExam(ep, futureBH, 28)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available":         true,
		"layer":             "layer2-zero-oracle-formal",
		"epoch":             suite.Epoch,
		"future_block_hash": suite.FutureBlockHash.Hex(),
		"exam_root":         suite.ExamRoot.Hex(),
		"task_count":        suite.TaskCount,
		"byte_len":          suite.ByteLen,
		"category_counts":   suite.CategoryCounts,
		"tasks":             suite.Tasks,
	})
}

func (n *DevnetNode) handleExamCurrent(w http.ResponseWriter, _ *http.Request) {
	snap := n.loadSnapshot()
	ep := snap.Epoch
	var canary, full *evalvm.Exam
	var ok1, ok2 bool
	if snap.Exams != nil {
		canary, ok1 = snap.Exams.CanaryExams[ep]
		full, ok2 = snap.Exams.FullExams[ep]
	}
	if !ok1 || !ok2 {
		writeJSON(w, http.StatusOK, map[string]any{
			"epoch":     ep,
			"available": false,
			"message":   "Exam does not exist yet (Arrow of Time: wait until H_exam)",
		})
		return
	}
	toBytes := func(toks []uint32) []byte {
		b := make([]byte, len(toks))
		for i, t := range toks {
			b[i] = byte(t)
		}
		return b
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"epoch":         ep,
		"available":     true,
		"canary_hash":   canary.Hash().Hex(),
		"full_hash":     full.Hash().Hex(),
		"canary_base64": base64.StdEncoding.EncodeToString(toBytes(canary.Tokens)),
		"full_base64":   base64.StdEncoding.EncodeToString(toBytes(full.Tokens)),
	})
}

// handleExamBundle exposes the cryptographically auditable Layer 1 multi-source
// RealityBundle provenance (ExamRoot, source shares, selected artifact hashes)
// for the requested ?epoch=N (or active epoch).
func (n *DevnetNode) handleExamBundle(w http.ResponseWriter, r *http.Request) {
	snap := n.loadSnapshot()
	ep := snap.Epoch
	if q := r.URL.Query().Get("epoch"); q != "" {
		parsed, err := strconv.ParseUint(q, 10, 64)
		if err != nil || parsed == 0 {
			writeErr(w, http.StatusBadRequest, errors.New("invalid epoch parameter"))
			return
		}
		ep = parsed
	}
	if snap.Exams != nil {
		if b, ok := snap.Exams.ExamBundles[ep]; ok && b != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"epoch":             b.Epoch,
				"mode":              "layer1-live-feeds",
				"cutoff_unix":       b.CutoffUnix,
				"future_block_hash": b.FutureBlockHash.Hex(),
				"exam_root":         b.ExamRoot.Hex(),
				"canary_root":       b.CanaryRoot.Hex(),
				"exam_bytes":        len(b.RawBytes),
				"source_bytes":      b.SourceBytes,
				"selected":          b.Selected,
			})
			return
		}
		if full, ok := snap.Exams.FullExams[ep]; ok && full != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"epoch":       ep,
				"available":   true,
				"mode":        "canonical-corpus",
				"corpus_root": n.CorpusRoot.Hex(),
				"exam_hash":   full.Hash().Hex(),
				"exam_bytes":  len(full.Tokens),
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"epoch":     ep,
		"available": false,
		"mode":      "pending-h-exam",
	})
}

func (n *DevnetNode) handleBlocks(w http.ResponseWriter, _ *http.Request) {
	snap := n.loadSnapshot()
	writeJSON(w, http.StatusOK, snap.RecentBlocks)
}

func blockHeightQuery(w http.ResponseWriter, r *http.Request) (uint64, bool) {
	vals := r.URL.Query()["height"]
	if len(vals) != 1 || vals[0] == "" {
		writeErr(w, http.StatusBadRequest, errors.New("height query parameter must be a single non-negative integer"))
		return 0, false
	}
	rawH := vals[0]
	for i := 0; i < len(rawH); i++ {
		if rawH[i] < '0' || rawH[i] > '9' {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid height %q: expected non-negative decimal integer", rawH))
			return 0, false
		}
	}
	h, err := strconv.ParseUint(rawH, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid height %q: %w", rawH, err))
		return 0, false
	}
	return h, true
}

// handleBlockByHeight serves GET /api/block?height=<h> from the immutable
// committed snapshot in O(1) time without acquiring n.mu or scanning the chain.
func (n *DevnetNode) handleBlockByHeight(w http.ResponseWriter, r *http.Request) {
	h, ok := blockHeightQuery(w, r)
	if !ok {
		return
	}
	snap := n.loadSnapshot()
	entry, ok := snap.BlockCommitment(h)
	if !ok {
		writeErr(w, http.StatusNotFound, fmt.Errorf("block at height %d not found", h))
		return
	}
	resp := BlockCommitmentResponse{
		Height:      h,
		Hash:        entry.Hash.Hex(),
		StateRoot:   entry.StateRoot.Hex(),
		GenesisHash: snap.GenesisHash,
	}
	raw, err := json.Marshal(resp)
	if err != nil || len(raw) > MaxBlockCommitmentResponseBytes {
		writeErr(w, http.StatusInternalServerError, errors.New("block commitment response exceeded size cap"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (n *DevnetNode) handleEpochs(w http.ResponseWriter, _ *http.Request) {
	snap := n.loadSnapshot()
	writeJSON(w, http.StatusOK, snap.EpochHistory)
}

func (n *DevnetNode) handleAccounts(w http.ResponseWriter, _ *http.Request) {
	snap := n.loadSnapshot()
	writeJSON(w, http.StatusOK, snap.Accounts)
}

// handleTxStatus reports the operational lifecycle of a transaction (?id=<64-hex>)
// or summarizes pending mempool and recent tracked transactions when id is omitted.
// Uses the lock-free snapshot and O(1) commit-maintained txID -> height index.
func (n *DevnetNode) handleTxStatus(w http.ResponseWriter, r *http.Request) {
	idHex := strings.TrimSpace(r.URL.Query().Get("id"))
	snap := n.loadSnapshot()
	ms := n.loadMempoolSnapshot()

	if idHex != "" {
		txID, err := decodeHash32(idHex)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("id: %w", err))
			return
		}
		// Round-8 P0 #3: Always check committed on-chain TxIndex FIRST so an
		// already-included transaction can NEVER be shadowed or overwritten by "rejected".
		if entry, ok := snap.TxIndex.Get(txID); ok {
			writeJSON(w, http.StatusOK, entry.toStatusRecord(txID))
			return
		}
		if entry, ok := ms.PendingByID.Get(txID); ok && entry != nil {
			writeJSON(w, http.StatusOK, entry.Rec)
			return
		}
		if rec, ok := ms.TxStatuses.Get(txID); ok && rec != nil {
			writeJSON(w, http.StatusOK, *rec)
			return
		}
		writeErr(w, http.StatusNotFound, fmt.Errorf("transaction %s not found", idHex))
		return
	}

	pendingList := make([]TxStatusRecord, 0, ms.PendingByID.Len())
	ms.PendingByID.ForEachSorted(func(_ [32]byte, entry *memPendingEntry) bool {
		if entry != nil {
			pendingList = append(pendingList, entry.Rec)
		}
		return true
	})

	recentList := make([]TxStatusRecord, 0, len(ms.RecentTxStatuses))
	for _, r := range ms.RecentTxStatuses {
		if r != nil {
			recentList = append(recentList, *r)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"mempool_count": ms.MempoolCount,
		"pending":       pendingList,
		"recent":        recentList,
	})
}

func (n *DevnetNode) handleValidators(w http.ResponseWriter, _ *http.Request) {
	snap := n.loadSnapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"bft_active":             snap.BFTActive,
		"dynamic_bft_enabled":    snap.AutoSyncValidators,
		"validator_count":        len(snap.ValidatorRows),
		"validators":             snap.ValidatorRows,
		"total_stake_noe":        noetsToNOE(snap.TotalPower),
		"total_onchain_staked":   noetsToNOE(snap.TotalOnChainStake),
		"quorum_power":           snap.QuorumPower,
		"min_validator_stake":    noetsToNOE(ledger.MinValidatorStakeNoets),
		"next_proposer":          snap.NextProposer,
		"fee_proposer_share_bps": protocol.BasisPoints - ledger.FeeBurnBps,
		"fee_burn_bps":           ledger.FeeBurnBps,
		"total_proposer_fees":    noetsToNOE(snap.TotalProposerFees),
		"zero_premine_note":      "Genesis bootstrap voting_power is non-spendable, non-minted consensus weight (0 liquid NOE, TotalMinted=0). Real on-chain stakes come strictly from TxValidatorStake after minting NOE.",
	})
}
