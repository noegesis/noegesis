package node

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// StatusResponse is returned by GET /api/status.
type StatusResponse struct {
	Network             string             `json:"network"`
	NetworkID           string             `json:"network_id"`
	ZeroPremine         bool               `json:"zero_premine"`
	BootstrapOpen       bool               `json:"bootstrap_open"`
	BootstrapDifficulty uint8              `json:"bootstrap_difficulty_bits"`
	FreeSlotsUsed       int                `json:"free_slots_used"`
	FreeSlotsMax        int                `json:"free_slots_max"`
	GenesisHash         string             `json:"genesis_hash"`
	CorpusRoot          string             `json:"corpus_root"`
	ProtocolVersion     uint32             `json:"protocol_version"`
	ClientVersion       string             `json:"client_version"`
	Height              uint64             `json:"height"`
	TipHash             string             `json:"tip_hash"`
	Epoch               uint64             `json:"epoch"`
	Stage               string             `json:"stage"`
	HStart              uint64             `json:"h_start"`
	HCommit             uint64             `json:"h_commit"`
	HExam               uint64             `json:"h_exam"`
	HReveal             uint64             `json:"h_reveal"`
	HFinal              uint64             `json:"h_final"`
	MempoolCount        int                `json:"mempool_count"`
	Generation          int                `json:"generation"`
	BaselineName        string             `json:"baseline_name"`
	BaselineBitsPerByte float64            `json:"baseline_bits_per_byte"`
	BaselineLossMicro   int64              `json:"baseline_loss_micro_nats"`
	BaselineGasPerToken uint64             `json:"baseline_gas_per_token"`
	BaselineMemoryKiB   float64            `json:"baseline_memory_kib"`
	BaselineArchHash    string             `json:"baseline_arch_hash"`
	BaselineWeightRoot  string             `json:"baseline_weight_root"`
	CirculatingNOE      float64            `json:"circulating_noe"`
	TotalMintedNOE      float64            `json:"total_minted_noe"`
	TotalBurnedNOE      float64            `json:"total_burned_noe"`
	RemainingReserveNOE float64            `json:"remaining_reserve_noe"`
	StorageChunks       int                `json:"storage_chunks"`
	StorageBytes        uint64             `json:"storage_bytes"`
	NodeAddress         string             `json:"node_address,omitempty"`
	NodeAddressHex      string             `json:"node_address_hex,omitempty"`
	IdentityFile        string             `json:"identity_file,omitempty"`
	DataDir             string             `json:"data_dir,omitempty"`
	P2PAddr             string             `json:"p2p_addr,omitempty"`
	PeerCount           int                `json:"peer_count"`
	KnownPeers          []string           `json:"known_peers,omitempty"`
	Isolated            bool               `json:"isolated"`
	SyncWarning         string             `json:"sync_warning,omitempty"`
	Upgrade             *p2p.UpgradeStatus `json:"upgrade,omitempty"`
	ChainVerified       bool               `json:"chain_verified"`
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

// Handler returns the HTTP handler serving the Superintelligence Evolution
// Studio dashboard and open external-miner JSON/binary APIs.
func (n *DevnetNode) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", n.handleDashboard)
	mux.HandleFunc("GET /api/status", n.handleStatus)
	mux.HandleFunc("GET /api/blocks", n.handleBlocks)
	mux.HandleFunc("GET /api/epochs", n.handleEpochs)
	mux.HandleFunc("GET /api/accounts", n.handleAccounts)
	mux.HandleFunc("GET /api/balance", n.handleBalance)

	// Living Superintelligence APIs
	mux.HandleFunc("GET /api/brain/lineage", n.handleBrainLineage)
	mux.HandleFunc("GET /api/brain/download", n.handleBrainDownload)
	mux.HandleFunc("POST /api/brain/infer", n.handleBrainInfer)
	mux.HandleFunc("GET /api/exam/current", n.handleExamCurrent)
	mux.HandleFunc("GET /api/exam/bundle", n.handleExamBundle)
	mux.HandleFunc("GET /api/exam/formal", n.handleExamFormal)

	// Content-addressed Storage & Merkle DAS Audit APIs
	mux.HandleFunc("GET /api/storage/stats", n.handleStorageStats)
	mux.HandleFunc("GET /api/storage/proof", n.handleStorageProof)

	// Layer 3 NOE Market Bounty APIs
	mux.HandleFunc("GET /api/bounties", n.handleBountiesList)
	mux.HandleFunc("POST /api/bounties/create", n.handleBountyCreate)
	mux.HandleFunc("POST /api/bounties/settle", n.handleBountySettle)

	// Open External Miner & Training APIs
	mux.HandleFunc("POST /api/miner/commit", n.handleMinerCommit)
	mux.HandleFunc("POST /api/miner/bootstrap_commit", n.handleMinerBootstrapCommit)
	mux.HandleFunc("POST /api/miner/reveal", n.handleMinerReveal)
	mux.HandleFunc("POST /api/miner/train_epoch", n.handleMinerTrainEpoch)

	// OpenAI-compatible local inference APIs (drop-in for AI Agents & IDEs)
	mux.HandleFunc("GET /v1/models", n.handleOpenAIModels)
	mux.HandleFunc("POST /v1/chat/completions", n.handleOpenAIChatCompletions)

	// Client-signed post-quantum transaction broadcast (works on ALL networks: devnet/testnet/mainnet; zero node-hosted user accounts)
	mux.HandleFunc("POST /api/tx/submit", n.handleSubmitSignedTx)

	// Fast-layer controls & devnet-only shortcut endpoints
	mux.HandleFunc("POST /api/block/produce", n.handleProduceBlock)
	mux.HandleFunc("POST /api/tx/transfer", n.handleTransfer)
	mux.HandleFunc("GET /api/validators", n.handleValidators)
	mux.HandleFunc("POST /api/validator/stake", n.handleValidatorStake)
	mux.HandleFunc("POST /api/validator/unstake", n.handleValidatorUnstake)

	// Native Synapse Pulse & SSE real-time neural stream (replaces pull-only JSON-RPC)
	mux.HandleFunc("GET /synapse/pulse", n.handleSynapsePulse)
	mux.HandleFunc("GET /synapse/stream", n.handleSynapseStream)

	// Guard all HTTP request bodies against unbounded OOM streaming attacks (8 MiB cap)
	// and enable clean CORS for browser/mobile clients connecting to their own local node.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (n *DevnetNode) requireDevnetOnly(w http.ResponseWriter, endpoint string) bool {
	if n.Network.Mode != NetworkDevnet {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%s is restricted to -network devnet (current network: %s); on zero-premine networks blocks finalize strictly via BFT consensus and transactions require real ML-DSA-65 keys", endpoint, n.Network.Mode))
		return false
	}
	return true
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
	n.mu.RLock()
	defer n.mu.RUnlock()

	ep := n.Chain.ActiveEpoch.Epoch
	hStart, hCommit, hExam, hReveal, hFinal := n.Chain.Schedule.Bounds(ep)
	latestGen := n.Lineage[len(n.Lineage)-1]
	verified := n.Chain.VerifyChain() == nil

	var upgrade *p2p.UpgradeStatus
	var knownPeers []string
	protoVer := p2p.CurrentProtocolVersion
	clientVer := p2p.CurrentClientVersion
	if n.Peer != nil {
		st := n.Peer.UpgradeStatus()
		upgrade = &st
		protoVer = st.LocalProtocol
		clientVer = st.LocalClient
		knownPeers = n.Peer.KnownPeers()
	}

	reqBits, remSlots, _ := n.Chain.ActiveEpoch.RequiredFreeEntryDifficulty(n.Chain.BootstrapDifficultyBits)
	peers := n.PeerCount()
	isolated, syncWarn := n.isolationStatusLocked(peers)
	var nodeAddr, nodeAddrHex string
	if n.Identity != nil && n.Identity.LatticeKey != nil {
		nodeAddr = n.Identity.LatticeKey.Address.String()
		nodeAddrHex = n.Identity.LatticeKey.Address.Hex()
	}
	writeJSON(w, http.StatusOK, StatusResponse{
		Network:             n.Network.Mode,
		NetworkID:           n.Network.NetworkID,
		ZeroPremine:         n.Network.ZeroPremine,
		BootstrapOpen:       remSlots > 0,
		BootstrapDifficulty: reqBits,
		FreeSlotsUsed:       n.Chain.ActiveEpoch.FreeSlotsUsed,
		FreeSlotsMax:        protocol.MaxFreeEntrySlotsPerEpoch,
		GenesisHash:         n.Chain.Blocks[0].Hash().Hex(),
		CorpusRoot:          n.CorpusRoot.Hex(),
		ProtocolVersion:     protoVer,
		ClientVersion:       clientVer,
		Height:              n.Chain.Height(),
		TipHash:             n.Chain.Tip().Hash().Hex(),
		Epoch:               ep,
		Stage:               n.Chain.ActiveEpoch.Stage.String(),
		HStart:              hStart,
		HCommit:             hCommit,
		HExam:               hExam,
		HReveal:             hReveal,
		HFinal:              hFinal,
		MempoolCount:        len(n.Chain.Mempool),
		Generation:          latestGen.Generation,
		BaselineName:        latestGen.Name,
		BaselineBitsPerByte: latestGen.BitsPerByte,
		BaselineLossMicro:   latestGen.LossMicroNats,
		BaselineGasPerToken: latestGen.GasPerToken,
		BaselineMemoryKiB:   latestGen.MemoryKiB,
		BaselineArchHash:    latestGen.ArchHash,
		BaselineWeightRoot:  latestGen.WeightRoot,
		CirculatingNOE:      noetsToNOE(n.Chain.Ledger.CirculatingSupply()),
		TotalMintedNOE:      noetsToNOE(n.Chain.Ledger.TotalMinted),
		TotalBurnedNOE:      noetsToNOE(n.Chain.Ledger.TotalBurned),
		RemainingReserveNOE: noetsToNOE(n.Chain.Ledger.RemainingReserve()),
		StorageChunks:       n.Store.ChunkCount(),
		StorageBytes:        n.Store.TotalBytes(),
		NodeAddress:         nodeAddr,
		NodeAddressHex:      nodeAddrHex,
		IdentityFile:        n.IdentityPath,
		DataDir:             func() string { if n.Disk != nil { return n.Disk.Dir }; return "" }(),
		P2PAddr:             n.P2PAddr(),
		PeerCount:           peers,
		KnownPeers:          knownPeers,
		Isolated:            isolated,
		SyncWarning:         syncWarn,
		Upgrade:             upgrade,
		ChainVerified:       verified,
	})
}

func (n *DevnetNode) isolationStatusLocked(peers int) (bool, string) {
	if n.Network.Mode == NetworkDevnet {
		return false, ""
	}
	if peers > 0 {
		return false, ""
	}
	return true, fmt.Sprintf("0 peers connected on %s — running an isolated local chain (height stays at #%d by design because a non-validator node does not self-produce blocks). Pass -peers <host:port>, wait for public DNS seeds, use -network devnet for single-node exploration, or run docker-compose.bft.yml for a local 3-node cluster.", n.Network.Mode, n.Chain.Height())
}

func (n *DevnetNode) handleStorageStats(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	var totalDedupSaved, totalGCBytes uint64
	var totalGCChunks int
	for _, s := range n.Chain.EpochHistory {
		totalDedupSaved += s.DedupSavedBytes
		totalGCBytes += s.GCReclaimedBytes
		totalGCChunks += s.GCReclaimedChunks
	}

	m := n.Chain.ActiveEpoch.BaselineManifest
	var chunkRoot string
	var chunkHashes []string
	if m != nil {
		chunkRoot = m.ChunkMerkleRoot.Hex()
		chunkHashes = make([]string, len(m.ChunkHashes))
		for i, h := range m.ChunkHashes {
			chunkHashes[i] = h.Hex()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"live_chunks":             n.Store.ChunkCount(),
		"live_bytes":              n.Store.TotalBytes(),
		"baseline_chunk_root":     chunkRoot,
		"baseline_chunk_hashes":   chunkHashes,
		"cumulative_dedup_bytes":  totalDedupSaved,
		"cumulative_gc_chunks":    totalGCChunks,
		"cumulative_gc_bytes":     totalGCBytes,
		"das_samples_per_epoch":   n.Chain.DASSamples,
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

	n.mu.RLock()
	m := n.Chain.ActiveEpoch.BaselineManifest
	if m == nil {
		n.mu.RUnlock()
		writeErr(w, http.StatusNotFound, errors.New("baseline manifest unavailable"))
		return
	}
	cp, err := n.Store.ProveChunk(m, idx)
	chunkRoot := m.ChunkMerkleRoot
	n.mu.RUnlock()
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}

	verified := storage.VerifyChunkProof(chunkRoot, cp)
	siblings := make([]string, len(cp.Proof.Siblings))
	for i, s := range cp.Proof.Siblings {
		siblings[i] = s.Hex()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"chunk_index":       cp.Index,
		"chunk_merkle_root": chunkRoot.Hex(),
		"chunk_hash":        storage.HashTensorContent(cp.Tensor).Hex(),
		"rows":              cp.Tensor.Rows,
		"cols":              cp.Tensor.Cols,
		"values_count":      len(cp.Tensor.Values),
		"merkle_siblings":   siblings,
		"verified":          verified,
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
	for name, kp := range n.Accounts {
		if kp.Address == addr {
			return name
		}
	}
	return addr.Short()
}

func (n *DevnetNode) toBountyDTOLocked(b *protocol.MarketBounty) bountyDTO {
	mode := "compression"
	if b.Mode == protocol.BountyModeExactMatch {
		mode = "exact_match"
	}
	dto := bountyDTO{
		ID:               b.ID,
		Title:            b.Title,
		Sponsor:          n.accountLabelLocked(b.Sponsor),
		Mode:             mode,
		RewardNOE:        noetsToNOE(b.RewardNoets),
		MaxLossMicroNats: b.MaxLossMicroNats,
		Status:           string(b.Status),
		SuiteCommitment:  b.SuiteCommitment.Short(),
		WinnerBrain:      b.WinnerBrain,
		WinnerLoss:       b.WinnerLoss,
		WinnerGas:        b.WinnerGas,
	}
	if b.Winner != nil {
		dto.Winner = n.accountLabelLocked(*b.Winner)
	}
	return dto
}

func (n *DevnetNode) handleBountiesList(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]bountyDTO, 0, len(n.BountyOrder))
	for _, id := range n.BountyOrder {
		if b, ok := n.Bounties.Bounties[id]; ok {
			out = append(out, n.toBountyDTOLocked(b))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (n *DevnetNode) handleBountyCreate(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/bounties/create") {
		return
	}
	var req struct {
		Sponsor          string  `json:"sponsor"`
		Title            string  `json:"title"`
		Mode             string  `json:"mode"`
		RewardNOE        float64 `json:"reward_noe"`
		MaxLossMicroNats int64   `json:"max_loss_micro_nats"`
		ExamText         string  `json:"exam_text"`
		Prompt           string  `json:"prompt"`
		Expected         string  `json:"expected"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Sponsor == "" {
		req.Sponsor = "VerifierBob"
	}
	if req.Title == "" {
		req.Title = "Layer 3 Frontier Bounty"
	}
	if req.Mode == "" {
		req.Mode = "compression"
	}
	b, err := n.CreateBounty(req.Sponsor, req.Title, req.Mode, req.RewardNOE, req.MaxLossMicroNats, req.ExamText, req.Prompt, req.Expected)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	n.mu.RLock()
	dto := n.toBountyDTOLocked(b)
	n.mu.RUnlock()
	writeJSON(w, http.StatusOK, dto)
}

func (n *DevnetNode) handleBountySettle(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/bounties/settle") {
		return
	}
	var req struct {
		ID uint64 `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	b, err := n.RevealAndSettleBounty(req.ID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	n.mu.RLock()
	dto := n.toBountyDTOLocked(b)
	n.mu.RUnlock()
	writeJSON(w, http.StatusOK, dto)
}

func (n *DevnetNode) handleBalance(w http.ResponseWriter, r *http.Request) {
	qName := r.URL.Query().Get("name")
	qAddr := r.URL.Query().Get("address")

	n.mu.RLock()
	defer n.mu.RUnlock()

	var addr ncrypto.Address
	label := qName
	found := false

	if qName != "" {
		if kp, ok := n.Accounts[qName]; ok {
			addr = kp.Address
			found = true
		}
	} else if qAddr != "" {
		if parsed, err := ncrypto.ParseAddress(qAddr); err == nil {
			addr = parsed
			label = addr.String()
			for name, kp := range n.Accounts {
				if kp.Address == parsed {
					label = name
					break
				}
			}
			found = true
		} else {
			for name, kp := range n.Accounts {
				if kp.Address.Short() == qAddr {
					addr = kp.Address
					label = name
					found = true
					break
				}
			}
		}
	}
	if !found {
		writeErr(w, http.StatusNotFound, errors.New("specify ?name=<account> or ?address=<noe1_...|64-hex>"))
		return
	}

	liquid := n.Chain.Ledger.Balances[addr]
	locked := n.Chain.Ledger.LockedBonds[addr]
	writeJSON(w, http.StatusOK, map[string]any{
		"name":           label,
		"address":        addr.String(),
		"address_hex":    addr.Hex(),
		"liquid_noe":     noetsToNOE(liquid),
		"locked_noe":     noetsToNOE(locked),
		"total_noe":      noetsToNOE(liquid + locked),
		"liquid_noets":   liquid,
		"locked_noets":   locked,
		"nonce":          n.Chain.NextNonce(addr),
		"height":         n.Chain.Height(),
		"tip_hash":       n.Chain.Tip().Hash().Hex(),
		"chain_verified": n.Chain.VerifyChain() == nil,
	})
}

func (n *DevnetNode) handleBrainLineage(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	writeJSON(w, http.StatusOK, n.Lineage)
}

// handleBrainDownload serves the canonical .noe binary of the active global
// open-source brain (or a specific ?gen=N generation) for any external miner to
// inspect, distill, or fine-tune.
func (n *DevnetNode) handleBrainDownload(w http.ResponseWriter, r *http.Request) {
	n.mu.RLock()
	genIdx := len(n.Lineage) - 1
	if q := r.URL.Query().Get("gen"); q != "" {
		if parsed, err := strconv.Atoi(q); err == nil && parsed >= 0 && parsed < len(n.Lineage) {
			genIdx = parsed
		}
	}
	gen := n.Lineage[genIdx]
	n.mu.RUnlock()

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

// handleBrainInfer runs live pure-integer SPEC-001 inference on the active
// global open-source brain (or a selected ?gen=N generation) for any prompt.
func (n *DevnetNode) handleBrainInfer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Prompt     string `json:"prompt"`
		MaxTokens  int    `json:"max_tokens"`
		Generation *int   `json:"generation,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if len(req.Prompt) == 0 {
		writeErr(w, http.StatusBadRequest, errors.New("prompt cannot be empty"))
		return
	}
	if req.MaxTokens <= 0 {
		req.MaxTokens = 48
	}
	if req.MaxTokens > 160 {
		req.MaxTokens = 160
	}

	n.mu.RLock()
	genIdx := len(n.Lineage) - 1
	if req.Generation != nil && *req.Generation >= 0 && *req.Generation < len(n.Lineage) {
		genIdx = *req.Generation
	}
	gen := n.Lineage[genIdx]
	limits := n.Chain.Policy.Tier
	n.mu.RUnlock()

	promptBytes := []byte(req.Prompt)
	toks := make([]uint32, len(promptBytes))
	for i, b := range promptBytes {
		toks[i] = uint32(b)
	}

	res, err := evalvm.InferGreedy(gen.Brain, toks, req.MaxTokens, 5, limits)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}

	genBytes := make([]byte, len(res.GeneratedTokens))
	for i, t := range res.GeneratedTokens {
		genBytes[i] = byte(t)
	}
	continuation := string(genBytes)
	notice := ""
	if gen.Generation == 0 {
		continuation = ""
		notice = "Gen #0 (ByteM0-Genesis-Uniform) assigns equal logit 0 to all 256 bytes (8.000 bpb uniform floor). Sync with peers or train Gen #1+ in devnet for meaningful text generation."
	}
	type candidateDTO struct {
		Byte   uint32 `json:"byte"`
		Char   string `json:"char"`
		LogitQ int32  `json:"logit_q16"`
	}
	topNext := make([]candidateDTO, len(res.TopNextTokens))
	for i, tok := range res.TopNextTokens {
		topNext[i] = candidateDTO{
			Byte:   tok,
			Char:   fmt.Sprintf("%q", byte(tok)),
			LogitQ: res.TopNextLogits[i],
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"generation":             gen.Generation,
		"brain_name":             gen.Name,
		"prompt_loss_micro_nats": res.PromptLossMicroNats,
		"prompt_bits_per_byte":   miner.MicroNatsToBitsPerByte(res.PromptLossMicroNats),
		"compression_ratio":      8.0 / maxFloat(miner.MicroNatsToBitsPerByte(res.PromptLossMicroNats), 0.01),
		"continuation":           continuation,
		"notice":                 notice,
		"top_next":               topNext,
		"gas_per_token":          res.GasPerToken,
	})
}

// ChainHeight returns the current finalized block height safely under read lock.
func (n *DevnetNode) ChainHeight() uint64 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.Chain == nil {
		return 0
	}
	return n.Chain.Height()
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

// handleExamCurrent exposes the post-cutoff exam bytes once H_exam has been sealed.
func (n *DevnetNode) handleExamFormal(w http.ResponseWriter, r *http.Request) {
	n.mu.RLock()
	ep := n.Chain.ActiveEpoch.Epoch
	futureBH := n.Chain.ActiveEpoch.FutureBlockHash
	n.mu.RUnlock()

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
	n.mu.RLock()
	defer n.mu.RUnlock()

	ep := n.Chain.ActiveEpoch.Epoch
	canary, ok1 := n.CanaryExams[ep]
	full, ok2 := n.FullExams[ep]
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
	n.mu.RLock()
	defer n.mu.RUnlock()

	ep := n.Chain.ActiveEpoch.Epoch
	if q := r.URL.Query().Get("epoch"); q != "" {
		parsed, err := strconv.ParseUint(q, 10, 64)
		if err != nil || parsed == 0 {
			writeErr(w, http.StatusBadRequest, errors.New("invalid epoch parameter"))
			return
		}
		ep = parsed
	}
	if b, ok := n.ExamBundles[ep]; ok && b != nil {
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
	full, ok := n.FullExams[ep]
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"epoch":     ep,
			"available": false,
			"mode":      "pending-h-exam",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"epoch":       ep,
		"available":   true,
		"mode":        "canonical-corpus",
		"corpus_root": n.CorpusRoot.Hex(),
		"exam_hash":   full.Hash().Hex(),
		"exam_bytes":  len(full.Tokens),
	})
}

func decodeHash32(hexStr string) (ncrypto.Hash, error) {
	var h ncrypto.Hash
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 32 {
		return h, fmt.Errorf("expected 64-char hex 32-byte hash")
	}
	copy(h[:], b)
	return h, nil
}

// handleMinerCommit accepts a blind commitment from any external miner (Python/PyTorch/Go/Rust).
func (n *DevnetNode) handleMinerCommit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Miner           string `json:"miner"`
		MinerSeedHex    string `json:"miner_seed_hex"`
		UseNodeIdentity bool   `json:"use_node_identity"`
		ArchHash        string `json:"arch_hash"`
		WeightRoot      string `json:"weight_root"`
		NonceHex        string `json:"nonce_hex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	archHash, err := decodeHash32(req.ArchHash)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("arch_hash: %w", err))
		return
	}
	weightRoot, err := decodeHash32(req.WeightRoot)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("weight_root: %w", err))
		return
	}
	nonceHash, err := decodeHash32(req.NonceHex)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("nonce_hex: %w", err))
		return
	}

	var (
		txID       ncrypto.Hash
		minerAddr  string
		minerShort string
	)
	if req.MinerSeedHex != "" {
		seed, err := decodeHash32(req.MinerSeedHex)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("miner_seed_hex: %w", err))
			return
		}
		kp, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		txID, err = n.SubmitExternalCommitWithKey(kp, archHash, weightRoot, nonceHash)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		minerAddr = kp.Address.Hex()
		minerShort = kp.Address.Short()
	} else if req.UseNodeIdentity || (req.Miner == "" && n.Network.ZeroPremine) {
		if n.Identity == nil || n.Identity.LatticeKey == nil {
			writeErr(w, http.StatusBadRequest, errors.New("local node ML-DSA-65 identity unavailable"))
			return
		}
		kp := n.Identity.LatticeKey
		txID, err = n.SubmitExternalCommitWithKey(kp, archHash, weightRoot, nonceHash)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		minerAddr = kp.Address.Hex()
		minerShort = kp.Address.Short()
	} else if n.Network.ZeroPremine {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("devnet named account %q does not exist on zero-premine %s; omit miner (or set use_node_identity=true) to sign with this node's ML-DSA-65 identity, or use POST /api/miner/bootstrap_commit for 0-NOE free slots", req.Miner, n.Network.Mode))
		return
	} else {
		if req.Miner == "" {
			req.Miner = "PyTorchMiner"
		}
		txID, err = n.SubmitExternalCommit(req.Miner, archHash, weightRoot, nonceHash)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if kp, ok := n.Accounts[req.Miner]; ok {
			minerAddr = kp.Address.Hex()
			minerShort = kp.Address.Short()
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"tx_id":         txID.Hex(),
		"miner_address": minerAddr,
		"miner_short":   minerShort,
	})
}

// handleMinerBootstrapCommit admits a zero-NOE-bond CPU micro-PoW commitment
// (SPEC-003 permanent 8 free slots per epoch). When miner_seed_hex is omitted,
// it signs directly with this node's persisted ML-DSA-65 identity so minted NOE
// accrues to <data-dir>/node-identity.json without exposing private keys over HTTP.
func (n *DevnetNode) handleMinerBootstrapCommit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MinerSeedHex    string  `json:"miner_seed_hex"`
		UseNodeIdentity bool    `json:"use_node_identity"`
		ArchHash        string  `json:"arch_hash"`
		WeightRoot      string  `json:"weight_root"`
		NonceHex        string  `json:"nonce_hex"`
		PowNonce        *uint64 `json:"pow_nonce"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var kp *ncrypto.KeyPair
	if req.MinerSeedHex != "" {
		seed, err := decodeHash32(req.MinerSeedHex)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("miner_seed_hex: %w", err))
			return
		}
		kp, err = ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
	} else {
		if n.Identity == nil || n.Identity.LatticeKey == nil {
			writeErr(w, http.StatusBadRequest, errors.New("miner_seed_hex omitted and local node identity unavailable"))
			return
		}
		kp = n.Identity.LatticeKey
	}
	archHash, err := decodeHash32(req.ArchHash)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("arch_hash: %w", err))
		return
	}
	weightRoot, err := decodeHash32(req.WeightRoot)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("weight_root: %w", err))
		return
	}
	nonceHash, err := decodeHash32(req.NonceHex)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("nonce_hex: %w", err))
		return
	}

	txID, ticket, diffBits, err := n.SubmitBootstrapCommitWithKey(kp, archHash, weightRoot, nonceHash, req.PowNonce)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tx_id":           txID.Hex(),
		"miner_address":   kp.Address.Hex(),
		"miner_short":     kp.Address.Short(),
		"commit_hash":     ticket.CommitHash.Hex(),
		"ticket_hash":     ticket.Hash().Hex(),
		"pow_nonce":       ticket.PowNonce,
		"difficulty_bits": diffBits,
	})
}

// handleMinerReveal accepts an externally trained .noe brain binary (base64) + nonce.
func (n *DevnetNode) handleMinerReveal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Miner           string `json:"miner"`
		MinerSeedHex    string `json:"miner_seed_hex"`
		UseNodeIdentity bool   `json:"use_node_identity"`
		BrainBase64     string `json:"brain_base64"`
		NonceHex        string `json:"nonce_hex"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	brainBytes, err := base64.StdEncoding.DecodeString(req.BrainBase64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("brain_base64: %w", err))
		return
	}
	nonceHash, err := decodeHash32(req.NonceHex)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("nonce_hex: %w", err))
		return
	}

	var (
		txID         ncrypto.Hash
		cLoss, fLoss int64
		minerAddr    string
		minerShort   string
	)
	if req.MinerSeedHex != "" {
		seed, err := decodeHash32(req.MinerSeedHex)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("miner_seed_hex: %w", err))
			return
		}
		kp, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		txID, cLoss, fLoss, err = n.SubmitExternalRevealWithKey(kp, brainBytes, nonceHash)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		minerAddr = kp.Address.Hex()
		minerShort = kp.Address.Short()
	} else if req.UseNodeIdentity || (req.Miner == "" && n.Network.ZeroPremine) {
		if n.Identity == nil || n.Identity.LatticeKey == nil {
			writeErr(w, http.StatusBadRequest, errors.New("local node ML-DSA-65 identity unavailable"))
			return
		}
		kp := n.Identity.LatticeKey
		txID, cLoss, fLoss, err = n.SubmitExternalRevealWithKey(kp, brainBytes, nonceHash)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		minerAddr = kp.Address.Hex()
		minerShort = kp.Address.Short()
	} else if n.Network.ZeroPremine {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("devnet named account %q does not exist on zero-premine %s; omit miner (or set use_node_identity=true) to reveal with this node's ML-DSA-65 identity", req.Miner, n.Network.Mode))
		return
	} else {
		if req.Miner == "" {
			req.Miner = "PyTorchMiner"
		}
		txID, cLoss, fLoss, err = n.SubmitExternalReveal(req.Miner, brainBytes, nonceHash)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if kp, ok := n.Accounts[req.Miner]; ok {
			minerAddr = kp.Address.Hex()
			minerShort = kp.Address.Short()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tx_id":             txID.Hex(),
		"miner_address":     minerAddr,
		"miner_short":       minerShort,
		"canary_loss_int64": cLoss,
		"full_loss_int64":   fLoss,
		"bits_per_byte":     miner.MicroNatsToBitsPerByte(fLoss),
	})
}

// handleMinerTrainEpoch runs a live off-chain training + full 7-stage epoch evolution.
func (n *DevnetNode) handleMinerTrainEpoch(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/miner/train_epoch") {
		return
	}
	var req struct {
		Miner      string `json:"miner"`
		Arch       string `json:"arch"`
		CustomText string `json:"custom_text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Miner == "" {
		req.Miner = "Alice"
	}
	if req.Arch == "" {
		req.Arch = "unigram"
	}
	sum, err := n.TrainAndRunEpoch(req.Miner, req.Arch, req.CustomText)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (n *DevnetNode) handleBlocks(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	blocks := n.Chain.Blocks
	start := 0
	if len(blocks) > 15 {
		start = len(blocks) - 15
	}
	out := make([]BlockDTO, 0, len(blocks)-start)
	for i := len(blocks) - 1; i >= start; i-- {
		b := blocks[i]
		var examRootShort string
		if !b.Header.ExamRoot.IsZero() {
			examRootShort = b.Header.ExamRoot.Short()
		}
		out = append(out, BlockDTO{
			Height:             b.Header.Height,
			Hash:               b.Hash().Short(),
			PrevHash:           b.Header.PrevHash.Short(),
			Epoch:              b.Header.Epoch,
			TxCount:            len(b.Txs),
			TxRoot:             b.Header.TxRoot.Short(),
			StateRoot:          b.Header.StateRoot.Short(),
			BaselineArchHash:   b.Header.BaselineArchHash.Short(),
			BaselineWeightRoot: b.Header.BaselineWeightRoot.Short(),
			ExamRoot:           examRootShort,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (n *DevnetNode) handleEpochs(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	writeJSON(w, http.StatusOK, n.Chain.EpochHistory)
}

func (n *DevnetNode) handleAccounts(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	out := make([]AccountDTO, 0, len(n.AccOrder)+1)
	for _, name := range n.AccOrder {
		kp := n.Accounts[name]
		out = append(out, AccountDTO{
			Name:       name,
			Address:    kp.Address.String(),
			BalanceNOE: noetsToNOE(n.Chain.Ledger.Balances[kp.Address]),
			LockedNOE:  noetsToNOE(n.Chain.Ledger.LockedBonds[kp.Address]),
			Nonce:      n.Chain.NextNonce(kp.Address),
		})
	}
	if len(out) == 0 && n.Identity != nil && n.Identity.LatticeKey != nil {
		addr := n.Identity.LatticeKey.Address
		out = append(out, AccountDTO{
			Name:       "LocalNode (ML-DSA-65)",
			Address:    addr.String(),
			BalanceNOE: noetsToNOE(n.Chain.Ledger.Balances[addr]),
			LockedNOE:  noetsToNOE(n.Chain.Ledger.LockedBonds[addr]),
			Nonce:      n.Chain.NextNonce(addr),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleSubmitSignedTx accepts any client-signed ML-DSA-65 ledger transaction
// encoded with p2p.EncodeTx (base64). Works on devnet, testnet, and mainnet
// with zero node-hosted user accounts and zero private keys sent over HTTP.
func (n *DevnetNode) handleSubmitSignedTx(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TxBase64 string `json:"tx_base64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.TxBase64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("tx_base64: %w", err))
		return
	}
	tx, err := p2p.DecodeTx(raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("decode signed tx: %w", err))
		return
	}
	memCount, err := n.SubmitSignedTx(tx)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tx_id":         tx.ID().Hex(),
		"type":          tx.Type.String(),
		"sender":        tx.Sender.String(),
		"nonce":         tx.Nonce,
		"mempool_count": memCount,
	})
}

func (n *DevnetNode) handleProduceBlock(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/block/produce") {
		return
	}
	var req struct {
		Count int `json:"count"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Count <= 0 {
		req.Count = 1
	}
	blks, err := n.ProduceBlocks(req.Count)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	last := blks[len(blks)-1]
	writeJSON(w, http.StatusOK, map[string]any{
		"produced": len(blks),
		"height":   last.Header.Height,
		"tip_hash": last.Hash().Hex(),
	})
}

func (n *DevnetNode) handleTransfer(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/tx/transfer") {
		return
	}
	var req struct {
		From      string  `json:"from"`
		To        string  `json:"to"`
		AmountNOE float64 `json:"amount_noe"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	noets := uint64(req.AmountNOE * float64(protocol.NoetsPerNOE))
	txID, err := n.SubmitTransfer(req.From, req.To, noets)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"tx_id": txID.Hex()})
}

func (n *DevnetNode) handleValidators(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	vs := n.Chain.Validators
	if vs == nil {
		vs = n.Chain.StakedValidators
	}
	type valDTO struct {
		Name               string  `json:"name,omitempty"`
		Address            string  `json:"address"`
		AddressHex         string  `json:"address_hex"`
		StakeNOE           float64 `json:"stake_noe"`
		OnChainStakedNOE   float64 `json:"onchain_staked_noe"`
		BootstrapWeightNOE float64 `json:"bootstrap_weight_noe"`
		StakeSource        string  `json:"stake_source"`
		VotingPower        uint64  `json:"voting_power"`
		SharePct           float64 `json:"share_pct"`
	}
	nameByAddr := make(map[ncrypto.Address]string, len(n.Accounts))
	for name, kp := range n.Accounts {
		nameByAddr[kp.Address] = name
	}

	var rows []valDTO
	var totalPower, quorumPower, totalOnChainStake uint64
	var nextProposer string
	if vs != nil {
		totalPower = vs.TotalPower
		quorumPower = vs.QuorumPower()
		nextProp := vs.ProposerForHeight(n.Chain.Height()+1, n.Chain.Tip().Hash())
		nextProposer = nextProp.Address.String()
		rows = make([]valDTO, 0, len(vs.Validators))
		for _, v := range vs.Validators {
			pct := 0.0
			if totalPower > 0 {
				pct = (float64(v.VotingPower) * 100.0) / float64(totalPower)
			}
			onChain := n.Chain.ValidatorStakes[v.Address]
			totalOnChainStake += onChain
			src := "genesis_bootstrap_weight"
			bootWeight := v.VotingPower
			if onChain > 0 {
				src = "onchain_stake"
				bootWeight = 0
			}
			rows = append(rows, valDTO{
				Name:               nameByAddr[v.Address],
				Address:            v.Address.String(),
				AddressHex:         v.Address.Hex(),
				StakeNOE:           noetsToNOE(v.VotingPower),
				OnChainStakedNOE:   noetsToNOE(onChain),
				BootstrapWeightNOE: noetsToNOE(bootWeight),
				StakeSource:        src,
				VotingPower:        v.VotingPower,
				SharePct:           pct,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bft_active":             n.Chain.Validators != nil,
		"dynamic_bft_enabled":    n.Chain.AutoSyncValidators,
		"validator_count":        len(rows),
		"validators":             rows,
		"total_stake_noe":        noetsToNOE(totalPower),
		"total_onchain_staked":   noetsToNOE(totalOnChainStake),
		"quorum_power":           quorumPower,
		"min_validator_stake":    noetsToNOE(ledger.MinValidatorStakeNoets),
		"next_proposer":          nextProposer,
		"fee_proposer_share_bps": protocol.BasisPoints - ledger.FeeBurnBps,
		"fee_burn_bps":           ledger.FeeBurnBps,
		"total_proposer_fees":    noetsToNOE(n.Chain.TotalProposerFees),
		"zero_premine_note":      "Genesis bootstrap voting_power is non-spendable, non-minted consensus weight (0 liquid NOE, TotalMinted=0). Real on-chain stakes come strictly from TxValidatorStake after minting NOE.",
	})
}

func (n *DevnetNode) handleValidatorStake(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/validator/stake") {
		return
	}
	var req struct {
		Account   string  `json:"account"`
		AmountNOE float64 `json:"amount_noe"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.AmountNOE <= 0 {
		writeErr(w, http.StatusBadRequest, errors.New("amount_noe must be > 0"))
		return
	}
	amt := uint64(req.AmountNOE * float64(protocol.NoetsPerNOE))
	tx, err := n.StakeValidator(req.Account, amt)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	n.mu.RLock()
	h := n.Chain.Height()
	n.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"tx_id":      tx.ID().Hex(),
		"account":    req.Account,
		"stake_noe":  req.AmountNOE,
		"new_height": h,
	})
}

func (n *DevnetNode) handleValidatorUnstake(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/validator/unstake") {
		return
	}
	var req struct {
		Account   string  `json:"account"`
		AmountNOE float64 `json:"amount_noe"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.AmountNOE <= 0 {
		writeErr(w, http.StatusBadRequest, errors.New("amount_noe must be > 0"))
		return
	}
	amt := uint64(req.AmountNOE * float64(protocol.NoetsPerNOE))
	tx, err := n.UnstakeValidator(req.Account, amt)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	n.mu.RLock()
	h := n.Chain.Height()
	n.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"tx_id":        tx.ID().Hex(),
		"account":      req.Account,
		"unstaked_noe": req.AmountNOE,
		"new_height":   h,
	})
}
