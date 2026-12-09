package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// SynapsePulse is a privacy-sanitized, self-contained live snapshot of a
// Noegesis full node pushed over the telemetry SSE stream or relayed outbound
// to web dashboards (replacing pull-only legacy JSON-RPC).
type SynapsePulse struct {
	Schema        string                   `json:"schema"`
	PushedAtUnix  int64                    `json:"pushed_at_unix"`
	ActiveNeurons int                      `json:"active_neurons"`
	Status        StatusResponse           `json:"status"`
	Validators    map[string]any           `json:"validators"`
	Lineage       []BrainGeneration        `json:"lineage"`
	Epochs        []*protocol.EpochSummary `json:"epochs"`
	Blocks        []map[string]any         `json:"blocks"`
	Bounties      []bountyDTO              `json:"bounties"`
	Storage       map[string]any           `json:"storage"`
	ExamBundle    map[string]any           `json:"exam_bundle,omitempty"`
	FormalExam    map[string]any           `json:"formal_exam,omitempty"`
}

// BuildSynapsePulse constructs a sanitized Neural Pulse containing zero host
// filesystem paths or private LAN addresses.
func (n *DevnetNode) BuildSynapsePulse() SynapsePulse {
	n.mu.RLock()

	ep := n.Chain.ActiveEpochNumber()
	hStart, hCommit, hExam, hReveal, hFinal := n.Chain.Schedule().Bounds(ep)
	latestGen := n.Lineage[len(n.Lineage)-1]
	verified := n.Chain.VerifyHeaders() == nil

	var upgrade *p2p.UpgradeStatus
	protoVer := p2p.CurrentProtocolVersion
	clientVer := p2p.CurrentClientVersion
	if n.Peer != nil {
		st := n.Peer.UpgradeStatus()
		upgrade = &st
		protoVer = st.LocalProtocol
		clientVer = st.LocalClient
	}

	reqBits, remSlots, _ := n.Chain.ActiveEpochRequiredFreeEntryDifficulty()
	peers := n.PeerCount()
	status := StatusResponse{
		Network:             n.Network.Mode,
		NetworkID:           n.Network.NetworkID,
		ZeroPremine:         n.Network.ZeroPremine,
		BootstrapOpen:       remSlots > 0,
		BootstrapDifficulty: reqBits,
		FreeSlotsUsed:       n.Chain.ActiveEpochFreeSlotsUsed(),
		FreeSlotsMax:        protocol.MaxFreeEntrySlotsPerEpoch,
		GenesisHash:         n.Chain.GenesisHash().Hex(),
		GenesisAnchor:       n.GenesisAnchor,
		CorpusRoot:          n.CorpusRoot.Hex(),
		ProtocolVersion:     protoVer,
		ClientVersion:       clientVer,
		ClientCommit:        p2p.ShortCommit(),
		Height:              n.Chain.Height(),
		TipHash:             n.Chain.Tip().Hash().Hex(),
		Epoch:               ep,
		Stage:               n.Chain.ActiveEpochStage().String(),
		HStart:              hStart,
		HCommit:             hCommit,
		HExam:               hExam,
		HReveal:             hReveal,
		HFinal:              hFinal,
		MempoolCount:        n.Chain.MempoolCount(),
		Generation:          latestGen.Generation,
		BaselineName:        latestGen.Name,
		BaselineBitsPerByte: latestGen.BitsPerByte,
		BaselineLossMicro:   latestGen.LossMicroNats,
		BaselineGasPerToken: latestGen.GasPerToken,
		BaselineMemoryKiB:   latestGen.MemoryKiB,
		BaselineArchHash:    latestGen.ArchHash,
		BaselineWeightRoot:  latestGen.WeightRoot,
		CirculatingNOE:      noetsToNOE(n.Chain.CirculatingSupply()),
		TotalMintedNOE:      noetsToNOE(n.Chain.TotalMinted()),
		TotalBurnedNOE:      noetsToNOE(n.Chain.TotalBurned()),
		RemainingReserveNOE: noetsToNOE(n.Chain.RemainingReserve()),
		StorageChunks:       n.Store.ChunkCount(),
		StorageBytes:        n.Store.TotalBytes(),
		// Intentionally omit DataDir, P2PAddr, and KnownPeers in public Synapse Pulses
		PeerCount:     peers,
		Upgrade:       upgrade,
		ChainVerified: verified,
	}

	// BFT validator committee telemetry
	vs := n.Chain.Validators()
	bftActive := vs != nil
	if vs == nil {
		vs = n.Chain.StakedValidators()
	}
	var vals []map[string]any
	var totalPower, quorumPower uint64
	var nextProp string
	if vs != nil {
		totalPower = vs.TotalPower
		quorumPower = vs.QuorumPower()
		nextProp = vs.ProposerForHeight(n.Chain.Height()+1, n.Chain.Tip().Hash()).Address.String()
		for _, v := range vs.Validators {
			pct := 0.0
			if totalPower > 0 {
				pct = 100.0 * float64(v.VotingPower) / float64(totalPower)
			}
			onChain := n.Chain.ValidatorStakeOf(v.Address)
			src := "genesis_bootstrap_weight"
			if onChain > 0 {
				src = "onchain_stake"
			}
			vals = append(vals, map[string]any{
				"address":            v.Address.String(),
				"voting_power":       v.VotingPower,
				"stake_noe":          noetsToNOE(v.VotingPower),
				"onchain_staked_noe": noetsToNOE(onChain),
				"stake_source":       src,
				"share_pct":          pct,
			})
		}
	}
	validatorsObj := map[string]any{
		"bft_active":             bftActive,
		"dynamic_bft_enabled":    n.Chain.AutoSyncValidators(),
		"validator_count":        len(vals),
		"total_stake_noe":        noetsToNOE(totalPower),
		"quorum_power":           quorumPower,
		"min_validator_stake":    noetsToNOE(ledger.MinValidatorStakeNoets),
		"fee_burn_bps":           ledger.FeeBurnBps,
		"fee_proposer_share_bps": 10000 - ledger.FeeBurnBps,
		"total_proposer_fees":    noetsToNOE(n.Chain.TotalProposerFees()),
		"next_proposer":          nextProp,
		"validators":             vals,
	}

	// Recent blocks (newest first, max 12)
	cnt := n.Chain.BlockCount()
	var recentBlocks []*ledger.Block
	if cnt > 0 {
		start := uint64(0)
		if cnt > 12 {
			start = uint64(cnt - 12)
		}
		recentBlocks = n.Chain.BlockRange(start, uint64(cnt-1))
	}
	blocks := make([]map[string]any, 0, len(recentBlocks))
	for i := len(recentBlocks) - 1; i >= 0; i-- {
		b := recentBlocks[i]
		qcVotes := 0
		if b.QC != nil {
			qcVotes = len(b.QC.Votes)
		}
		blocks = append(blocks, map[string]any{
			"height":        b.Header.Height,
			"round":         b.Header.Round,
			"epoch":         b.Header.Epoch,
			"hash":          b.Hash().Hex(),
			"prev_hash":     b.Header.PrevHash.Hex(),
			"exam_root":     b.Header.ExamRoot.Hex(),
			"tx_count":      len(b.Txs),
			"qc_votes":      qcVotes,
			"proposer":      b.Header.Proposer.Short(),
			"timestamp":     b.Header.TimestampUnix,
			"baseline_arch": b.Header.BaselineArchHash.Hex(),
		})
	}

	// Storage & DAS stats
	var totalDedupSaved, totalGCBytes uint64
	var totalGCChunks int
	for _, s := range n.Chain.EpochHistorySnapshot() {
		totalDedupSaved += s.DedupSavedBytes
		totalGCBytes += s.GCReclaimedBytes
		totalGCChunks += s.GCReclaimedChunks
	}
	storageObj := map[string]any{
		"live_chunks":        n.Store.ChunkCount(),
		"live_bytes":         n.Store.TotalBytes(),
		"total_dedup_saved":  totalDedupSaved,
		"total_gc_chunks":    totalGCChunks,
		"total_gc_bytes":     totalGCBytes,
		"das_samples_per_ep": n.Chain.DASSamples(),
	}

	lineage := make([]BrainGeneration, len(n.Lineage))
	copy(lineage, n.Lineage)
	epochs := make([]*protocol.EpochSummary, len(n.Chain.EpochHistorySnapshot()))
	copy(epochs, n.Chain.EpochHistorySnapshot())

	bounties := []bountyDTO{}

	activeNeurons := 1 + peers
	if len(vals) > activeNeurons {
		activeNeurons = len(vals)
	}

	// Layer 1 multi-source RealityBundle provenance (latest sealed epoch, honoring Axiom 2).
	var examBundleObj map[string]any
	activeExamLocked := n.Chain.ActiveEpochFutureBlockHash().IsZero()
	if b, ok := n.ExamBundles[ep]; ok && b != nil {
		examBundleObj = buildExamBundlePulseDTO(b, false, hExam)
	} else {
		var latestEp uint64
		var latestBundle *miner.RealityBundle
		for bep, b := range n.ExamBundles {
			if b != nil && bep <= ep && bep >= latestEp {
				latestEp = bep
				latestBundle = b
			}
		}
		if latestBundle != nil {
			examBundleObj = buildExamBundlePulseDTO(latestBundle, activeExamLocked, hExam)
		}
	}

	// Capture deterministic Layer 2 seed (active epoch once H_exam is sealed, else latest finalized H_exam).
	formalEp := ep
	formalHExam := hExam
	formalSeed := n.Chain.ActiveEpochFutureBlockHash()
	if formalSeed.IsZero() && ep > 1 {
		for prevEp := ep - 1; prevEp >= 1; prevEp-- {
			_, _, prevHExam, _, _ := n.Chain.Schedule().Bounds(prevEp)
			if b, ok := n.Chain.BlockAt(prevHExam); ok {
				formalEp = prevEp
				formalHExam = prevHExam
				formalSeed = b.Hash()
				break
			}
		}
	}

	n.mu.RUnlock()

	formalExamObj := buildFormalExamPulseDTO(formalEp, formalHExam, formalSeed, activeExamLocked, ep, hExam)

	return SynapsePulse{
		Schema:        "noegesis/synapse-pulse/v1",
		PushedAtUnix:  time.Now().Unix(),
		ActiveNeurons: activeNeurons,
		Status:        status,
		Validators:    validatorsObj,
		Lineage:       lineage,
		Epochs:        epochs,
		Blocks:        blocks,
		Bounties:      bounties,
		Storage:       storageObj,
		ExamBundle:    examBundleObj,
		FormalExam:    formalExamObj,
	}
}

func buildExamBundlePulseDTO(b *miner.RealityBundle, activeLocked bool, nextHExam uint64) map[string]any {
	srcCopy := make(map[string]int, len(b.SourceBytes))
	for k, v := range b.SourceBytes {
		srcCopy[k] = v
	}
	return map[string]any{
		"epoch":               b.Epoch,
		"mode":                "layer1-live-feeds",
		"active_epoch_locked": activeLocked,
		"next_h_exam":         nextHExam,
		"cutoff_unix":         b.CutoffUnix,
		"future_block_hash":   b.FutureBlockHash.Hex(),
		"exam_root":           b.ExamRoot.Hex(),
		"canary_root":         b.CanaryRoot.Hex(),
		"exam_bytes":          len(b.RawBytes),
		"source_bytes":        srcCopy,
	}
}

func buildFormalExamPulseDTO(ep, hExam uint64, seed crypto.Hash, activeLocked bool, activeEp, nextHExam uint64) map[string]any {
	if seed.IsZero() {
		return map[string]any{
			"available":           false,
			"layer":               "layer2-zero-oracle-formal",
			"epoch":               activeEp,
			"active_epoch":        activeEp,
			"active_epoch_locked": true,
			"next_h_exam":         nextHExam,
			"reason":              "awaiting H_exam (Axiom 2 Arrow of Time)",
		}
	}
	suite, err := miner.GenerateLayer2FormalExam(ep, seed, 28)
	if err != nil {
		return nil
	}
	// Include 1 representative task per category (7 tasks total) to keep SynapsePulse compact.
	seenCat := make(map[string]bool, len(suite.CategoryCounts))
	samples := make([]miner.FormalTask, 0, len(suite.CategoryCounts))
	for _, task := range suite.Tasks {
		if !seenCat[task.Category] {
			seenCat[task.Category] = true
			samples = append(samples, task)
		}
	}
	return map[string]any{
		"available":           true,
		"layer":               "layer2-zero-oracle-formal",
		"epoch":               suite.Epoch,
		"active_epoch":        activeEp,
		"h_exam_height":       hExam,
		"active_epoch_locked": activeLocked,
		"next_h_exam":         nextHExam,
		"future_block_hash":   suite.FutureBlockHash.Hex(),
		"exam_root":           suite.ExamRoot.Hex(),
		"task_count":          suite.TaskCount,
		"byte_len":            suite.ByteLen,
		"category_counts":     suite.CategoryCounts,
		"sample_tasks":        samples,
	}
}

func (n *DevnetNode) handleSynapsePulse(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, n.BuildSynapsePulse())
}

// DefaultMaxSSEClients bounds concurrent /synapse/stream SSE connections per node
// to prevent goroutine and ticker resource exhaustion.
const (
	DefaultMaxSSEClients      int32 = 64
	DefaultMaxSSEClientsPerIP int   = 4
	DefaultSSEWriteTimeout          = 5 * time.Second
)

func sseClientIPKey(remoteAddr string) string {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Is6() {
			if pfx, perr := addr.Prefix(64); perr == nil {
				return pfx.Masked().String()
			}
		}
		return addr.String()
	}
	if host == "" {
		return "unknown"
	}
	return host
}

// handleSynapseStream serves a live Server-Sent Events (SSE) stream of telemetry
// snapshots directly from this full node, replacing pull-based JSON-RPC polling.
func (n *DevnetNode) handleSynapseStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, fmt.Errorf("streaming unsupported"))
		return
	}
	limit := n.maxSSEClients
	if limit <= 0 {
		limit = DefaultMaxSSEClients
	}
	cur := n.sseClients.Add(1)
	if cur > limit {
		n.sseClients.Add(-1)
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusTooManyRequests, fmt.Errorf("too many concurrent SSE streams (max %d)", limit))
		return
	}
	defer n.sseClients.Add(-1)

	perIPLimit := n.maxSSEClientsPerIP
	if perIPLimit <= 0 {
		perIPLimit = DefaultMaxSSEClientsPerIP
	}
	ipKey := sseClientIPKey(r.RemoteAddr)
	n.sseIPMu.Lock()
	if n.sseClientsByIP == nil {
		n.sseClientsByIP = make(map[string]int)
	}
	if n.sseClientsByIP[ipKey] >= perIPLimit {
		n.sseIPMu.Unlock()
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusTooManyRequests, fmt.Errorf("too many concurrent SSE streams from %s (max %d)", ipKey, perIPLimit))
		return
	}
	n.sseClientsByIP[ipKey]++
	n.sseIPMu.Unlock()
	defer func() {
		n.sseIPMu.Lock()
		if n.sseClientsByIP[ipKey] <= 1 {
			delete(n.sseClientsByIP, ipKey)
		} else {
			n.sseClientsByIP[ipKey]--
		}
		n.sseIPMu.Unlock()
	}()

	writeTimeout := n.sseWriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultSSEWriteTimeout
	}
	rc := http.NewResponseController(w)

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")

	writeSSE := func(format string, args ...any) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	sendPulse := func(p SynapsePulse) bool {
		raw, err := json.Marshal(p)
		if err != nil {
			return false
		}
		return writeSSE("event: pulse\ndata: %s\n\n", raw)
	}

	p := n.BuildSynapsePulse()
	lastSig := fmt.Sprintf("%d:%s:%d", p.Status.Height, p.Status.TipHash, p.ActiveNeurons)
	if !sendPulse(p) {
		return
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	hb := 0
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			cur := n.BuildSynapsePulse()
			sig := fmt.Sprintf("%d:%s:%d", cur.Status.Height, cur.Status.TipHash, cur.ActiveNeurons)
			if sig != lastSig {
				lastSig = sig
				if !sendPulse(cur) {
					return
				}
				hb = 0
			} else {
				hb++
				if hb >= 7 {
					hb = 0
					if !writeSSE("event: heartbeat\ndata: {\"ts\":%d,\"live\":true}\n\n", time.Now().Unix()) {
						return
					}
				}
			}
		}
	}
}

// StartSynapseRelay pushes sanitized Neural Pulses outbound to a remote Synapse
// edge relay (e.g. https://noegesis.com/synapse/ingest) whenever chain height
// advances or on a periodic heartbeat, requiring zero open inbound ports.
func (n *DevnetNode) StartSynapseRelay(relayURL, bearerToken string, interval time.Duration) {
	relayURL = strings.TrimSpace(relayURL)
	if relayURL == "" {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	n.bftMu.Lock()
	if n.synapseStop != nil {
		n.bftMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	n.synapseStop = stopCh
	n.bftWG.Add(1)
	n.bftMu.Unlock()

	client := &http.Client{Timeout: 8 * time.Second}
	push := func() {
		pulse := n.BuildSynapsePulse()
		body, err := json.Marshal(pulse)
		if err != nil {
			return
		}
		req, err := http.NewRequest(http.MethodPost, relayURL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if bearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+bearerToken)
		}
		resp, err := client.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}

	go func() {
		defer n.bftWG.Done()
		push()
		var lastH uint64
		n.mu.RLock()
		lastH = n.Chain.Height()
		n.mu.RUnlock()
		lastPush := time.Now()

		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				n.mu.RLock()
				h := n.Chain.Height()
				n.mu.RUnlock()
				if h != lastH || time.Since(lastPush) >= interval {
					lastH = h
					lastPush = time.Now()
					push()
				}
			}
		}
	}()
}
