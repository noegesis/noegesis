package node

import (
	"encoding/json"
	"net/http"

	"github.com/noegesis/noegesis/protocol"
)

// StatusResponse is returned by GET /api/status.
type StatusResponse struct {
	Height              uint64 `json:"height"`
	TipHash             string `json:"tip_hash"`
	Epoch               uint64 `json:"epoch"`
	Stage               string `json:"stage"`
	HStart              uint64 `json:"h_start"`
	HCommit             uint64 `json:"h_commit"`
	HExam               uint64 `json:"h_exam"`
	HReveal             uint64 `json:"h_reveal"`
	HFinal              uint64 `json:"h_final"`
	MempoolCount        int    `json:"mempool_count"`
	BaselineName        string `json:"baseline_name"`
	BaselineArchHash    string `json:"baseline_arch_hash"`
	BaselineWeightRoot  string `json:"baseline_weight_root"`
	CirculatingNOE      float64 `json:"circulating_noe"`
	TotalMintedNOE      float64 `json:"total_minted_noe"`
	TotalBurnedNOE      float64 `json:"total_burned_noe"`
	RemainingReserveNOE float64 `json:"remaining_reserve_noe"`
	ChainVerified       bool   `json:"chain_verified"`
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
}

// AccountDTO is a JSON view of a devnet account.
type AccountDTO struct {
	Name        string  `json:"name"`
	Address     string  `json:"address"`
	BalanceNOE  float64 `json:"balance_noe"`
	LockedNOE   float64 `json:"locked_noe"`
	Nonce       uint64  `json:"nonce"`
}

// Handler returns the HTTP handler serving the dashboard and JSON API.
func (n *DevnetNode) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", n.handleDashboard)
	mux.HandleFunc("GET /api/status", n.handleStatus)
	mux.HandleFunc("GET /api/blocks", n.handleBlocks)
	mux.HandleFunc("GET /api/epochs", n.handleEpochs)
	mux.HandleFunc("GET /api/accounts", n.handleAccounts)
	mux.HandleFunc("POST /api/block/produce", n.handleProduceBlock)
	mux.HandleFunc("POST /api/tx/transfer", n.handleTransfer)
	mux.HandleFunc("POST /api/demo/commit", n.handleDemoCommit)
	mux.HandleFunc("POST /api/demo/reveal", n.handleDemoReveal)
	mux.HandleFunc("POST /api/demo/challenge", n.handleDemoChallenge)
	return mux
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
	n.mu.RLock()
	defer n.mu.RUnlock()

	ep := n.Chain.ActiveEpoch.Epoch
	hStart, hCommit, hExam, hReveal, hFinal := n.Chain.Schedule.Bounds(ep)
	base := n.Chain.ActiveEpoch.Baseline
	verified := n.Chain.VerifyChain() == nil

	writeJSON(w, http.StatusOK, StatusResponse{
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
		BaselineName:        base.Name,
		BaselineArchHash:    base.ArchHash().Hex(),
		BaselineWeightRoot:  base.WeightRoot().Hex(),
		CirculatingNOE:      noetsToNOE(n.Chain.Ledger.CirculatingSupply()),
		TotalMintedNOE:      noetsToNOE(n.Chain.Ledger.TotalMinted),
		TotalBurnedNOE:      noetsToNOE(n.Chain.Ledger.TotalBurned),
		RemainingReserveNOE: noetsToNOE(n.Chain.Ledger.RemainingReserve()),
		ChainVerified:       verified,
	})
}

func (n *DevnetNode) handleBlocks(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	blocks := n.Chain.Blocks
	start := 0
	if len(blocks) > 25 {
		start = len(blocks) - 25
	}
	out := make([]BlockDTO, 0, len(blocks)-start)
	for i := len(blocks) - 1; i >= start; i-- {
		b := blocks[i]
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

	out := make([]AccountDTO, 0, len(n.AccOrder))
	for _, name := range n.AccOrder {
		kp := n.Accounts[name]
		out = append(out, AccountDTO{
			Name:       name,
			Address:    kp.Address.Short(),
			BalanceNOE: noetsToNOE(n.Chain.Ledger.Balances[kp.Address]),
			LockedNOE:  noetsToNOE(n.Chain.Ledger.LockedBonds[kp.Address]),
			Nonce:      n.Chain.NextNonce(kp.Address),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (n *DevnetNode) handleProduceBlock(w http.ResponseWriter, r *http.Request) {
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

func (n *DevnetNode) handleDemoCommit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Miner string `json:"miner"`
		Brain string `json:"brain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	txID, err := n.SubmitDemoCommit(req.Miner, req.Brain)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"tx_id": txID.Hex()})
}

func (n *DevnetNode) handleDemoReveal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Miner string `json:"miner"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	txID, err := n.SubmitDemoReveal(req.Miner)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"tx_id": txID.Hex()})
}

func (n *DevnetNode) handleDemoChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenger string `json:"challenger"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	txID, err := n.SubmitDemoChallenge(req.Challenger)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"tx_id": txID.Hex()})
}
