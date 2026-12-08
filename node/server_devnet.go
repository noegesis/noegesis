package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/noegesis/noegesis/protocol"
)

func (n *DevnetNode) requireDevnetOnly(w http.ResponseWriter, endpoint string) bool {
	if n.Network.Mode != NetworkDevnet {
		writeErr(w, http.StatusForbidden, fmt.Errorf("%s is restricted to -network devnet (current network: %s); sign transactions locally with noegesis-wallet and broadcast via POST /api/tx/submit", endpoint, n.Network.Mode))
		return false
	}
	return true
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
