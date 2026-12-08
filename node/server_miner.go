package node

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
)

func decodeHash32(hexStr string) (ncrypto.Hash, error) {
	var h ncrypto.Hash
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 32 {
		return h, fmt.Errorf("expected 64-char hex 32-byte hash")
	}
	copy(h[:], b)
	return h, nil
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

// handleMinerCommit accepts a devnet-only named-account blind commitment.
// Per AGENTS.md §2.8, private keys (miner_seed_hex) and custodial node-identity
// signing (use_node_identity) are strictly rejected over HTTP; on testnet/mainnet
// miners sign locally with `noegesis-wallet commit` and broadcast via POST /api/tx/submit.
func (n *DevnetNode) handleMinerCommit(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/miner/commit") {
		return
	}
	var req struct {
		Miner      string `json:"miner"`
		ArchHash   string `json:"arch_hash"`
		WeightRoot string `json:"weight_root"`
		NonceHex   string `json:"nonce_hex"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid commit payload (note: miner_seed_hex and use_node_identity are forbidden over HTTP; use noegesis-wallet + POST /api/tx/submit): %w", err))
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

	if req.Miner == "" {
		req.Miner = "PyTorchMiner"
	}
	txID, err := n.SubmitExternalCommit(req.Miner, archHash, weightRoot, nonceHash)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var minerAddr, minerShort string
	if kp, ok := n.Accounts[req.Miner]; ok {
		minerAddr = kp.Address.Hex()
		minerShort = kp.Address.Short()
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"tx_id":         txID.Hex(),
		"miner_address": minerAddr,
		"miner_short":   minerShort,
	})
}

// handleMinerBootstrapCommit rejects all custodial HTTP bootstrap signing requests.
// Per AGENTS.md §2.8, the node never signs user transactions with its own key
// or accepts private keys over HTTP. Clients mine the micro-PoW ticket and sign
// TxBootstrapCommit locally via `noegesis-wallet bootstrap-commit` and submit
// via POST /api/tx/submit.
func (n *DevnetNode) handleMinerBootstrapCommit(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusForbidden, errors.New("POST /api/miner/bootstrap_commit custodial HTTP signing has been removed (no private keys or node-identity signing over HTTP); sign TxBootstrapCommit locally with `noegesis-wallet bootstrap-commit` and broadcast via POST /api/tx/submit"))
}

// handleMinerReveal accepts a devnet-only named-account .noe reveal.
// Per AGENTS.md §2.8, private keys (miner_seed_hex) and custodial node-identity
// signing (use_node_identity) are strictly rejected over HTTP; on testnet/mainnet
// miners sign locally with `noegesis-wallet reveal` and broadcast via POST /api/tx/submit.
func (n *DevnetNode) handleMinerReveal(w http.ResponseWriter, r *http.Request) {
	if !n.requireDevnetOnly(w, "POST /api/miner/reveal") {
		return
	}
	var req struct {
		Miner       string `json:"miner"`
		BrainBase64 string `json:"brain_base64"`
		NonceHex    string `json:"nonce_hex"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid reveal payload (note: miner_seed_hex and use_node_identity are forbidden over HTTP; use noegesis-wallet + POST /api/tx/submit): %w", err))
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

	if req.Miner == "" {
		req.Miner = "PyTorchMiner"
	}
	txID, cLoss, fLoss, err := n.SubmitExternalReveal(req.Miner, brainBytes, nonceHash)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var minerAddr, minerShort string
	if kp, ok := n.Accounts[req.Miner]; ok {
		minerAddr = kp.Address.Hex()
		minerShort = kp.Address.Short()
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

// handleMinerTrainEpoch runs a devnet-only off-chain training + full 7-stage epoch evolution.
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
