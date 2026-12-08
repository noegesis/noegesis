package node

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"

	ncrypto "github.com/noegesis/noegesis/crypto"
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
// encoded with p2p.EncodeTx (base64). Per AGENTS.md §2.8 (Consensus Invariant #8),
// this is the ONLY state-changing transaction submission endpoint on devnet,
// testnet, and mainnet — the node holds zero user private keys and never signs
// user transactions on behalf of HTTP callers.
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
