package node

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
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

func decodeSignedTx(body io.Reader) (*ledger.Tx, error) {
	// A struct decoder accepts repeated and case-folded field names. Check
	// tokens so there is exactly one unambiguous signed transaction.
	dec := json.NewDecoder(body)
	invalid := errors.New("expected one object with only tx_base64")
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, invalid
	}
	if tok, err := dec.Token(); err != nil || tok != "tx_base64" {
		return nil, invalid
	}
	var encoded string
	if err := dec.Decode(&encoded); err != nil || encoded == "" {
		return nil, invalid
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, invalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("tx_base64: %w", err)
	}
	tx, err := p2p.DecodeTx(raw)
	if err != nil {
		return nil, fmt.Errorf("decode signed tx: %w", err)
	}
	return tx, nil
}

// handleSubmitSignedTx accepts any client-signed ML-DSA-65 ledger transaction
// encoded with p2p.EncodeTx (base64). Per AGENTS.md §2.8 (Consensus Invariant #8),
// this is the ONLY state-changing transaction submission endpoint on devnet,
// testnet, and mainnet — the node holds zero user private keys and never signs
// user transactions on behalf of HTTP callers.
func (n *DevnetNode) handleSubmitSignedTx(w http.ResponseWriter, r *http.Request) {
	tx, err := decodeSignedTx(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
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
