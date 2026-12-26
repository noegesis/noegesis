package node

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/noegesis/noegesis/p2p"
)

// Handler serves the rehearsal node with the same host, origin, content type
// and body limits as the existing node. Its CLI binds only to loopback.
func (n *SyncNodeV11) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", n.handleStatusV11)
	mux.HandleFunc("GET /api/block", n.handleBlockV11)
	mux.HandleFunc("POST /api/tx/submit", n.handleSubmitV11)
	mux.HandleFunc("GET /api/brain/download", n.handleExportV11)
	mux.HandleFunc("GET /api/brain/provenance", n.handleExportV11)
	return httpPolicy{}.guard(mux)
}

func (n *SyncNodeV11) handleStatusV11(w http.ResponseWriter, _ *http.Request) {
	status, err := n.peer.CertifiedStatusV11()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err)
		return
	}
	tip := status.Tip
	var round *uint32
	var step *uint8
	if height, r, s, ok := n.peer.BFTRoundState(); ok && height == tip.Height+1 {
		round, step = &r, &s
	}
	observed := n.peer.ObservedCommitSignedHeights()
	signing := make([]ValidatorSigningStatus, len(status.Validators))
	for i, addr := range status.Validators {
		signing[i].Address = addr.String()
		height := status.LastSigned[addr]
		if h := observed[addr]; h > height && h <= tip.Height {
			height = h
		}
		if height > 0 {
			signing[i].LastSignedHeight = &height
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tip_hash": tip.Hash().Hex(), "state_root": tip.StateRoot.Hex(),
		"current_round": round, "current_step": step,
		"validator_count": len(signing), "validator_signing": signing,
		"network": n.mode, "network_id": n.peer.NetworkID, "protocol_version": 11,
		"genesis_hash": n.genesis.GenesisHash().Hex(), "height": tip.Height,
		"block_hash": tip.Hash().Hex(), "epoch": tip.Epoch,
		"peers": n.peer.PeerCount(), "mempool_count": status.Pending,
		"baseline_arch_hash": tip.BaselineArchHash.Hex(), "baseline_weight_root": tip.BaselineWeightRoot.Hex(),
	})
}

func (n *SyncNodeV11) handleBlockV11(w http.ResponseWriter, r *http.Request) {
	height, ok := blockHeightQuery(w, r)
	if !ok {
		return
	}
	entry, ok := n.peer.BlockCommitmentV11(height)
	if !ok {
		writeErr(w, http.StatusNotFound, fmt.Errorf("block at height %d not found", height))
		return
	}
	writeJSON(w, http.StatusOK, BlockCommitmentResponse{
		Height: height, Hash: entry.Hash.Hex(), StateRoot: entry.StateRoot.Hex(),
		GenesisHash: n.genesis.GenesisHash().Hex(),
	})
}

func (n *SyncNodeV11) handleSubmitV11(w http.ResponseWriter, r *http.Request) {
	tx, err := decodeSignedTx(r.Body, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	id, err := n.SubmitSignedTx(tx)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"wtxid": id.Hex(), "type": tx.Type.String(), "sender": tx.Sender.String(),
		"nonce": tx.Nonce, "mempool_count": n.peer.PendingTxCountV11(),
	})
}

func (n *SyncNodeV11) handleExportV11(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/brain/provenance" && n.genesis.State.Committee.Validators == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "bft_proof_unavailable"})
		return
	}
	// A single replay at a time bounds concurrent memory use. Hold no
	// consensus lock during disk reads, verification or response writes.
	select {
	case n.exportSlot <- struct{}{}:
		defer func() { <-n.exportSlot }()
	default:
		writeErr(w, http.StatusServiceUnavailable, errors.New("model export already in progress"))
		return
	}
	tip, err := n.peer.CertifiedTipV11()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err)
		return
	}
	state := n.genesis
	snapshot := newProvenanceSnapshotV11(n.peer.NetworkID, state)
	for height := uint64(1); height <= tip.Height; height++ {
		if r.Context().Err() != nil {
			return
		}
		frame, err := n.history.ReadCertifiedV11(height)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		record, err := p2p.ReplayCertifiedRecordV11(state, frame)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		if err := snapshot.appendCertified(state, record); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		state = record.State
	}
	if state.TipHeader().Hash() != tip.Hash() {
		writeErr(w, http.StatusInternalServerError, ErrCorruptBlocksLog)
		return
	}
	if r.URL.Path == "/api/brain/provenance" {
		snapshot.ServeHTTP(w, r)
		return
	}
	index, err := brainGenerationIndex(r, len(snapshot.Generations))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	model, err := snapshot.EncodeGenerationV11(index)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="generation-%d.noe"`, index))
	_, _ = w.Write(model)
}
