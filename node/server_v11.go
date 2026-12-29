package node

import (
	"encoding/hex"
	"errors"
	"fmt"
	ncrypto "github.com/noegesis/noegesis/crypto"
	"math"
	"net/http"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

// Handler serves the v11 node with the same host, origin, content type
// and body limits as the existing node. Its CLI binds only to loopback.
func (n *SyncNodeV11) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/balance", n.handleBalanceV11)
	mux.HandleFunc("GET /api/exam/current", n.handleExamV11)
	mux.HandleFunc("GET /api/tx", n.handleTxV11)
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
	known := n.peer.KnownPeers()
	if len(known) > MaxStatusKnownPeers {
		known = known[:MaxStatusKnownPeers]
	}
	var bpb *float64
	if status.Generation > 0 {
		value := float64(status.WinnerLoss) / 1e6 / math.Ln2
		bpb = &value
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
		"network": n.mode, "network_id": n.peer.NetworkID, "protocol_version": p2p.CurrentProtocolVersion,
		"client_version": p2p.CurrentClientVersion, "chain_verified": n.FatalError() == nil,
		"peer_count": n.peer.PeerCount(), "known_peers": known,
		"bft_active": len(signing) > 0, "fee_proposer_share_bps": protocol.BasisPoints - ledger.FeeBurnBps,
		"genesis_hash": n.genesis.GenesisHash().Hex(), "height": tip.Height,
		"block_hash": tip.Hash().Hex(), "epoch": status.Epoch,
		"h_start": status.Start, "h_commit": status.Commit, "h_exam": status.Exam, "h_reveal": status.Reveal, "h_final": status.Final,
		"tier_id": status.Tier, "min_bond_noets": status.MinBond, "total_minted_noe": noetsToNOE(status.Minted),
		"bootstrap_open": status.Free, "bootstrap_difficulty_bits": status.Difficulty, "zero_premine": n.mode != NetworkDevnet,
		"generation": status.Generation, "baseline_name": status.Baseline, "baseline_bits_per_byte": bpb,
		"peers": n.peer.PeerCount(), "mempool_count": status.Pending,
		"baseline_arch_hash": tip.BaselineArchHash.Hex(), "baseline_weight_root": tip.BaselineWeightRoot.Hex(),
	})
}

func (n *SyncNodeV11) handleBalanceV11(w http.ResponseWriter, r *http.Request) {
	addr, err := ncrypto.ParseAddress(r.URL.Query().Get("address"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	a, err := n.peer.AccountStatusV11(addr)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"address": addr.String(), "address_hex": addr.Hex(), "liquid_noe": noetsToNOE(a.Liquid), "locked_noe": noetsToNOE(a.Locked),
		"total_noe": noetsToNOE(a.Liquid + a.Locked), "liquid_noets": a.Liquid, "locked_noets": a.Locked,
		"nonce": a.Nonce, "pending_nonce": a.Pending, "height": a.Tip.Height, "tip_hash": a.Tip.Hash().Hex(), "chain_verified": n.FatalError() == nil,
	})
}

func (n *SyncNodeV11) handleExamV11(w http.ResponseWriter, _ *http.Request) {
	epoch, canary, full := n.peer.CurrentExamV11()
	if canary == nil || full == nil {
		writeJSON(w, http.StatusOK, map[string]any{"epoch": epoch, "available": false})
		return
	}
	convert := func(tokens []uint32) []byte {
		data := make([]byte, len(tokens))
		for i, v := range tokens {
			data[i] = byte(v)
		}
		return data
	}
	writeJSON(w, http.StatusOK, map[string]any{"epoch": epoch, "available": true,
		"canary_hash": canary.Hash().Hex(), "full_hash": full.Hash().Hex(),
		"canary_base64": convert(canary.Tokens), "full_base64": convert(full.Tokens)})
}

func (n *SyncNodeV11) handleTxV11(w http.ResponseWriter, r *http.Request) {
	var id ncrypto.Hash
	raw := r.URL.Query().Get("id")
	if len(raw) != 2*len(id) {
		writeErr(w, http.StatusBadRequest, errors.New("expected a 32-byte witness transaction ID"))
		return
	}
	if _, err := hex.Decode(id[:], []byte(raw)); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	height, ok := n.peer.RecentTransactionV11(id)
	if !ok {
		writeErr(w, http.StatusNotFound, errors.New("transaction not found in the last 128 blocks"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tx_id": id.Hex(), "status": "included", "block_height": height})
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

// Four independent clients can submit concurrently. Bound expensive body
// decoding and verification per node, even across multiple Handler instances.
const maxHTTPSubmitsV11 = 4

func (n *SyncNodeV11) handleSubmitV11(w http.ResponseWriter, r *http.Request) {
	select {
	case n.submitSlots <- struct{}{}:
		defer func() { <-n.submitSlots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusTooManyRequests, errors.New("too many concurrent submissions"))
		return
	}
	tx, err := decodeSignedTx(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if r.Context().Err() != nil {
		return
	}
	id, err := n.SubmitSignedTx(tx)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"wtxid": id.Hex(), "tx_id": id.Hex(), "type": tx.Type.String(), "sender": tx.Sender.String(),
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
