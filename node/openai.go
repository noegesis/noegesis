package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/miner"
)

// handleOpenAIModels serves GET /v1/models so any OpenAI-compatible SDK, IDE,
// or autonomous AI Agent can discover the live evolving Noegesis baseline.
func (n *DevnetNode) handleOpenAIModels(w http.ResponseWriter, _ *http.Request) {
	n.mu.RLock()
	defer n.mu.RUnlock()

	type modelObj struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}

	models := make([]modelObj, 0, len(n.Lineage)+1)
	models = append(models, modelObj{
		ID:      "noegesis-latest",
		Object:  "model",
		Created: n.BaseTime,
		OwnedBy: "noegesis-open-ratchet",
	})
	for _, g := range n.Lineage {
		models = append(models, modelObj{
			ID:      fmt.Sprintf("noegesis-gen%d", g.Generation),
			Object:  "model",
			Created: n.BaseTime + int64(g.Epoch),
			OwnedBy: g.Winner,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   models,
	})
}

// handleOpenAIChatCompletions serves POST /v1/chat/completions using pure-integer
// SPEC-001/002 deterministic inference on the active open-source global brain.
func (n *DevnetNode) handleOpenAIChatCompletions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
		MaxTokens int `json:"max_tokens"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if len(req.Messages) == 0 {
		writeErr(w, http.StatusBadRequest, errors.New("messages cannot be empty"))
		return
	}

	// Assemble byte prompt from chat messages (focusing on latest user/system content)
	var sb strings.Builder
	for i, m := range req.Messages {
		if i > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(m.Content)
	}
	promptStr := sb.String()
	if len(promptStr) == 0 {
		writeErr(w, http.StatusBadRequest, errors.New("prompt content cannot be empty"))
		return
	}
	if req.MaxTokens <= 0 {
		req.MaxTokens = 48
	}
	if req.MaxTokens > 256 {
		req.MaxTokens = 256
	}

	n.mu.RLock()
	genIdx := len(n.Lineage) - 1
	if strings.HasPrefix(req.Model, "noegesis-gen") {
		if parsed, err := strconv.Atoi(strings.TrimPrefix(req.Model, "noegesis-gen")); err == nil && parsed >= 0 && parsed < len(n.Lineage) {
			genIdx = parsed
		}
	} else if req.Model != "" && req.Model != "noegesis-latest" {
		for i, g := range n.Lineage {
			if g.Name == req.Model {
				genIdx = i
				break
			}
		}
	}
	gen := n.Lineage[genIdx]
	limits := n.Chain.Policy().Tier
	peers := n.PeerCount()
	netMode := n.Network.Mode
	n.mu.RUnlock()

	if gen.Generation == 0 {
		msg := fmt.Sprintf(
			"Node is at Genesis Gen #0 (%s, uniform 8.000 bpb prior; peers=%d, network=%s) and cannot produce meaningful text completions yet (Gen #0 assigns identical 0 logits to all 256 bytes). Connect to peers to sync an evolved brain (>= Gen #1), or restart with -network devnet and train Gen #1 in Studio.",
			gen.Name, peers, netMode,
		)
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": map[string]any{
				"message": msg,
				"type":    "service_unavailable",
				"code":    "genesis_unsynced_gen0",
			},
		})
		return
	}

	promptBytes := []byte(promptStr)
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

	now := time.Now().Unix()
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      fmt.Sprintf("noe-cmpl-gen%d-%d", gen.Generation, now),
		"object":  "chat.completion",
		"created": now,
		"model":   fmt.Sprintf("noegesis-gen%d (%s)", gen.Generation, gen.Name),
		"choices": []map[string]any{
			{
				"index": 0,
				"message": map[string]string{
					"role":    "assistant",
					"content": string(genBytes),
				},
				"finish_reason": "length",
			},
		},
		"usage": map[string]int{
			"prompt_tokens":     len(toks),
			"completion_tokens": len(genBytes),
			"total_tokens":      len(toks) + len(genBytes),
		},
		"noegesis": map[string]any{
			"generation":           gen.Generation,
			"brain_name":           gen.Name,
			"arch_hash":            gen.ArchHash,
			"weight_root":          gen.WeightRoot,
			"prompt_bits_per_byte": miner.MicroNatsToBitsPerByte(res.PromptLossMicroNats),
			"gas_per_token":        res.GasPerToken,
			"pure_integer":         true,
		},
	})
}

// handleBrainInfer runs live pure-integer greedy inference on the active
// global open-source brain (or a selected generation) for any prompt.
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
	limits := n.Chain.Policy().Tier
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

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
