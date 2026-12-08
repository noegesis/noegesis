package evalvm

// InferResult holds pure-integer deterministic inference outputs on a prompt
// byte/token sequence, including next-token predictions and exact Loss_int64.
type InferResult struct {
	PromptLossMicroNats int64    // Mean cross-entropy over prompt tokens (if len >= 2)
	GeneratedTokens     []uint32 // Greedy argmax continuation tokens
	TopNextTokens       []uint32 // Top-K predicted next tokens after the prompt
	TopNextLogits       []int32  // Corresponding Q16.16 logits
	GasPerToken         uint64
}

// InferGreedy deterministically feeds prompt tokens through brain (preserving
// persistent recurrent StateRegs across steps), scores exact Loss_int64 on the
// prompt itself, returns topK next-token candidates, and generates genSteps
// continuation tokens via pure-integer argmax (zero floating-point).
func InferGreedy(brain *Brain, prompt []uint32, genSteps int, topK int, limits TierLimits) (*InferResult, error) {
	gasPerToken, err := brain.Validate(limits)
	if err != nil {
		return nil, err
	}
	if len(prompt) == 0 {
		return nil, ErrInvalidExam
	}
	for _, tok := range prompt {
		if tok >= brain.Program.VocabSize {
			return nil, ErrTargetOutOfRange
		}
	}
	if genSteps < 0 {
		genSteps = 0
	}
	if topK <= 0 {
		topK = 5
	}
	if topK > int(brain.Program.VocabSize) {
		topK = int(brain.Program.VocabSize)
	}

	p := brain.Program
	regs, isState := allocRegisters(p)
	var maxDim uint32
	for _, d := range p.RegisterDims {
		if d > maxDim {
			maxDim = d
		}
	}
	scratch := make([]int32, maxDim)
	attnScratch := newAttnScratch(p)

	var runningLoss int64
	var lossSteps int64

	// Feed prompt tokens and score prompt cross-entropy
	for i := 0; i < len(prompt); i++ {
		zeroTransientRegisters(regs, isState)
		executeTokenStep(brain, regs, scratch, attnScratch, prompt[i], uint64(i), nil)
		if i+1 < len(prompt) {
			l, err := CrossEntropyMicroNats(regs[p.OutputReg], prompt[i+1])
			if err != nil {
				return nil, err
			}
			runningLoss += l
			lossSteps++
		}
	}

	var promptLoss int64
	if lossSteps > 0 {
		promptLoss = runningLoss / lossSteps
	}

	// Capture Top-K next token candidates from final prompt logits
	logits := regs[p.OutputReg]
	topTokens, topLogits := topKArgmax(logits, topK)

	// Autoregressive pure-integer greedy generation
	generated := make([]uint32, 0, genSteps)
	if genSteps > 0 {
		nextTok := topTokens[0]
		generated = append(generated, nextTok)
		for step := 1; step < genSteps; step++ {
			zeroTransientRegisters(regs, isState)
			executeTokenStep(brain, regs, scratch, attnScratch, nextTok, uint64(len(prompt)+step-1), nil)
			bestTok, _ := topKArgmax(regs[p.OutputReg], 1)
			nextTok = bestTok[0]
			generated = append(generated, nextTok)
		}
	}

	return &InferResult{
		PromptLossMicroNats: promptLoss,
		GeneratedTokens:     generated,
		TopNextTokens:       topTokens,
		TopNextLogits:       topLogits,
		GasPerToken:         gasPerToken,
	}, nil
}

func topKArgmax(logits []int32, k int) ([]uint32, []int32) {
	used := make([]bool, len(logits))
	toks := make([]uint32, 0, k)
	vals := make([]int32, 0, k)
	for n := 0; n < k; n++ {
		bestIdx := -1
		var bestVal int32
		for i, v := range logits {
			if used[i] {
				continue
			}
			if bestIdx == -1 || v > bestVal {
				bestIdx = i
				bestVal = v
			}
		}
		if bestIdx == -1 {
			break
		}
		used[bestIdx] = true
		toks = append(toks, uint32(bestIdx))
		vals = append(vals, bestVal)
	}
	return toks, vals
}
