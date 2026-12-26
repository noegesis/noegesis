package evalvm

import (
	"encoding/binary"
	"fmt"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

// Exam represents a deterministic post-cutoff token evaluation sequence.
// Given Tokens[0..T], step t in [0, T-1] feeds Tokens[t] and scores cross-entropy
// against ground-truth next token Tokens[t+1].
type Exam struct {
	Name   string
	Tokens []uint32
}

// Clone returns a deep copy of Exam so callers cannot mutate consensus state.
func (e *Exam) Clone() *Exam {
	if e == nil {
		return nil
	}
	cp := &Exam{Name: e.Name}
	if e.Tokens != nil {
		cp.Tokens = append([]uint32(nil), e.Tokens...)
	}
	return cp
}

// Steps returns the number of next-token prediction steps T = len(Tokens) - 1.
func (e *Exam) Steps() uint64 {
	if e == nil || len(e.Tokens) < 2 {
		return 0
	}
	return uint64(len(e.Tokens) - 1)
}

// Hash computes SHA256("noegesis/v0/exam" || 0x00 || be32(len) || be32(tokens)...).
func (e *Exam) Hash() ncrypto.Hash {
	buf := make([]byte, 4+len(e.Tokens)*4)
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(e.Tokens)))
	off := 4
	for _, tok := range e.Tokens {
		binary.BigEndian.PutUint32(buf[off:off+4], tok)
		off += 4
	}
	return ncrypto.DomainHash(DomainExam, buf)
}

// DefaultBatchBytes is the SPEC-005 §3 consecutive batch size B = 4096 bytes
// used to aggregate per-batch TotalMicroNats for paired significance testing.
const DefaultBatchBytes = 4096

// EvalResult holds the consensus-critical deterministic evaluation outputs.
type EvalResult struct {
	LossInt64            int64          // Canonical floor mean cross-entropy in micro-nats
	TotalMicroNats       int64          // Cumulative micro-nats across all T steps
	Steps                uint64         // Number of evaluated next-token steps T
	GasPerToken          uint64         // Deterministic gas per token
	TotalGas             uint64         // GasPerToken * Steps
	TraceRoot            ncrypto.Hash   // Final checkpoint h_{T-1}
	StepCheckpoints      []ncrypto.Hash // h_0 .. h_{T-1} for O(log T) bisection challenges
	StepLosses           []int64        // Per-step micro-nat cross-entropy losses
	BatchBytes           int            // Batch size B used for BatchTotalsMicroNats (DefaultBatchBytes = 4096)
	BatchTotalsMicroNats []int64        // Consecutive full B-step cumulative micro-nats (SPEC-005 §3)
	FinalLogits          []int32        // Output logits on final step T-1
}

// BatchTotals aggregates consecutive full batches of batchSize step losses into
// per-batch cumulative micro-nats (pure integer, trailing partial batch dropped).
func BatchTotals(stepLosses []int64, batchSize int) []int64 {
	if batchSize <= 0 || len(stepLosses) < batchSize {
		return nil
	}
	numBatches := len(stepLosses) / batchSize
	totals := make([]int64, numBatches)
	for j := 0; j < numBatches; j++ {
		var sum int64
		base := j * batchSize
		for k := 0; k < batchSize; k++ {
			sum += stepLosses[base+k]
		}
		totals[j] = sum
	}
	return totals
}

// StepSnapshot captures the minimal agreed pre-state required to resolve an
// O(log T) interactive bisection challenge in O(1) single-step execution.
type StepSnapshot struct {
	StepIndex            uint64
	InputToken           uint32
	TargetToken          uint32
	PrevCheckpoint       ncrypto.Hash
	PrevRunningMicroNats int64
	StateBefore          [][]int32 // Copies of persistent StateRegs before step execution
}

func initCheckpoint(brain *Brain, examHash ncrypto.Hash) ncrypto.Hash {
	archHash := brain.ArchHash()
	weightRoot := brain.WeightRoot()
	return ncrypto.DomainHash(DomainInit, archHash[:], weightRoot[:], examHash[:])
}

func stateRegsByteLen(p *Program) int {
	var totalElems int
	for _, r := range p.StateRegs {
		totalElems += int(p.RegisterDims[r])
	}
	return totalElems * 4
}

func serializeStateRegsInto(p *Program, regs [][]int32, buf []byte) []byte {
	off := 0
	for _, r := range p.StateRegs {
		for _, v := range regs[r] {
			binary.LittleEndian.PutUint32(buf[off:off+4], uint32(v))
			off += 4
		}
	}
	return buf[:off]
}

func serializeStateRegs(p *Program, regs [][]int32) []byte {
	buf := make([]byte, stateRegsByteLen(p))
	return serializeStateRegsInto(p, regs, buf)
}

func stepCheckpoint(prev ncrypto.Hash, step uint64, runningMicroNats int64, stateBytes []byte) ncrypto.Hash {
	var stepBuf [8]byte
	var runBuf [8]byte
	binary.BigEndian.PutUint64(stepBuf[:], step)
	binary.BigEndian.PutUint64(runBuf[:], uint64(runningMicroNats))
	return ncrypto.DomainHash(DomainStep, prev[:], stepBuf[:], runBuf[:], stateBytes)
}

func allocRegisters(p *Program) ([][]int32, []bool) {
	regs := make([][]int32, len(p.RegisterDims))
	for i, d := range p.RegisterDims {
		regs[i] = make([]int32, d)
	}
	isState := make([]bool, len(p.RegisterDims))
	for _, r := range p.StateRegs {
		isState[r] = true
	}
	return regs, isState
}

func zeroTransientRegisters(regs [][]int32, isState []bool) {
	for i := range regs {
		if !isState[i] {
			clear(regs[i])
		}
	}
}

func executeTokenStep(brain *Brain, regs [][]int32, scratch []int32, attnScratch *AttnScratch, tokenID uint32, stepPos uint64, tracker *stateMerkleTree) {
	p := brain.Program
	ws := brain.Weights

	for _, inst := range p.Instructions {
		dst := regs[inst.Dst]
		switch inst.Op {
		case OpEmbedLookup:
			w := ws.Tensors[inst.WeightID]
			rowStart := int(tokenID) * int(w.Cols)
			copy(dst, w.Values[rowStart:rowStart+int(w.Cols)])

		case OpMatVec:
			w := ws.Tensors[inst.WeightID]
			src := regs[inst.SrcA]
			m := int(w.Rows)
			n := int(w.Cols)
			out := scratch[:m]
			for i := 0; i < m; i++ {
				var acc int64
				rowOff := i * n
				// Strict ascending index order 0..n-1 per SPEC-001 section 2.2
				for j := 0; j < n; j++ {
					acc += int64(w.Values[rowOff+j]) * int64(src[j])
				}
				out[i] = Sat32(acc >> FracBits)
			}
			copy(dst, out)

		case OpAddBias:
			w := ws.Tensors[inst.WeightID]
			for i := range dst {
				dst[i] = QAdd(dst[i], w.Values[i])
			}

		case OpVecAdd:
			a := regs[inst.SrcA]
			b := regs[inst.SrcB]
			for i := range dst {
				dst[i] = QAdd(a[i], b[i])
			}

		case OpVecMul:
			a := regs[inst.SrcA]
			b := regs[inst.SrcB]
			for i := range dst {
				dst[i] = QMul(a[i], b[i])
			}

		case OpReLU:
			for i := range dst {
				if dst[i] < 0 {
					dst[i] = 0
				}
			}

		case OpClamp:
			for i := range dst {
				if dst[i] < inst.MinQ16 {
					dst[i] = inst.MinQ16
				} else if dst[i] > inst.MaxQ16 {
					dst[i] = inst.MaxQ16
				}
			}

		case OpScaleShift:
			sh := inst.Shift
			for i := range dst {
				dst[i] = dst[i] >> sh
			}

		case OpCopy:
			copy(dst, regs[inst.SrcA])

		case OpQMatVecQ8:
			w := ws.Tensors[inst.WeightID]
			src := regs[inst.SrcA]
			m := int(w.Rows)
			rowWords := int(w.Cols)
			out := scratch[:m]
			QMatVecQ8Packed(out, w.Values, m, rowWords, src)
			copy(dst, out)

		case OpQMatVecQ4:
			w := ws.Tensors[inst.WeightID]
			src := regs[inst.SrcA]
			m := int(w.Rows)
			rowWords := int(w.Cols)
			out := scratch[:m]
			QMatVecQ4Packed(out, w.Values, m, rowWords, src)
			copy(dst, out)

		case OpRMSNormQ16:
			eps := inst.MinQ16
			if eps <= 0 {
				eps = 1
			}
			normed, _ := RMSNormQ16(regs[inst.SrcA], ws.Tensors[inst.WeightID].Values, eps)
			copy(dst, normed)

		case OpSSMScanStep:
			// dst (state h) = qmul(decay, dst) + qmul(inGate, x)
			decay := ws.Tensors[inst.WeightID].Values
			x := regs[inst.SrcA]
			inGate := regs[inst.SrcB]
			for i := range dst {
				dst[i] = QAdd(QMul(decay[i], dst[i]), QMul(inGate[i], x[i]))
			}

		case OpSiLULUT:
			for i := range dst {
				dst[i] = SiLUQ16(dst[i])
			}

		case OpRoPEQ16:
			w := ws.Tensors[inst.WeightID]
			posRow := stepPos % uint64(w.Rows)
			d := int(w.Cols)
			out := scratch[:d]
			ApplyRoPEQ16(out, regs[inst.SrcA], w.Values[int(posRow)*d:(int(posRow)+1)*d])
			copy(dst, out)

		case OpRingWrite:
			src := regs[inst.SrcA]
			d := len(src)
			capSlots := uint64(len(dst) / d)
			slot := stepPos % capSlots
			lo := int(slot) * d
			hi := lo + d
			copy(dst[lo:hi], src)
			if tracker != nil {
				if sIdx := tracker.regToStateIdx[inst.Dst]; sIdx >= 0 {
					tracker.MarkDirtyRange(sIdx, lo, hi)
				}
			}

		case OpCausalAttnQ16:
			q := regs[inst.SrcA]
			kRing := regs[inst.SrcB]
			vRing := regs[int(inst.MinQ16)]
			invSqrtD := inst.MaxQ16
			if invSqrtD <= 0 {
				invSqrtD = Scale
			}
			out := scratch[:len(q)]
			causalAttnMultiHeadQ16WithScratch(out, q, kRing, vRing, stepPos, invSqrtD, int(inst.Shift), attnScratch)
			copy(dst, out)

		case OpTopKRoute:
			out := scratch[:len(dst)]
			TopKRouteQ16(out, regs[inst.SrcA], int(inst.Shift))
			copy(dst, out)
		}
		if tracker != nil && inst.Op != OpRingWrite {
			if sIdx := tracker.regToStateIdx[inst.Dst]; sIdx >= 0 {
				tracker.MarkDirtyReg(sIdx)
			}
		}
	}
}

// ValidateVocabulary checks the input domain without executing the model.
func (exam *Exam) ValidateVocabulary(vocabSize uint32) error {
	if exam == nil || len(exam.Tokens) < 2 {
		return ErrInvalidExam
	}
	for i, tok := range exam.Tokens {
		if tok >= vocabSize {
			return fmt.Errorf("%w: token %d at pos %d >= vocab %d", ErrInvalidExam, tok, i, vocabSize)
		}
	}
	return nil
}

// Evaluate deterministically runs brain across exam under limits and returns
// exact Loss_int64, gas consumption, and per-step bisection checkpoints.
func Evaluate(brain *Brain, exam *Exam, limits TierLimits) (*EvalResult, error) {
	gasPerToken, err := brain.Validate(limits)
	if err != nil {
		return nil, err
	}
	return evaluateWithGas(brain, exam, gasPerToken, false)
}

// EvaluateV11 uses the same execution and checkpoints as Evaluate, with
// Wire v11 gas accounting. Only tests call it before the item 22 cutover.
func EvaluateV11(brain *Brain, exam *Exam, limits TierLimits) (*EvalResult, error) {
	gasPerToken, err := brain.ValidateForV11(limits)
	if err != nil {
		return nil, err
	}
	return evaluateWithGas(brain, exam, gasPerToken, true)
}

func evaluateWithGas(brain *Brain, exam *Exam, gasPerToken uint64, checkTotal bool) (*EvalResult, error) {
	if err := exam.ValidateVocabulary(brain.Program.VocabSize); err != nil {
		return nil, err
	}

	steps := exam.Steps()
	var totalGas uint64
	if checkTotal {
		var err error
		totalGas, err = checkedTotalGas(gasPerToken, steps)
		if err != nil {
			return nil, err
		}
	} else {
		totalGas = gasPerToken * steps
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

	checkpoints := make([]ncrypto.Hash, steps)
	stepLosses := make([]int64, steps)

	prevH := initCheckpoint(brain, exam.Hash())
	var runningMicroNats int64
	var stateBuf []byte
	var tracker *stateMerkleTree
	if useStateMerkle(p) {
		tracker = newStateMerkleTree(p)
	} else {
		stateBuf = make([]byte, stateRegsByteLen(p))
	}

	for t := uint64(0); t < steps; t++ {
		zeroTransientRegisters(regs, isState)
		executeTokenStep(brain, regs, scratch, attnScratch, exam.Tokens[t], t, tracker)

		logits := regs[p.OutputReg]
		loss, err := CrossEntropyMicroNats(logits, exam.Tokens[t+1])
		if err != nil {
			return nil, err
		}
		runningMicroNats += loss
		stepLosses[t] = loss

		var h ncrypto.Hash
		if tracker != nil {
			h = stepCheckpointMerkle(prevH, t, runningMicroNats, tracker.UpdateAndRoot(regs))
		} else {
			stateBytes := serializeStateRegsInto(p, regs, stateBuf)
			h = stepCheckpoint(prevH, t, runningMicroNats, stateBytes)
		}
		checkpoints[t] = h
		prevH = h
	}

	finalLogits := make([]int32, len(regs[p.OutputReg]))
	copy(finalLogits, regs[p.OutputReg])

	return &EvalResult{
		LossInt64:            runningMicroNats / int64(steps),
		TotalMicroNats:       runningMicroNats,
		Steps:                steps,
		GasPerToken:          gasPerToken,
		TotalGas:             totalGas,
		TraceRoot:            checkpoints[steps-1],
		StepCheckpoints:      checkpoints,
		StepLosses:           stepLosses,
		BatchBytes:           DefaultBatchBytes,
		BatchTotalsMicroNats: BatchTotals(stepLosses, DefaultBatchBytes),
		FinalLogits:          finalLogits,
	}, nil
}

// CaptureStepSnapshot executes up to stepIndex and returns the exact pre-step
// persistent state snapshot required for O(1) single-step bisection proof.
func CaptureStepSnapshot(brain *Brain, exam *Exam, limits TierLimits, stepIndex uint64) (*StepSnapshot, error) {
	if _, err := brain.Validate(limits); err != nil {
		return nil, err
	}
	if err := exam.ValidateVocabulary(brain.Program.VocabSize); err != nil {
		return nil, err
	}
	steps := exam.Steps()
	if stepIndex >= steps {
		return nil, fmt.Errorf("%w: %d >= %d", ErrInvalidStepIndex, stepIndex, steps)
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

	prevH := initCheckpoint(brain, exam.Hash())
	var runningMicroNats int64
	var stateBuf []byte
	var tracker *stateMerkleTree
	if useStateMerkle(p) {
		tracker = newStateMerkleTree(p)
	} else {
		stateBuf = make([]byte, stateRegsByteLen(p))
	}

	for t := uint64(0); t < stepIndex; t++ {
		zeroTransientRegisters(regs, isState)
		executeTokenStep(brain, regs, scratch, attnScratch, exam.Tokens[t], t, tracker)

		loss, err := CrossEntropyMicroNats(regs[p.OutputReg], exam.Tokens[t+1])
		if err != nil {
			return nil, err
		}
		runningMicroNats += loss
		if tracker != nil {
			prevH = stepCheckpointMerkle(prevH, t, runningMicroNats, tracker.UpdateAndRoot(regs))
		} else {
			prevH = stepCheckpoint(prevH, t, runningMicroNats, serializeStateRegsInto(p, regs, stateBuf))
		}
	}

	stateBefore := make([][]int32, len(p.StateRegs))
	for i, r := range p.StateRegs {
		cp := make([]int32, len(regs[r]))
		copy(cp, regs[r])
		stateBefore[i] = cp
	}

	return &StepSnapshot{
		StepIndex:            stepIndex,
		InputToken:           exam.Tokens[stepIndex],
		TargetToken:          exam.Tokens[stepIndex+1],
		PrevCheckpoint:       prevH,
		PrevRunningMicroNats: runningMicroNats,
		StateBefore:          stateBefore,
	}, nil
}

// VerifySingleStep executes ONLY the single disputed step t* from an agreed
// pre-step snapshot and returns the exact step loss, next checkpoint h_{t*},
// and updated running micro-nat loss.
func VerifySingleStep(brain *Brain, limits TierLimits, snap *StepSnapshot) (stepLoss int64, nextCheckpoint ncrypto.Hash, nextRunning int64, err error) {
	if _, err := brain.Validate(limits); err != nil {
		return 0, ncrypto.Hash{}, 0, err
	}
	p := brain.Program
	if snap == nil || len(snap.StateBefore) != len(p.StateRegs) {
		return 0, ncrypto.Hash{}, 0, ErrInvalidProgram
	}
	if snap.InputToken >= p.VocabSize || snap.TargetToken >= p.VocabSize {
		return 0, ncrypto.Hash{}, 0, ErrTargetOutOfRange
	}

	regs, _ := allocRegisters(p)
	for i, r := range p.StateRegs {
		if len(snap.StateBefore[i]) != int(p.RegisterDims[r]) {
			return 0, ncrypto.Hash{}, 0, ErrInvalidProgram
		}
		copy(regs[r], snap.StateBefore[i])
	}

	var maxDim uint32
	for _, d := range p.RegisterDims {
		if d > maxDim {
			maxDim = d
		}
	}
	scratch := make([]int32, maxDim)
	attnScratch := newAttnScratch(p)

	executeTokenStep(brain, regs, scratch, attnScratch, snap.InputToken, snap.StepIndex, nil)
	stepLoss, err = CrossEntropyMicroNats(regs[p.OutputReg], snap.TargetToken)
	if err != nil {
		return 0, ncrypto.Hash{}, 0, err
	}
	nextRunning = snap.PrevRunningMicroNats + stepLoss
	if useStateMerkle(p) {
		nextCheckpoint = stepCheckpointMerkle(snap.PrevCheckpoint, snap.StepIndex, nextRunning, computeStateMerkleRootFromScratch(p, regs))
	} else {
		nextCheckpoint = stepCheckpoint(snap.PrevCheckpoint, snap.StepIndex, nextRunning, serializeStateRegs(p, regs))
	}
	return stepLoss, nextCheckpoint, nextRunning, nil
}
