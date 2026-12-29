package node

import (
	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
)

// DistributionEvaluationV12 belongs to a single immutable block snapshot.
// Only the local worker can populate it. An abandoned proposal cannot block
// the worker on delivery. No active Wire v11 handler starts this job.
type DistributionEvaluationV12 struct {
	done   chan struct{}
	result *ledger.PreparedEvaluationV12
	err    error
}

// StartDistributionEvaluationV12 takes ownership of the assembled inputs.
// Call at H_avail for screening and ranking, then H_canary for Stage 7.
// A missing input is reported to the owner for D7 recovery.
func StartDistributionEvaluationV12(state *ledger.AvailabilityStateV12, brains map[ncrypto.Hash]*evalvm.Brain) *DistributionEvaluationV12 {
	job := &DistributionEvaluationV12{done: make(chan struct{})}
	go func() {
		defer close(job.done)
		job.result, job.err = state.PrepareEvaluation(brains)
	}()
	return job
}

func (j *DistributionEvaluationV12) Done() <-chan struct{} { return j.done }

// Result is nonblocking and can be consulted repeatedly by proposal and
// replay paths without consuming or exposing a mutable result.
func (j *DistributionEvaluationV12) Result() (*ledger.PreparedEvaluationV12, error) {
	select {
	case <-j.done:
		return j.result, j.err
	default:
		return nil, ledger.ErrEvaluationPending
	}
}
