//go:build race

package ledger

import "time"

// Under -race, ML-DSA-65 verification + map instrumentation incurs ~3-5x overhead.
const fullPoolSubmitMedianLimit = 5 * time.Millisecond
