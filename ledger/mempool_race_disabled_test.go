//go:build !race

package ledger

import "time"

// Non-race builds enforce strict < 1ms median full-pool (4096) SubmitTx latency (Round-7 P2 #14).
const fullPoolSubmitMedianLimit = 1 * time.Millisecond
