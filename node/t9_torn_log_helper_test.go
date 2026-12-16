package node

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// t9MidWriteCrashSpec is used strictly by TestT9_HelperMidWriteCrashValidator
// (compiled only into `go test ./node` test binaries; NEVER present in the
// production `noegesis-node` binary).
type t9MidWriteCrashSpec struct {
	GenesisFile   string            `json:"genesis_file"`
	NodeID        string            `json:"node_id"`
	Addr          string            `json:"addr"`
	P2PAddr       string            `json:"p2p_addr"`
	DataDir       string            `json:"data_dir"`
	Peers         []string          `json:"peers"`
	ValidatorKey  string            `json:"validator_key"`
	BFTIntervalMS int64             `json:"bft_interval_ms"`
	RealityFeeds  map[string]string `json:"reality_feeds"`
	CrashHeight   uint64            `json:"crash_height"`
	BarrierDir    string            `json:"barrier_dir"`
	BarrierTotal  int               `json:"barrier_total"`
}

// TestT9_HelperMidWriteCrashValidator is a test-binary subprocess entrypoint
// used by cmd/noegesis-node T9 Scenario B to genuinely interrupt AppendBlock
// mid-write at a target height across all 4 validators simultaneously without
// adding any env var, CLI flag, or fault-injection hook to the production
// `noegesis-node` binary.
func TestT9_HelperMidWriteCrashValidator(t *testing.T) {
	specPath := os.Getenv("NOEGESIS_T9_TEST_HELPER_SPEC")
	if specPath == "" {
		return
	}
	raw, err := os.ReadFile(specPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[T9-HELPER] read spec %s: %v\n", specPath, err)
		os.Exit(2)
	}
	var spec t9MidWriteCrashSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		fmt.Fprintf(os.Stderr, "[T9-HELPER] parse spec: %v\n", err)
		os.Exit(2)
	}

	testPersistHooksMu.Lock()
	testAppendBlockWriteHook = func(ds *DiskStore, height uint64, f *os.File, hdr, payload []byte) (bool, error) {
		if height != spec.CrashHeight {
			return false, nil
		}
		// Write header + half of payload, fsync the torn bytes to disk, signal
		// readiness in the shared barrier directory while holding chainMu (so
		// this validator cannot advance past height H while its P2P writeLoop
		// finishes flushing height-H precommits to peers), wait until all peers
		// have also torn-written height H, then hard-exit mid-write.
		half := len(payload) / 2
		if half < 1 {
			half = 1
		}
		if _, werr := f.Write(hdr); werr != nil {
			fmt.Fprintf(os.Stderr, "[T9-HELPER] write hdr failed: %v\n", werr)
			os.Exit(98)
		}
		if _, werr := f.Write(payload[:half]); werr != nil {
			fmt.Fprintf(os.Stderr, "[T9-HELPER] write partial payload failed: %v\n", werr)
			os.Exit(98)
		}
		if serr := f.Sync(); serr != nil {
			fmt.Fprintf(os.Stderr, "[T9-HELPER] sync partial payload failed: %v\n", serr)
			os.Exit(98)
		}
		fmt.Fprintf(os.Stderr, "[T9-HELPER] %s wrote torn height=%d (%d/%d bytes) to blocks.log\n",
			spec.NodeID, height, len(hdr)+half, len(hdr)+len(payload))

		if spec.BarrierDir != "" && spec.BarrierTotal > 0 {
			readyPath := filepath.Join(spec.BarrierDir, spec.NodeID+".ready")
			_ = os.WriteFile(readyPath, []byte("torn\n"), 0o600)
			deadline := time.Now().Add(20 * time.Second)
			for time.Now().Before(deadline) {
				matches, _ := filepath.Glob(filepath.Join(spec.BarrierDir, "*.ready"))
				if len(matches) >= spec.BarrierTotal {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}
		}
		os.Exit(99)
		return true, nil
	}
	testPersistHooksMu.Unlock()

	dn, err := NewDevnetNodeWithConfig(Config{
		GenesisFile:          spec.GenesisFile,
		NodeID:               spec.NodeID,
		DataDir:              spec.DataDir,
		P2PAddr:              spec.P2PAddr,
		P2PAllowPrivateAddrs: true,
		Peers:                spec.Peers,
		ValidatorKeyFile:     spec.ValidatorKey,
		BFTInterval:          time.Duration(spec.BFTIntervalMS) * time.Millisecond,
		RealityFeeds:         spec.RealityFeeds,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[T9-HELPER] %s init error: %v\n", spec.NodeID, err)
		os.Exit(3)
	}
	defer dn.Close()

	srv := &http.Server{
		Addr:    spec.Addr,
		Handler: dn.Handler(),
	}
	go func() {
		<-dn.FatalCh()
		_ = srv.Close()
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "[T9-HELPER] %s http error: %v\n", spec.NodeID, err)
		os.Exit(4)
	}
	os.Exit(0)
}
