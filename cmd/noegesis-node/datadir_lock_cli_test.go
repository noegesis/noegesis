package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitNodeStatusHeight(t *testing.T, httpAddr string, wantMin uint64, timeout time.Duration) uint64 {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(timeout)
	var lastErr error
	var lastH uint64
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + httpAddr + "/api/status")
		if err != nil {
			lastErr = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		var st struct {
			Height uint64 `json:"height"`
		}
		decErr := json.NewDecoder(resp.Body).Decode(&st)
		_ = resp.Body.Close()
		if decErr != nil {
			lastErr = decErr
			time.Sleep(100 * time.Millisecond)
			continue
		}
		lastH = st.Height
		if st.Height >= wantMin {
			return st.Height
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for http://%s/api/status height >= %d (lastH=%d, lastErr=%v)", httpAddr, wantMin, lastH, lastErr)
	return 0
}

// TestT9_RealNodeBinary_SecondValidatorRejectedAndSIGKILLRestartsCleanly verifies
// end-to-end OS data-directory mutual exclusion using the real noegesis-node binary:
//  1. Validator Process 1 boots on dataDir and produces blocks (height >= 1).
//  2. While Process 1 is live, Process 2 on the SAME dataDir (different HTTP/P2P ports)
//     exits non-zero immediately with ErrDataDirLocked without touching blocks.log.
//  3. While Process 1 is live, `init-validator-state` on the SAME dataDir is also
//     rejected with ErrDataDirLocked.
//  4. After Process 1 is hard-killed (SIGKILL / TerminateProcess), Process 3 starts
//     immediately on the same dataDir, replays blocks.log, and continues producing blocks.
func TestT9_RealNodeBinary_SecondValidatorRejectedAndSIGKILLRestartsCleanly(t *testing.T) {
	binName := "noegesis-node"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build noegesis-node binary: %v\n%s", err, string(out))
	}

	dataDir := t.TempDir()
	httpAddr1 := reserveFreeTCPAddr(t)
	p2pAddr1 := reserveFreeTCPAddr(t)

	// 1. Start Process 1 (real dev-solo-validator with 500ms BFT interval).
	cmd1 := exec.Command(binPath,
		"-network", "devnet",
		"-dev-solo-validator",
		"-bft-interval", "500ms",
		"-data-dir", dataDir,
		"-addr", httpAddr1,
		"-p2p-addr", p2pAddr1,
	)
	var out1 syncBuffer
	cmd1.Stdout = &out1
	cmd1.Stderr = &out1
	if err := cmd1.Start(); err != nil {
		t.Fatalf("start validator process 1: %v", err)
	}
	p1Exited := false
	t.Cleanup(func() {
		if !p1Exited && cmd1.Process != nil {
			_ = cmd1.Process.Kill()
			_ = cmd1.Wait()
		}
	})

	h1 := waitNodeStatusHeight(t, httpAddr1, 1, 20*time.Second)

	// 2. Launch rival validator Process 2 on the SAME dataDir (distinct ports).
	httpAddr2 := reserveFreeTCPAddr(t)
	p2pAddr2 := reserveFreeTCPAddr(t)
	cmd2 := exec.Command(binPath,
		"-network", "devnet",
		"-dev-solo-validator",
		"-bft-interval", "500ms",
		"-data-dir", dataDir,
		"-addr", httpAddr2,
		"-p2p-addr", p2pAddr2,
	)
	done2 := make(chan error, 1)
	var out2 syncBuffer
	cmd2.Stdout = &out2
	cmd2.Stderr = &out2
	if err := cmd2.Start(); err != nil {
		t.Fatalf("start rival process 2: %v", err)
	}
	go func() { done2 <- cmd2.Wait() }()
	select {
	case err2 := <-done2:
		if err2 == nil {
			t.Fatalf("rival process 2 unexpectedly exited 0 while process 1 holds dataDir; output:\n%s", out2.String())
		}
		if !strings.Contains(out2.String(), "already locked") {
			t.Fatalf("rival process 2 stderr missing 'already locked': err=%v\n%s", err2, out2.String())
		}
	case <-time.After(10 * time.Second):
		_ = cmd2.Process.Kill()
		_ = <-done2
		t.Fatalf("rival process 2 hung instead of rejecting locked dataDir immediately; output:\n%s", out2.String())
	}

	// 3. `init-validator-state` against the live dataDir MUST also be rejected.
	cmdInit := exec.Command(binPath,
		"init-validator-state",
		"-network", "devnet",
		"-dev-solo-validator",
		"-data-dir", dataDir,
	)
	outInit, errInit := cmdInit.CombinedOutput()
	if errInit == nil {
		t.Fatalf("init-validator-state unexpectedly succeeded on locked dataDir:\n%s", string(outInit))
	}
	if !strings.Contains(string(outInit), "already locked") {
		t.Fatalf("init-validator-state error missing 'already locked': err=%v\n%s", errInit, string(outInit))
	}

	// 4. Hard-kill Process 1 (SIGKILL on Unix, TerminateProcess on Windows).
	if err := cmd1.Process.Kill(); err != nil {
		t.Fatalf("hard-kill process 1: %v", err)
	}
	_ = cmd1.Wait()
	p1Exited = true

	// 5. Immediately restart Process 3 on the SAME dataDir -> MUST acquire lock,
	// replay blocks.log cleanly, and advance at least 1 block past h1.
	httpAddr3 := reserveFreeTCPAddr(t)
	p2pAddr3 := reserveFreeTCPAddr(t)
	cmd3 := exec.Command(binPath,
		"-network", "devnet",
		"-dev-solo-validator",
		"-bft-interval", "500ms",
		"-data-dir", dataDir,
		"-addr", httpAddr3,
		"-p2p-addr", p2pAddr3,
	)
	var out3 syncBuffer
	cmd3.Stdout = &out3
	cmd3.Stderr = &out3
	if err := cmd3.Start(); err != nil {
		t.Fatalf("start restarted process 3: %v", err)
	}
	t.Cleanup(func() {
		if cmd3.Process != nil {
			_ = cmd3.Process.Kill()
			_ = cmd3.Wait()
		}
	})

	h3 := waitNodeStatusHeight(t, httpAddr3, h1+1, 20*time.Second)
	if h3 <= h1 {
		t.Fatalf("restarted process 3 did not advance past h1=%d (got %d); output:\n%s", h1, h3, out3.String())
	}
	t.Logf("Verified real binary data-dir mutex: P1 h=%d -> P2 & init-validator-state rejected -> SIGKILL P1 -> P3 resumed to h=%d (lock=%s)",
		h1, h3, fmt.Sprintf("%s/LOCK", dataDir))
}
