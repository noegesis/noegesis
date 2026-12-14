package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/node"
)

func TestT4_CompareNodesCLIHelpAndUsageErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"compare-nodes", "-h"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("compare-nodes -h exit=%d, want 0 (stderr=%s)", code, errBuf.String())
	}
	help := out.String()
	for _, token := range []string{"0  Consistent", "2  Usage", "3  Consensus divergence", "4  Chain stalled", "5  Node unreachable", "3 > 5 > 4", "6x", "default 1m0s"} {
		if !strings.Contains(help, token) {
			t.Fatalf("compare-nodes -h missing %q:\n%s", token, help)
		}
	}

	// < 2 nodes -> exit 2
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"compare-nodes", "http://127.0.0.1:8090"}, strings.NewReader(""), &out, &errBuf); code != node.CompareExitUsageOrConfig {
		t.Fatalf("single node exit=%d, want 2", code)
	}

	// Invalid observe <= 0 -> exit 2
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"compare-nodes", "-observe", "0s", "http://127.0.0.1:8090", "http://127.0.0.1:8091"}, strings.NewReader(""), &out, &errBuf); code != node.CompareExitUsageOrConfig {
		t.Fatalf("-observe 0s exit=%d, want 2", code)
	}

	// -observe >= -max-total -> exit 2 immediately without probing
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"compare-nodes", "-observe", "3s", "-max-total", "1s", "http://127.0.0.1:8090", "http://127.0.0.1:8091"}, strings.NewReader(""), &out, &errBuf); code != node.CompareExitUsageOrConfig {
		t.Fatalf("-observe 3s -max-total 1s exit=%d, want 2 (stderr=%s)", code, errBuf.String())
	}

	// Credentials in URL -> exit 2 and secret MUST NOT appear in output
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"compare-nodes", "-observe", "1s", "http://alice:TopSecretCLI99@127.0.0.1:8090", "http://127.0.0.1:8091"}, strings.NewReader(""), &out, &errBuf); code != node.CompareExitUsageOrConfig {
		t.Fatalf("credential URL exit=%d, want 2", code)
	}
	if strings.Contains(out.String()+errBuf.String(), "TopSecretCLI99") {
		t.Fatalf("CLI output leaked password: stdout=%s stderr=%s", out.String(), errBuf.String())
	}
}

// TestT4_CompareNodes_FourRealProcesses builds the real `noegesis-node` binary,
// starts 4 independent BFT validator processes with separate data directories,
// verifies `noegesis-node compare-nodes` exits 0 while all 4 are healthy and
// advancing, then stops 1 process and verifies `compare-nodes` exits 5.
func TestT4_CompareNodes_FourRealProcesses(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "noegesis-node")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build noegesis-node: %v\n%s", err, string(out))
	}

	const nVals = 4
	httpAddrs := make([]string, nVals)
	p2pAddrs := make([]string, nVals)
	seeds := make([]string, nVals)
	dataDirs := make([]string, nVals)
	for i := 0; i < nVals; i++ {
		httpAddrs[i] = reserveFreeTCPAddr(t)
		p2pAddrs[i] = reserveFreeTCPAddr(t)
		seeds[i] = fmt.Sprintf("t4-proc-val-%d", i)
		dataDirs[i] = filepath.Join(tmp, fmt.Sprintf("val-%d", i))
		if err := os.MkdirAll(dataDirs[i], 0o700); err != nil {
			t.Fatal(err)
		}
	}
	committeeSeeds := strings.Join(seeds, ",")

	// Initialize WAL for each validator cleanly at genesis height 0.
	for i := 0; i < nVals; i++ {
		initCmd := exec.Command(binPath,
			"init-validator-state",
			"-network", "devnet",
			"-bft-committee-seeds", committeeSeeds,
			"-data-dir", dataDirs[i],
			"-genesis",
		)
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("init-validator-state val-%d: %v\n%s", i, err, string(out))
		}
	}

	procs := make([]*exec.Cmd, nVals)
	for i := 0; i < nVals; i++ {
		var peers []string
		for j := 0; j < nVals; j++ {
			if j != i {
				peers = append(peers, p2pAddrs[j])
			}
		}
		cmd := exec.Command(binPath,
			"run",
			"-network", "devnet",
			"-node-id", fmt.Sprintf("t4-val-%d", i),
			"-addr", httpAddrs[i],
			"-p2p-addr", p2pAddrs[i],
			"-no-default-seeds",
			"-peers", strings.Join(peers, ","),
			"-bft-committee-seeds", committeeSeeds,
			"-validator-seed", seeds[i],
			"-bft-interval", "600ms",
			"-data-dir", dataDirs[i],
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start val-%d: %v", i, err)
		}
		procs[i] = cmd
		idx := i
		t.Cleanup(func() {
			if procs[idx] != nil && procs[idx].Process != nil {
				_ = procs[idx].Process.Kill()
				_, _ = procs[idx].Process.Wait()
			}
		})
	}

	urls := make([]string, nVals)
	for i := 0; i < nVals; i++ {
		urls[i] = "http://" + httpAddrs[i]
	}

	// Wait until all 4 live processes are serving HTTP and have committed >= height 2.
	httpClient := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		allReady := true
		for _, u := range urls {
			resp, err := httpClient.Get(u + "/api/status")
			if err != nil {
				allReady = false
				break
			}
			var st struct {
				Height uint64 `json:"height"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&st)
			resp.Body.Close()
			if st.Height < 2 {
				allReady = false
				break
			}
		}
		if allReady {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	// 1. All 4 real processes healthy & advancing -> compare-nodes MUST exit 0.
	argsAll := append([]string{"compare-nodes", "-observe", "2s", "-max-lag", "2", "-timeout", "3s"}, urls...)
	cmdOK := exec.Command(binPath, argsAll...)
	outOK, err := cmdOK.CombinedOutput()
	t.Logf("compare-nodes (4/4 running) output:\n%s", string(outOK))
	if err != nil {
		t.Fatalf("compare-nodes (4/4 running) expected exit 0, got err=%v", err)
	}

	// Also verify -json mode exits 0 and emits valid structured JSON.
	argsJSON := append([]string{"compare-nodes", "-json", "-observe", "1500ms", "-max-lag", "2", "-timeout", "3s"}, urls...)
	cmdJSON := exec.Command(binPath, argsJSON...)
	outJSON, err := cmdJSON.CombinedOutput()
	if err != nil {
		t.Fatalf("compare-nodes -json (4/4 running) expected exit 0, got err=%v\n%s", err, string(outJSON))
	}
	var rep node.CompareNodesReport
	if err := json.Unmarshal(outJSON, &rep); err != nil {
		t.Fatalf("unmarshal compare-nodes -json: %v\n%s", err, string(outJSON))
	}
	if rep.ExitCode != node.CompareExitOK || rep.CommonHeight == nil || *rep.CommonHeight < 2 {
		t.Fatalf("unexpected JSON report: %+v", rep)
	}

	// 2. Stop validator 3 -> remaining 3 still produce blocks, stopped 4th is unreachable -> MUST exit 5.
	if err := procs[3].Process.Kill(); err != nil {
		t.Fatalf("kill val-3: %v", err)
	}
	_, _ = procs[3].Process.Wait()
	procs[3] = nil

	cmdDown := exec.Command(binPath, argsAll...)
	outDown, err := cmdDown.CombinedOutput()
	t.Logf("compare-nodes (3/4 running, val-3 stopped) output:\n%s", string(outDown))
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != node.CompareExitUnreachableOrInvalid {
		t.Fatalf("compare-nodes (1 stopped) expected exit 5, got err=%v\n%s", err, string(outDown))
	}
	if !strings.Contains(string(outDown), urls[3]) {
		t.Fatalf("compare-nodes output should identify stopped node %s:\n%s", urls[3], string(outDown))
	}
}
