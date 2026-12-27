package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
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

// TestT4_CompareNodesCLI_AtSignAndInvalidURLNeverLeakOrSendRequests verifies the
// CLI entry point (runCompareNodes) for both text and -json modes:
//   - Any '@' in -nodes (checked BEFORE comma split) or positional URLs exits 2,
//     sends 0 HTTP requests, and never echoes any username/password fragment to stdout or stderr.
//   - Invalid URLs without '@' exit 2, identify the 1-based URL index, never echo the URL,
//     and send 0 HTTP requests.
//   - Valid URLs without '@' compare normally, return 0, and appear in the report.
func TestT4_CompareNodesCLI_AtSignAndInvalidURLNeverLeakOrSendRequests(t *testing.T) {
	var reqs atomic.Int64
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		http.Error(w, "should not be contacted", http.StatusInternalServerError)
	}))
	defer liveSrv.Close()
	liveHost := strings.TrimPrefix(liveSrv.URL, "http://")

	const (
		usrTok  = "usrCLI7k"
		pwdLeft = "pwL39x"
		pwdRgt  = "pwR48q"
	)

	atCases := []struct {
		name    string
		args    []string
		secrets []string
	}{
		{
			name:    "NodesFlagCommaInPassword",
			args:    []string{"-observe", "1s", "-nodes", "http://" + usrTok + ":" + pwdLeft + "," + pwdRgt + "@" + liveHost},
			secrets: []string{usrTok, pwdLeft, pwdRgt},
		},
		{
			name:    "NodesFlagCommaInPasswordWithSecondValidNode",
			args:    []string{"-observe", "1s", "-nodes", liveSrv.URL + ",http://" + usrTok + ":" + pwdLeft + "," + pwdRgt + "@127.0.0.1:2"},
			secrets: []string{usrTok, pwdLeft, pwdRgt, "127.0.0.1:2"},
		},
		{
			name:    "PasswordWithSlash",
			args:    []string{"-observe", "1s", liveSrv.URL, "http://" + usrTok + ":" + pwdLeft + "/" + pwdRgt + "@" + liveHost},
			secrets: []string{usrTok, pwdLeft, pwdRgt},
		},
		{
			name:    "PasswordWithHash",
			args:    []string{"-observe", "1s", liveSrv.URL, "http://" + usrTok + ":" + pwdLeft + "#" + pwdRgt + "@" + liveHost},
			secrets: []string{usrTok, pwdLeft, pwdRgt},
		},
		{
			name:    "PasswordWithQuery",
			args:    []string{"-observe", "1s", liveSrv.URL, "http://" + usrTok + ":" + pwdLeft + "?" + pwdRgt + "@" + liveHost},
			secrets: []string{usrTok, pwdLeft, pwdRgt},
		},
		{
			name:    "PasswordWithSpace",
			args:    []string{"-observe", "1s", liveSrv.URL, "http://" + usrTok + ":" + pwdLeft + " " + pwdRgt + "@" + liveHost},
			secrets: []string{usrTok, pwdLeft, pwdRgt},
		},
		{
			name:    "PasswordWithBadPercent",
			args:    []string{"-observe", "1s", liveSrv.URL, "http://" + usrTok + ":" + pwdLeft + "%zz" + pwdRgt + "@" + liveHost},
			secrets: []string{usrTok, pwdLeft, pwdRgt},
		},
		{
			name:    "PasswordWithMultipleAt",
			args:    []string{"-observe", "1s", liveSrv.URL, "http://" + usrTok + ":" + pwdLeft + "@" + pwdRgt + "@" + liveHost},
			secrets: []string{usrTok, pwdLeft, pwdRgt},
		},
		{
			name:    "OrdinaryUserPass",
			args:    []string{"-observe", "1s", liveSrv.URL, "http://" + usrTok + ":" + pwdLeft + pwdRgt + "@" + liveHost},
			secrets: []string{usrTok, pwdLeft, pwdRgt},
		},
		{
			name:    "UserOnly",
			args:    []string{"-observe", "1s", liveSrv.URL, "http://" + usrTok + "@" + liveHost},
			secrets: []string{usrTok},
		},
		{
			name:    "AtSignInPathTargetingLiveServer",
			args:    []string{"-observe", "1s", liveSrv.URL, liveSrv.URL + "/" + pwdRgt + "@127.0.0.1:2"},
			secrets: []string{pwdRgt, "127.0.0.1:2"},
		},
	}

	for _, tc := range atCases {
		for _, jsonMode := range []bool{false, true} {
			modeName := "text"
			cliArgs := append([]string{"compare-nodes"}, tc.args...)
			if jsonMode {
				modeName = "json"
				cliArgs = append([]string{"compare-nodes", "-json"}, tc.args...)
			}
			t.Run(tc.name+"/"+modeName, func(t *testing.T) {
				reqs.Store(0)
				var out, errBuf bytes.Buffer
				code := runCLI(cliArgs, strings.NewReader(""), &out, &errBuf)
				if code != node.CompareExitUsageOrConfig {
					t.Fatalf("exit=%d, want 2 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
				}
				if reqs.Load() != 0 {
					t.Fatalf("expected 0 requests to liveSrv, got %d", reqs.Load())
				}
				combined := out.String() + "\n" + errBuf.String()
				if !strings.Contains(combined, "must not contain '@'") {
					t.Fatalf("expected '@' rejection reason in %s output:\nstdout=%s\nstderr=%s", modeName, out.String(), errBuf.String())
				}
				for _, sec := range tc.secrets {
					if strings.Contains(combined, sec) {
						t.Fatalf("leaked fragment %q in %s output:\nstdout=%s\nstderr=%s", sec, modeName, out.String(), errBuf.String())
					}
				}
				if jsonMode {
					if errBuf.Len() != 0 {
						t.Fatalf("-json mode wrote unexpected stderr: %q", errBuf.String())
					}
					var rep node.CompareNodesReport
					if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
						t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
					}
					if rep.ExitCode != node.CompareExitUsageOrConfig || rep.ConfigMismatch == "" {
						t.Fatalf("unexpected JSON report: %+v", rep)
					}
				}
			})
		}
	}

	// Non-'@' invalid URLs via CLI (text + -json): exit 2, identifies #2, zero URL echo, 0 requests.
	invalidNonAt := []struct {
		name   string
		badURL string
		token  string
	}{
		{"MalformedPort", "http://127.0.0.1:badport_cli8", "badport_cli8"},
		{"WrongScheme", "ftp://internal_cli8.local:8090", "internal_cli8"},
		{"MissingHost", "http:///hidden_path_cli8", "hidden_path_cli8"},
		{"QueryParam", "http://127.0.0.1:8090?secret=tok_cli8", "tok_cli8"},
		{"Fragment", "http://127.0.0.1:8090#frag_cli8", "frag_cli8"},
	}
	for _, tc := range invalidNonAt {
		for _, jsonMode := range []bool{false, true} {
			modeName := "text"
			cliArgs := []string{"compare-nodes", "-observe", "1s", liveSrv.URL, tc.badURL}
			if jsonMode {
				modeName = "json"
				cliArgs = []string{"compare-nodes", "-json", "-observe", "1s", liveSrv.URL, tc.badURL}
			}
			t.Run("NonAt_"+tc.name+"/"+modeName, func(t *testing.T) {
				reqs.Store(0)
				var out, errBuf bytes.Buffer
				code := runCLI(cliArgs, strings.NewReader(""), &out, &errBuf)
				if code != node.CompareExitUsageOrConfig {
					t.Fatalf("exit=%d, want 2 (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
				}
				if reqs.Load() != 0 {
					t.Fatalf("expected 0 requests, got %d", reqs.Load())
				}
				combined := out.String() + "\n" + errBuf.String()
				if !strings.Contains(combined, "node URL #2") {
					t.Fatalf("expected error to identify node URL #2:\n%s", combined)
				}
				if strings.Contains(combined, tc.token) {
					t.Fatalf("invalid URL fragment %q echoed:\n%s", tc.token, combined)
				}
			})
		}
	}

	// Valid URLs without '@' still compare cleanly and return 0.
	const (
		genHex  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		hashHex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		rootHex = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	)
	makeOKNode := func() *httptest.Server {
		var probes atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/status":
				h := uint64(4 + probes.Add(1))
				_ = json.NewEncoder(w).Encode(map[string]any{
					"genesis_hash":     genHex,
					"protocol_version": 10,
					"height":           h,
					"tip_hash":         hashHex,
					"state_root":       rootHex,
				})
			case "/api/block":
				var reqH uint64
				_, _ = fmt.Sscanf(r.URL.Query().Get("height"), "%d", &reqH)
				_ = json.NewEncoder(w).Encode(node.BlockCommitmentResponse{
					Height:      reqH,
					Hash:        hashHex,
					StateRoot:   rootHex,
					GenesisHash: genHex,
				})
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	ok1 := makeOKNode()
	ok2 := makeOKNode()
	for _, jsonMode := range []bool{false, true} {
		cliArgs := []string{"compare-nodes", "-observe", "25ms", "-timeout", "1s", ok1.URL, ok2.URL}
		if jsonMode {
			cliArgs = []string{"compare-nodes", "-json", "-observe", "25ms", "-timeout", "1s", ok1.URL, ok2.URL}
		}
		var out, errBuf bytes.Buffer
		if code := runCLI(cliArgs, strings.NewReader(""), &out, &errBuf); code != node.CompareExitOK {
			t.Fatalf("valid URLs (json=%v) expected exit 0, got %d (stdout=%s stderr=%s)", jsonMode, code, out.String(), errBuf.String())
		}
		if jsonMode && (!strings.Contains(out.String(), ok1.URL) || !strings.Contains(out.String(), ok2.URL)) {
			t.Fatalf("valid URLs must appear in JSON report: %s", out.String())
		}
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
	buildCmd := exec.Command("go", "test", "-c", "-tags=legacyfixture", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build noegesis-node: %v\n%s", err, string(out))
	}

	const nVals = 4
	portRes := reserveTCPPorts(t, 2*nVals)
	httpAddrs := make([]string, nVals)
	p2pAddrs := make([]string, nVals)
	seeds := make([]string, nVals)
	dataDirs := make([]string, nVals)
	for i := 0; i < nVals; i++ {
		httpAddrs[i] = portRes.Addr(2 * i)
		p2pAddrs[i] = portRes.Addr(2*i + 1)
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
		portRes.ReleaseRange(2*i, 2*i+2)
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
