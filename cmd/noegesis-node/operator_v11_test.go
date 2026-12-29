package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
)

func TestV11_22_OperatorCeremonyAndRestart(t *testing.T) {
	root := t.TempDir()
	key, err := ncrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed := key.Seed()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keyFile := write("key", []byte(hex.EncodeToString(seed[:])))
	call := func(args ...string) ([]byte, error) {
		var stdout bytes.Buffer
		err := run(t.Context(), args, &stdout, io.Discard)
		return stdout.Bytes(), err
	}
	must := func(args ...string) []byte {
		t.Helper()
		output, err := call(args...)
		if err != nil {
			t.Fatal(err)
		}
		return output
	}
	reject := func(args ...string) {
		t.Helper()
		if _, err := call(args...); err == nil {
			t.Fatalf("accepted invalid %s invocation", args[0])
		}
	}
	anchor := "btc:880000:" + strings.Repeat("a", 64) + " | local rehearsal"
	common := []string{"-network", "testnet", "-anchor", anchor, "-unix", "1770000000"}
	reject(append([]string{"gentx", "-validator-key", keyFile, "-power", "200000000"}, common...)...)
	entry := must(append([]string{"gentx", "-validator-key", keyFile, "-power", "20000000000"}, common...)...)
	if bytes.Contains(entry, []byte(hex.EncodeToString(seed[:]))) {
		t.Fatal("exposed private seed")
	}
	signed := write("gentx.json", entry)
	create := append([]string{"genesis", "-gentx", signed}, common...)
	genesis := must(create...)
	reject(append(create, "-gentx", signed)...)
	reject(append(create, "-unix", "1770000001")...)
	altered := write("altered", append(bytes.Clone(entry), '\n'))
	reject(append([]string{"genesis", "-gentx", altered}, common...)...)
	file := write("genesis.json", genesis)
	verified := must("verify-genesis", "-network", "testnet", "-genesis-file", file)
	reject("verify-genesis", "-network", "devnet", "-genesis-file", file)
	reject("verify-genesis", "-genesis-file", file)
	reject("verify-genesis", "-network", "testnet", "-genesis-file", write("legacy", []byte("{}")))
	spec, err := node.VerifyNetworkGenesisV11(genesis, "noegesis-testnet-1")
	if err != nil || !bytes.Contains(verified, []byte(spec.GenesisHash)) {
		t.Fatalf("genesis verification: %v", err)
	}
	dir := filepath.Join(root, "validator")
	options := []string{"-network", "testnet", "-genesis-file", file, "-data-dir", dir, "-genesis-hash", spec.GenesisHash}
	init := append([]string{"init-validator-state"}, options...)
	reject(append(init, "-genesis-hash", strings.Repeat("0", 64))...)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("untrusted genesis touched the data directory")
	}
	must(init...)
	reject(init...)
	start := append([]string{"run", "-p2p-addr", "127.0.0.1:0", "-validator-key", keyFile, "-block-interval", "100ms"}, options...)
	reject(start...)
	reject(append(start, "-feed", "a=b", "-peer", "0.0.0.0:9090")...)
	start = append(start, "-feed", "unused=http://127.0.0.1:1")
	reject(append(start, "-http-addr", "0.0.0.0:0")...)
	reject(append(start, "-http-addr", "localhost:0")...)
	start = append(start, "-http-addr", "127.0.0.1:0")
	wrong := write("wrong-key", []byte(strings.Repeat("b", 64)))
	reject(append(start, "-validator-key", wrong)...)
	launch := func(args []string) (string, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		ready := make(chan string, 1)
		go func() { done <- run(ctx, args, readyWriter(ready), io.Discard) }()
		select {
		case line := <-ready:
			var addr string
			var height uint64
			if _, err := fmt.Sscanf(line, "p2p_addr=%s height=%d", &addr, &height); err != nil {
				cancel()
				t.Fatal(err)
			}
			if _, endpoint, ok := strings.Cut(strings.TrimSpace(line), " http_addr="); ok {
				client := &http.Client{Timeout: 5 * time.Second}
				res, err := client.Get("http://" + endpoint + "/api/status")
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				var status struct {
					Version int    `json:"protocol_version"`
					Hash    string `json:"genesis_hash"`
				}
				err = json.NewDecoder(res.Body).Decode(&status)
				res.Body.Close()
				if err != nil || res.StatusCode != 200 || status.Version != 11 || status.Hash != spec.GenesisHash {
					cancel()
					t.Fatalf("HTTP status: %+v %v", status, err)
				}
			}
			return addr, func() {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
		case err := <-done:
			cancel()
			t.Fatalf("startup: %v", err)
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatal("startup timeout")
		}
		return "", nil
	}
	wait := func(dir string, height int) {
		t.Helper()
		path := filepath.Join(dir, "blocks-v11", fmt.Sprintf("%020d.block", height))
		deadline := time.Now().Add(15 * time.Second)
		for {
			if _, err := os.Stat(path); err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("missing certified height %d in %s", height, dir)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	addr, stop := launch(start)
	wait(dir, 1)
	observer := filepath.Join(root, "observer")
	follow := append([]string{"run", "-p2p-addr", "127.0.0.1:0", "-peer", addr}, options...)
	follow = append(follow, "-data-dir", observer)
	_, stopObserver := launch(follow)
	wait(observer, 1)
	stopObserver()
	stop()
	_, stop = launch(start)
	wait(dir, 2)
	stop()
	snapshot, err := node.LoadProvenanceSnapshotV11(dir, spec.NetworkID, genesis)
	if err != nil || len(snapshot.Blocks) < 3 {
		t.Fatalf("replay after restart: %v", err)
	}
	reject(append([]string{"export", "-gen", "1", "-out", filepath.Join(root, "winner")}, options...)...)
	if err := os.Remove(filepath.Join(dir, "priv_validator_state.json")); err != nil {
		t.Fatal(err)
	}
	reject(init...)
	reject(start...)
}

type readyWriter chan string

func (w readyWriter) Write(p []byte) (int, error) {
	w <- string(p)
	return len(p), nil
}

func TestV11_22_SoloGenesisCommand(t *testing.T) {
	key, err := ncrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"devnet", "testnet", "mainnet"} {
		var out bytes.Buffer
		err := run(t.Context(), []string{"genesis", "-network", mode, "-unix", "1700000000", "-anchor", "devnet:solo:" + key.Address.Hex()}, &out, io.Discard)
		if mode != "devnet" {
			if err == nil {
				t.Fatalf("accepted single proposer on %s", mode)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		_, state, err := node.LoadNetworkGenesisV11(out.Bytes(), "noegesis-devnet-1")
		if err != nil || state.State.Committee.SoloProposer != key.Address {
			t.Fatalf("unbound CLI genesis: %v", err)
		}
	}
}

func TestV11_22_CutoverRejectsLegacy(t *testing.T) {
	if p2p.CurrentProtocolVersion != 11 || p2p.DefaultMinPeerVersion != 11 {
		t.Fatal("v11 must be both advertised and required")
	}
	for _, args := range [][]string{
		{"-dev-solo-validator"},
		{"run", "-network", "devnet", "-dev-solo-validator"},
		{"verify-genesis", "-file", "legacy.json"},
	} {
		var stderr bytes.Buffer
		if code := runCLI(args, nil, io.Discard, &stderr); code == 0 || !strings.Contains(stderr.String(), args[len(args)-1]) && !strings.Contains(stderr.String(), "flag provided but not defined") {
			t.Fatalf("legacy args %v: code=%d stderr=%s", args, code, stderr.String())
		}
	}
}

func TestTechtestPollingHelp(t *testing.T) {
	var help bytes.Buffer
	if err := run(t.Context(), []string{"run", "-h"}, io.Discard, &help); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-block-interval", "techtest uses 10s", "default 1s"} {
		if !strings.Contains(help.String(), want) {
			t.Fatalf("operator help missing %q", want)
		}
	}
}
