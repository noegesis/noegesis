package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/protocol"
)

func TestTechtestOperator(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	command := func(args ...string) []byte {
		t.Helper()
		var buf bytes.Buffer
		if err := run(t.Context(), args, &buf, io.Discard); err != nil {
			t.Fatal(args[0], err)
		}
		return buf.Bytes()
	}
	key, err := ncrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed := key.Seed()
	path := write("validator", []byte(hex.EncodeToString(seed[:])))
	common := []string{"-network", "techtest", "-anchor", "btc:880000:" + strings.Repeat("a", 64) + " | local rehearsal", "-unix", "1770000000"}
	tx := command(append([]string{"gentx", "-validator-key", path, "-power", "20000000000"}, common...)...)
	genesis := command(append([]string{"genesis", "-gentx", write("gentx", tx)}, common...)...)
	spec, err := node.VerifyNetworkGenesisV11(genesis, protocol.TechTestnetID)
	if err != nil {
		t.Fatal(err)
	}
	local := []string{"-network", "techtest", "-genesis-file", write("genesis", genesis)}
	if !bytes.Contains(command(append([]string{"verify-genesis"}, local...)...), []byte(spec.GenesisHash)) {
		t.Fatal("genesis hash")
	}
	local = append(local, "-data-dir", filepath.Join(dir, "node"), "-genesis-hash", spec.GenesisHash)
	command(append([]string{"init-validator-state"}, local...)...)
	args := append([]string{"run", "-p2p-addr", "127.0.0.1:0", "-http-addr", "127.0.0.1:0", "-validator-key", path}, local...)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := run(ctx, args, io.Discard, io.Discard); !errors.Is(err, node.ErrRealityFeedsRequired) {
		t.Fatal("missing live feeds", err)
	}
	checkTechtestStart(t, append(args, "-reality-feeds", "wikipedia=http://127.0.0.1:1,github=http://127.0.0.1:2"), spec.GenesisHash)
	// Restart sequentially with the same signing state. No service is installed.
	for _, name := range []string{"noegesis-node.service", "com.noegesis.node.plist"} {
		t.Run(name, func(t *testing.T) {
			argv := operatorTemplateArgs(t, name, filepath.Join(dir, "genesis"), spec.GenesisHash, filepath.Join(dir, "node"), path)
			checkTechtestStart(t, argv, spec.GenesisHash)
		})
	}
}

func checkTechtestStart(t *testing.T, args []string, hash string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, args, readyWriter(ready), io.Discard)
	}()
	select {
	case err := <-done:
		t.Fatal("operator quit", err)
	case line := <-ready:
		_, addr, ok := strings.Cut(strings.TrimSpace(line), " http_addr=")
		if !ok {
			t.Fatal(line)
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/api/status")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var status struct {
			Network string `json:"network"`
			ID      string `json:"network_id"`
			Hash    string `json:"genesis_hash"`
			Version int    `json:"protocol_version"`
			Zero    bool   `json:"zero_premine"`
			Final   int    `json:"h_final"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&status); err != nil || status.Network != "techtest" || status.ID != protocol.TechTestnetID || status.Hash != hash || status.Version != 11 || !status.Zero || status.Final != 360 {
			t.Fatal(status, err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
