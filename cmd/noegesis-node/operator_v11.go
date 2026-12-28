package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func readDocument(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > node.MaxGenesisFileBytesV11 {
		return nil, fmt.Errorf("expected a regular file of at most %d bytes: %s", node.MaxGenesisFileBytesV11, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, node.MaxGenesisFileBytesV11+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > node.MaxGenesisFileBytesV11 {
		return nil, node.ErrGenesisTooLargeV11
	}
	return raw, nil
}

func readGentx(path string) (node.GenesisValidatorTx, error) {
	raw, err := readDocument(path)
	if err != nil {
		return node.GenesisValidatorTx{}, err
	}
	var entry node.GenesisValidatorTx
	if err := json.Unmarshal(raw, &entry); err != nil {
		return entry, err
	}
	canonical, err := node.CanonicalJSONV11(entry)
	if err != nil {
		return entry, err
	}
	if !bytes.Equal(canonical, raw) {
		return entry, fmt.Errorf("expected a canonical signed validator entry: %s", path)
	}
	return entry, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: noegesis-node <gentx|genesis|verify-genesis|init-validator-state|run|export> [flags]")
	}
	cmd := args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := fs.String("network", "", "Explicit network (devnet, testnet or techtest)")
	var anchor, keyPath, genesisPath, hash, dir, addr, httpAddr, out string
	var timestamp int64
	var power uint64
	var generation int
	var entries []node.GenesisValidatorTx
	var peers []string
	var advertise string
	var allowPrivate bool
	var interval time.Duration
	feeds := map[string]string{}
	switch cmd {
	case "gentx", "genesis":
		fs.StringVar(&anchor, "anchor", "", "External anchor shared by all signers")
		fs.Int64Var(&timestamp, "unix", 0, "Genesis Unix timestamp")
		if cmd == "gentx" {
			fs.StringVar(&keyPath, "validator-key", "", "Private validator key file")
			fs.Uint64Var(&power, "power", 0, "Voting power in noets")
		} else {
			fs.Func("gentx", "Canonical validator entry file (repeat for each signer)", func(path string) error {
				if len(entries) >= protocol.MaxActiveValidators {
					return errors.New("too many genesis validators")
				}
				entry, err := readGentx(path)
				if err != nil {
					return err
				}
				entries = append(entries, entry)
				return nil
			})
		}
	case "verify-genesis", "init-validator-state", "run", "export":
		fs.StringVar(&genesisPath, "genesis-file", "", "Canonical v11 genesis file")
		if cmd != "verify-genesis" {
			fs.StringVar(&hash, "genesis-hash", "", "Independently trusted genesis hash")
			fs.StringVar(&dir, "data-dir", "", "Dedicated v11 data directory")
		}
		if cmd == "run" {
			fs.StringVar(&advertise, "p2p-advertise", "", "Address advertised for discovery")
			fs.BoolVar(&allowPrivate, "p2p-allow-private-addrs", false, "Admit private peers on an isolated devnet")
			fs.StringVar(&addr, "p2p-addr", "", "Explicit TCP listener address")
			fs.StringVar(&httpAddr, "http-addr", "", "Optional loopback HTTP address (127.0.0.1 or [::1] with port)")
			fs.StringVar(&keyPath, "validator-key", "", "Validator key file (omit for observer)")
			fs.DurationVar(&interval, "block-interval", time.Second, "Proposal polling interval. If omitted, techtest uses 10s. Other networks use the flag default")
			fs.Func("peer", "Persistent peer host:port (repeatable)", func(value string) error {
				peer, ok := p2p.ValidateDialAddr(value)
				if !ok {
					return errors.New("invalid peer address")
				}
				peers = append(peers, peer)
				return nil
			})
			parseFeed := func(value string) error {
				name, url, ok := strings.Cut(value, "=")
				if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(url) == "" || feeds[name] != "" {
					return errors.New("expected a unique feed name and URL")
				}
				feeds[name] = url
				return nil
			}
			fs.Func("feed", "Exam source name=URL (repeatable)", parseFeed)
			fs.Func("reality-feeds", "Comma-separated name=URL sources", func(value string) error {
				for _, entry := range strings.Split(value, ",") {
					if err := parseFeed(entry); err != nil {
						return err
					}
				}
				return nil
			})
		}
		if cmd == "export" {
			fs.IntVar(&generation, "gen", 0, "Finalized winner generation (positive)")
			fs.StringVar(&out, "out", "", "New output directory")
		}
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || (*mode != node.NetworkDevnet && *mode != node.NetworkTestnet && *mode != node.NetworkTechtest) {
		return errors.New("require an explicit devnet, testnet or techtest and no positional arguments")
	}
	network, err := node.ResolveNetworkV11(*mode)
	if err != nil {
		return err
	}
	if cmd == "gentx" {
		key, err := node.ValidatorKeyFromFile(keyPath)
		if err != nil {
			return err
		}
		entry, err := node.MakeGenesisValidatorTxV11(*mode, anchor, timestamp, power, key)
		if err != nil {
			return err
		}
		raw, err := node.CanonicalJSONV11(entry)
		if err != nil {
			return err
		}
		_, err = stdout.Write(raw)
		return err
	}
	if cmd == "genesis" {
		if timestamp <= 0 || (len(entries) == 0 && *mode != node.NetworkDevnet) {
			return errors.New("require a positive timestamp and a signed committee")
		}
		raw, err := node.BuildNetworkGenesisV11(*mode, anchor, timestamp, entries)
		if err != nil {
			return err
		}
		_, err = stdout.Write(raw)
		return err
	}
	raw, err := readDocument(genesisPath)
	if err != nil {
		return err
	}
	block, _, err := node.LoadNetworkGenesisV11(raw, network.NetworkID)
	if err != nil {
		return err
	}
	actual := block.Header.Hash().Hex()
	if cmd == "verify-genesis" {
		_, err = fmt.Fprintf(stdout, "network_id=%s genesis_hash=%s\n", network.NetworkID, actual)
		return err
	}
	if hash != actual || strings.TrimSpace(dir) == "" || dir != strings.TrimSpace(dir) {
		return errors.New("require a matching trusted genesis hash and an explicit data directory")
	}
	switch cmd {
	case "init-validator-state":
		return node.InitValidatorStateV11(dir, network.NetworkID, raw)
	case "export":
		if generation <= 0 || out == "" {
			return errors.New("require a winning generation and a new output directory")
		}
		snapshot, err := node.LoadProvenanceSnapshotV11(dir, network.NetworkID, raw)
		if err != nil {
			return err
		}
		model, proof, err := snapshot.ExportWinnerV11(generation)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(proof)
		if err != nil {
			return err
		}
		if err := os.Mkdir(out, 0700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, "model.noe"), model, 0600); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(out, "noegesis_proof.json"), encoded, 0600)
	}
	if *mode == node.NetworkTechtest {
		explicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "block-interval" {
				explicit = true
			}
		})
		if !explicit {
			interval = 10 * time.Second
		}
	}
	if addr == "" || interval <= 0 || (keyPath == "" && len(feeds) > 0) {
		return errors.New("require a listener, a positive interval and a validator key for feeds")
	}
	if keyPath != "" && *mode != node.NetworkDevnet && len(feeds) == 0 {
		return node.ErrRealityFeedsRequired
	}
	if httpAddr != "" {
		host, _, err := net.SplitHostPort(httpAddr)
		if err != nil || (host != "127.0.0.1" && host != "::1") {
			return errors.New("HTTP requires a literal loopback address with a port")
		}
	}
	if allowPrivate && *mode != node.NetworkDevnet {
		return errors.New("private peer discovery requires devnet")
	}
	n, err := node.OpenSyncNodeV11(dir, network.NetworkID, raw)
	if err != nil {
		return err
	}
	runErr := serve(ctx, n, block, addr, httpAddr, keyPath, advertise, allowPrivate, peers, interval, feeds, stdout)
	return errors.Join(runErr, n.Close())
}

func serve(ctx context.Context, n *node.SyncNodeV11, genesis *node.GenesisBlockV11, addr, httpAddr, keyPath, advertise string, allowPrivate bool, peers []string, interval time.Duration, feeds map[string]string, stdout io.Writer) error {
	if keyPath != "" {
		key, err := node.ValidatorKeyFromFile(keyPath)
		if err != nil {
			return err
		}
		if set := genesis.State.Committee.Validators; n.Height() == 0 && set != nil && !set.HasValidator(key.Address) {
			return errors.New("validator key is outside the genesis committee")
		}
		if err := n.EnableValidator(key); err != nil {
			return err
		}
	}
	if err := n.StartWithDiscovery(addr, advertise, allowPrivate); err != nil {
		return err
	}
	if err := n.StartReconnect(peers); err != nil {
		return err
	}
	if keyPath != "" {
		if err := n.StartProducer(interval, feeds); err != nil {
			return err
		}
	}
	var httpDone chan error
	ready := fmt.Sprintf("p2p_addr=%s height=%d", n.Addr(), n.Height())
	if httpAddr != "" {
		ln, err := net.Listen("tcp", httpAddr)
		if err != nil {
			return err
		}
		srv := newNodeHTTPServer(ln.Addr().String(), n.Handler())
		httpDone = make(chan error, 1)
		go func() { httpDone <- srv.Serve(ln) }()
		defer func() {
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutdown); err != nil {
				_ = srv.Close()
			}
		}()
		ready += " http_addr=" + ln.Addr().String()
	}
	if _, err := fmt.Fprintln(stdout, ready); err != nil {
		return err
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-httpDone:
			return err
		case <-ctx.Done():
			return n.FatalError()
		case <-tick.C:
			if err := n.FatalError(); err != nil {
				return err
			}
		}
	}
}

// newNodeHTTPServer constructs the node HTTP server with explicit header, body
// read, write, and idle timeouts to defend against Slowloris header/body stalls
// and stalled-reader DoS (Round-5 #10).
func newNodeHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
