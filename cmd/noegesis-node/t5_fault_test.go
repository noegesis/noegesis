package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/node"
)

const (
	// t5NoQuorumStallObserveDuration is the minimum continuous observation window
	// for no-quorum halt scenarios (2/4 validators stopped and 2-vs-2 partition).
	//
	// Why 20 seconds (DO NOT SHORTEN): when a killed or partitioned validator is
	// scheduled as the current proposer, BFT must wait through round timeouts
	// (TimeoutPropose defaults up to 3s, plus prevote/precommit timeouts) before
	// rotating to a live proposer. Empirically, a 3.5s window lets a broken 50%
	// quorum rule (`QuorumPower = TotalPower / 2`) slip through ~4/9 runs when a
	// dead validator happens to hold the first proposer slot. At 20 seconds, even
	// multiple dead-proposer rotations complete and any broken quorum rule commits
	// blocks deterministically (verified 10/10 RED on broken quorum).
	t5NoQuorumStallObserveDuration = 20 * time.Second

	// t5StallPollInterval controls continuous height monitoring during the 20s
	// no-quorum stall window so any transient or eventual height change fails immediately.
	t5StallPollInterval = 250 * time.Millisecond

	// t5ExtendedFaultEnvVar gates the long-running extended fault scenarios (A, B, C)
	// so `go test ./...` / `make ci` skips them with a clear reason while
	// `make fault-test` sets NOEGESIS_RUN_FAULT_TESTS=1 and enforces that all 3 pass.
	t5ExtendedFaultEnvVar = "NOEGESIS_RUN_FAULT_TESTS"

	// t5RandomSeedEnvVar optionally pins the PRNG seed for Scenario B
	// (`TestT5B_RandomTimingSingleValidatorKill20x`) for exact failure reproduction.
	t5RandomSeedEnvVar = "NOEGESIS_T5B_SEED"

	// t5HighLatencyOneWay, t5HighLatencyMinMeasuredRTT, and t5HighLatencySustainDuration
	// define the Scenario C sustained WAN-latency requirement (300ms one-way => ~600ms RTT,
	// empirically measured >= 550ms RTT on every proxy link, sustained for >= 30s).
	t5HighLatencyOneWay          = 300 * time.Millisecond
	t5HighLatencyMinMeasuredRTT  = 550 * time.Millisecond
	t5HighLatencySustainDuration = 30 * time.Second

	// t5AllowedDoubleSignGuardLog is emitted when the persisted anti-double-sign
	// WAL (`priv_validator_state.json`) correctly blocks a regressed/conflicting
	// signing attempt after a crash/restart. This indicates protection working as
	// designed and is NOT double-sign evidence.
	t5AllowedDoubleSignGuardLog = "double-sign prevented by persisted priv_validator_state"
)

// ============================================================================
// T5 Multi-Process Fault-Injection Test Suite (docs/TECH-TESTNET-PLAN.md §3)
//
// Runs 4 real `noegesis-node` OS processes with independent data directories,
// real 0600 ML-DSA-65 validator key files, and a real fair-launch testnet
// genesis.json ceremony, wired through a bidirectional TCP fault-injection
// proxy mesh (pure Go stdlib — cross-platform across Linux, macOS, Windows).
// ============================================================================

type delayedChunk struct {
	data      []byte
	deliverAt time.Time
}

// t5LinkProxy is a bidirectional TCP proxy for a single directed peer link
// (src -> dst). It supports:
//   - Hard link cut (SetBlocked): immediately tears down all active TCP
//     connections on this link and closes new dials without forwarding.
//   - Realistic one-way propagation latency (SetOneWayDelay): delays each read
//     chunk in strict FIFO order per direction (RTT = 2 * oneWayDelay).
//   - Clean shutdown (Close): waits for all goroutines to exit (zero leaks).
type t5LinkProxy struct {
	ln     net.Listener
	target string

	blocked         atomic.Bool
	delayNanos      atomic.Int64
	forwardedBytes  atomic.Int64
	delayedChunks   atomic.Int64
	blockedAttempts atomic.Int64

	mu     sync.Mutex
	closed bool
	active map[net.Conn]struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func newT5LinkProxy(target string) (*t5LinkProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &t5LinkProxy{
		ln:     ln,
		target: target,
		active: make(map[net.Conn]struct{}),
		stopCh: make(chan struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

func (p *t5LinkProxy) Addr() string {
	return p.ln.Addr().String()
}

func (p *t5LinkProxy) Target() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.target
}

func (p *t5LinkProxy) SetTarget(target string) {
	p.mu.Lock()
	p.target = target
	p.mu.Unlock()
}

func (p *t5LinkProxy) SetBlocked(block bool) {
	p.blocked.Store(block)
	if block {
		p.closeActiveConns()
	}
}

func (p *t5LinkProxy) SetOneWayDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	p.delayNanos.Store(int64(d))
}

func (p *t5LinkProxy) ForwardedBytes() int64  { return p.forwardedBytes.Load() }
func (p *t5LinkProxy) DelayedChunks() int64   { return p.delayedChunks.Load() }
func (p *t5LinkProxy) BlockedAttempts() int64 { return p.blockedAttempts.Load() }

func (p *t5LinkProxy) closeActiveConns() {
	p.mu.Lock()
	conns := make([]net.Conn, 0, len(p.active))
	for c := range p.active {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *t5LinkProxy) Close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.stopOnce.Do(func() { close(p.stopCh) })
	_ = p.ln.Close()
	p.closeActiveConns()
	p.wg.Wait()
}

func (p *t5LinkProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		clientConn, err := p.ln.Accept()
		if err != nil {
			select {
			case <-p.stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if p.blocked.Load() {
			p.blockedAttempts.Add(1)
			_ = clientConn.Close()
			continue
		}
		p.wg.Add(1)
		go p.handleConn(clientConn)
	}
}

func (p *t5LinkProxy) handleConn(clientConn net.Conn) {
	defer p.wg.Done()

	if p.blocked.Load() {
		p.blockedAttempts.Add(1)
		_ = clientConn.Close()
		return
	}

	dialer := net.Dialer{Timeout: 2 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-p.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	target := p.Target()
	upstreamConn, err := dialer.DialContext(ctx, "tcp", target)
	cancel()
	if err != nil {
		_ = clientConn.Close()
		return
	}

	p.mu.Lock()
	if p.closed || p.blocked.Load() {
		wasBlocked := p.blocked.Load()
		p.mu.Unlock()
		if wasBlocked {
			p.blockedAttempts.Add(1)
		}
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}
	p.active[clientConn] = struct{}{}
	p.active[upstreamConn] = struct{}{}
	p.mu.Unlock()

	defer func() {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		p.mu.Lock()
		delete(p.active, clientConn)
		delete(p.active, upstreamConn)
		p.mu.Unlock()
	}()

	var dirWG sync.WaitGroup
	dirWG.Add(2)
	go func() {
		defer dirWG.Done()
		p.bridgeOneWay(clientConn, upstreamConn)
		_ = upstreamConn.Close()
		_ = clientConn.Close()
	}()
	go func() {
		defer dirWG.Done()
		p.bridgeOneWay(upstreamConn, clientConn)
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	}()
	dirWG.Wait()
}

func (p *t5LinkProxy) bridgeOneWay(src, dst net.Conn) {
	ch := make(chan delayedChunk, 256)
	done := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for chunk := range ch {
			if wait := time.Until(chunk.deliverAt); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-timer.C:
				case <-done:
					timer.Stop()
					return
				case <-p.stopCh:
					timer.Stop()
					return
				}
			}
			if p.blocked.Load() {
				return
			}
			if err := writeAll(dst, chunk.data); err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if p.blocked.Load() {
				break
			}
			p.forwardedBytes.Add(int64(n))
			payload := make([]byte, n)
			copy(payload, buf[:n])
			delay := time.Duration(p.delayNanos.Load())
			var deliverAt time.Time
			if delay > 0 {
				p.delayedChunks.Add(1)
				deliverAt = time.Now().Add(delay)
			}
			select {
			case ch <- delayedChunk{data: payload, deliverAt: deliverAt}:
			case <-p.stopCh:
				goto finish
			}
		}
		if err != nil {
			break
		}
	}

finish:
	close(ch)
	if p.blocked.Load() {
		close(done)
	}
	writerWG.Wait()
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// t5ProxyMesh wires a 4-validator DAG (src > dst) so every validator pair has
// exactly one TCP connection (3 connections/node, well below DefaultMaxConnsPerIP=8)
// and PEX never bypasses it on loopback (IsRoutable rejects 127.0.0.1).
type t5ProxyMesh struct {
	links map[[2]int]*t5LinkProxy // key: [2]int{src, dst} with src > dst
}

func newT5ProxyMesh(p2pAddrs []string) (*t5ProxyMesh, error) {
	m := &t5ProxyMesh{links: make(map[[2]int]*t5LinkProxy)}
	for src := 0; src < len(p2pAddrs); src++ {
		for dst := 0; dst < src; dst++ {
			lp, err := newT5LinkProxy(p2pAddrs[dst])
			if err != nil {
				m.Close()
				return nil, err
			}
			m.links[[2]int{src, dst}] = lp
		}
	}
	return m, nil
}

func (m *t5ProxyMesh) PeersFor(src int) []string {
	var peers []string
	for dst := 0; dst < src; dst++ {
		if lp := m.links[[2]int{src, dst}]; lp != nil {
			peers = append(peers, lp.Addr())
		}
	}
	return peers
}

// SetPartition2v2 isolates {0, 1} from {2, 3} while keeping intra-partition
// links (1->0 and 3->2) completely open.
func (m *t5ProxyMesh) SetPartition2v2(partitioned bool) {
	for _, key := range [][2]int{{2, 0}, {2, 1}, {3, 0}, {3, 1}} {
		if lp := m.links[key]; lp != nil {
			lp.SetBlocked(partitioned)
		}
	}
}

func (m *t5ProxyMesh) CrossPartitionForwardedBytes() int64 {
	var total int64
	for _, key := range [][2]int{{2, 0}, {2, 1}, {3, 0}, {3, 1}} {
		if lp := m.links[key]; lp != nil {
			total += lp.ForwardedBytes()
		}
	}
	return total
}

func (m *t5ProxyMesh) CrossPartitionBlockedAttempts() int64 {
	var total int64
	for _, key := range [][2]int{{2, 0}, {2, 1}, {3, 0}, {3, 1}} {
		if lp := m.links[key]; lp != nil {
			total += lp.BlockedAttempts()
		}
	}
	return total
}

func (m *t5ProxyMesh) SetLinkDelay(src, dst int, oneWay time.Duration) {
	if lp := m.links[[2]int{src, dst}]; lp != nil {
		lp.SetOneWayDelay(oneWay)
	}
}

func (m *t5ProxyMesh) TotalDelayedChunks() int64 {
	var total int64
	for _, lp := range m.links {
		total += lp.DelayedChunks()
	}
	return total
}

// MeasureAllLinkRTTs empirically measures the round-trip time across every
// configured proxy link in m using a temporary loopback TCP echo server
// (before validators boot, restoring each link's real validator target after
// probing) and fails if any link's measured RTT is below minRTT.
func (m *t5ProxyMesh) MeasureAllLinkRTTs(t *testing.T, minRTT time.Duration) map[[2]int]time.Duration {
	t.Helper()
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen RTT probe echo server: %v", err)
	}
	var echoWG sync.WaitGroup
	echoWG.Add(1)
	go func() {
		defer echoWG.Done()
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			echoWG.Add(1)
			go func(nc net.Conn) {
				defer echoWG.Done()
				defer nc.Close()
				_, _ = io.Copy(nc, nc)
			}(conn)
		}
	}()

	origTargets := make(map[[2]int]string, len(m.links))
	for k, lp := range m.links {
		origTargets[k] = lp.Target()
		lp.SetTarget(echoLn.Addr().String())
	}
	defer func() {
		for k, lp := range m.links {
			lp.SetTarget(origTargets[k])
		}
		_ = echoLn.Close()
		echoWG.Wait()
	}()

	type probeRes struct {
		key [2]int
		rtt time.Duration
		err error
	}
	resCh := make(chan probeRes, len(m.links))
	var wg sync.WaitGroup
	for k, lp := range m.links {
		wg.Add(1)
		go func(linkKey [2]int, proxy *t5LinkProxy) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", proxy.Addr(), 3*time.Second)
			if err != nil {
				resCh <- probeRes{key: linkKey, err: fmt.Errorf("dial proxy %v: %w", linkKey, err)}
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			const msg = "t5-rtt-probe-ping"
			start := time.Now()
			if err := writeAll(c, []byte(msg)); err != nil {
				resCh <- probeRes{key: linkKey, err: fmt.Errorf("write probe %v: %w", linkKey, err)}
				return
			}
			reply := make([]byte, len(msg))
			if _, err := io.ReadFull(c, reply); err != nil {
				resCh <- probeRes{key: linkKey, err: fmt.Errorf("read probe %v: %w", linkKey, err)}
				return
			}
			rtt := time.Since(start)
			if string(reply) != msg {
				resCh <- probeRes{key: linkKey, err: fmt.Errorf("corrupted probe reply on %v: %q", linkKey, string(reply))}
				return
			}
			resCh <- probeRes{key: linkKey, rtt: rtt}
		}(k, lp)
	}
	wg.Wait()
	close(resCh)

	rtts := make(map[[2]int]time.Duration, len(m.links))
	for res := range resCh {
		if res.err != nil {
			t.Fatalf("proxy RTT probe failed: %v", res.err)
		}
		rtts[res.key] = res.rtt
		if res.rtt < minRTT {
			t.Fatalf("proxy link %d->%d measured RTT=%s < required minimum %s (delay not actually applied)",
				res.key[0], res.key[1], res.rtt, minRTT)
		}
	}
	return rtts
}

func (m *t5ProxyMesh) Close() {
	for _, lp := range m.links {
		lp.Close()
	}
}

// ============================================================================
// Multi-Process Cluster Harness
// ============================================================================

type t5NodeProc struct {
	name         string
	httpAddr     string
	p2pAddr      string
	dataDir      string
	keyFile      string // empty for non-validator full node
	peers        []string
	logPath      string
	valAddr      string
	cmd          *exec.Cmd
	logFile      *os.File
	exitDone     chan struct{}
	exitErr      error
	bftEnabled   bool
	releasePorts func()
}

func (np *t5NodeProc) URL() string {
	return "http://" + np.httpAddr
}

func (np *t5NodeProc) exitedErr() (error, bool) {
	if np.exitDone == nil {
		return nil, false
	}
	select {
	case <-np.exitDone:
		return np.exitErr, true
	default:
		return nil, false
	}
}

type t5Cluster struct {
	t            *testing.T
	binPath      string
	rootDir      string
	genesisFile  string
	realityFeeds string
	bftInterval  time.Duration
	mesh         *t5ProxyMesh
	vals         []*t5NodeProc
	extraNodes   []*t5NodeProc
	httpClient   *http.Client
}

func newT5Cluster(t *testing.T, binPath, scenario string, bftInterval time.Duration) *t5Cluster {
	t.Helper()
	rootDir := t.TempDir()
	const nVals = 4

	portRes := reserveTCPPorts(t, 2*nVals)
	httpAddrs := make([]string, nVals)
	p2pAddrs := make([]string, nVals)
	keyFiles := make([]string, nVals)
	valAddrs := make([]string, nVals)
	dataDirs := make([]string, nVals)
	committee := make([]node.ValidatorPubEntry, nVals)

	for i := 0; i < nVals; i++ {
		httpAddrs[i] = portRes.Addr(2 * i)
		p2pAddrs[i] = portRes.Addr(2*i + 1)
		dataDirs[i] = filepath.Join(rootDir, fmt.Sprintf("val-%d", i))
		if err := os.MkdirAll(dataDirs[i], 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dataDirs[i], err)
		}

		seed := ncrypto.DomainHash("noegesis/t5/validator-key", []byte(fmt.Sprintf("%s-val-%d", scenario, i)))
		kp, err := ncrypto.KeyPairFromSeed(seed)
		if err != nil {
			t.Fatalf("derive validator %d key: %v", i, err)
		}
		keyPath := filepath.Join(rootDir, fmt.Sprintf("val-%d-key.json", i))
		rawKey, err := json.MarshalIndent(map[string]string{
			"address":  kp.Address.String(),
			"seed_hex": seed.Hex(),
		}, "", "  ")
		if err != nil {
			t.Fatalf("marshal key %d: %v", i, err)
		}
		if err := os.WriteFile(keyPath, rawKey, 0o600); err != nil {
			t.Fatalf("write key %d: %v", i, err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(keyPath, 0o600); err != nil {
				t.Fatalf("chmod key %d: %v", i, err)
			}
		}
		keyFiles[i] = keyPath
		valAddrs[i] = kp.Address.String()
		committee[i] = node.FormatValidatorPubEntry(kp, 100)
	}

	committeePath := filepath.Join(rootDir, "bft-committee.json")
	rawComm, err := json.MarshalIndent(committee, "", "  ")
	if err != nil {
		t.Fatalf("marshal committee: %v", err)
	}
	if err := os.WriteFile(committeePath, rawComm, 0o644); err != nil {
		t.Fatalf("write committee: %v", err)
	}

	genesisPath := filepath.Join(rootDir, "genesis.json")
	anchorHash := ncrypto.DomainHash("noegesis/t5/anchor", []byte(scenario)).Hex()
	anchor := fmt.Sprintf("btc:950000:%s | t5-%s", anchorHash, scenario)
	genesisUnix := strconv.FormatInt(time.Now().Unix()-15, 10)

	genCmd := exec.Command(binPath,
		"genesis",
		"-network", "testnet",
		"-anchor", anchor,
		"-unix", genesisUnix,
		"-committee", committeePath,
		"-out", genesisPath,
	)
	if out, err := genCmd.CombinedOutput(); err != nil {
		t.Fatalf("noegesis-node genesis: %v\n%s", err, string(out))
	}

	verCmd := exec.Command(binPath, "verify-genesis", "-file", genesisPath)
	if out, err := verCmd.CombinedOutput(); err != nil {
		t.Fatalf("noegesis-node verify-genesis: %v\n%s", err, string(out))
	}

	for i := 0; i < nVals; i++ {
		initCmd := exec.Command(binPath,
			"init-validator-state",
			"-genesis-file", genesisPath,
			"-data-dir", dataDirs[i],
			"-genesis",
		)
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("init-validator-state val-%d: %v\n%s", i, err, string(out))
		}
	}

	mesh, err := newT5ProxyMesh(p2pAddrs)
	if err != nil {
		t.Fatalf("newT5ProxyMesh: %v", err)
	}

	// Local deterministic Atom feeds for testnet H_exam assembly (zero external network dependency).
	pubTime := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	mkFeed := func(tag string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/atom+xml")
			fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom">`)
			for i := 0; i < 8; i++ {
				fmt.Fprintf(w, `<entry><id>%s-t5-%s-%02d</id><published>%s</published><title>T5 Fault %s Entry %02d</title><summary>Deterministic integer compression benchmark payload for multi-process consensus fault testing scenario %s entry %d.</summary></entry>`,
					tag, scenario, i, pubTime, tag, i, scenario, i+1)
			}
			fmt.Fprintf(w, `</feed>`)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	feedArxiv := mkFeed("arxiv")
	feedGH := mkFeed("github")

	c := &t5Cluster{
		t:            t,
		binPath:      binPath,
		rootDir:      rootDir,
		genesisFile:  genesisPath,
		realityFeeds: fmt.Sprintf("arxiv=%s,github=%s", feedArxiv.URL, feedGH.URL),
		bftInterval:  bftInterval,
		mesh:         mesh,
		vals:         make([]*t5NodeProc, nVals),
		httpClient:   &http.Client{Timeout: 2 * time.Second},
	}

	for i := 0; i < nVals; i++ {
		idx := i
		c.vals[i] = &t5NodeProc{
			name:         fmt.Sprintf("val-%d", i),
			httpAddr:     httpAddrs[i],
			p2pAddr:      p2pAddrs[i],
			dataDir:      dataDirs[i],
			keyFile:      keyFiles[i],
			peers:        mesh.PeersFor(i),
			logPath:      filepath.Join(rootDir, fmt.Sprintf("val-%d.log", i)),
			valAddr:      valAddrs[i],
			bftEnabled:   true,
			releasePorts: func() { portRes.ReleaseRange(2*idx, 2*idx+2) },
		}
	}

	t.Cleanup(func() {
		c.StopAll()
		c.mesh.Close()
	})
	return c
}

func (c *t5Cluster) startProc(np *t5NodeProc) {
	c.t.Helper()
	if np.cmd != nil {
		c.t.Fatalf("%s is already running", np.name)
	}
	f, err := os.OpenFile(np.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		c.t.Fatalf("open log %s: %v", np.logPath, err)
	}
	args := []string{
		"run",
		"-genesis-file", c.genesisFile,
		"-node-id", np.name,
		"-addr", np.httpAddr,
		"-p2p-addr", np.p2pAddr,
		"-no-default-seeds",
		"-data-dir", np.dataDir,
	}
	if len(np.peers) > 0 {
		args = append(args, "-peers", strings.Join(np.peers, ","))
	}
	if np.bftEnabled {
		args = append(args,
			"-validator-key", np.keyFile,
			"-bft-interval", c.bftInterval.String(),
			"-reality-feeds", c.realityFeeds,
		)
	}
	cmd := exec.Command(c.binPath, args...)
	cmd.Stdout = f
	cmd.Stderr = f
	if np.releasePorts != nil {
		np.releasePorts()
		np.releasePorts = nil
	}
	if err := cmd.Start(); err != nil {
		_ = f.Close()
		c.t.Fatalf("start %s: %v", np.name, err)
	}
	np.cmd = cmd
	np.logFile = f
	exitDone := make(chan struct{})
	np.exitDone = exitDone
	np.exitErr = nil
	go func(cProc *exec.Cmd, target *t5NodeProc, done chan struct{}) {
		target.exitErr = cProc.Wait()
		close(done)
	}(cmd, np, exitDone)
}

func (c *t5Cluster) StartAllValidators() {
	c.t.Helper()
	for _, v := range c.vals {
		c.startProc(v)
	}
}

// KillProc forcefully terminates a node process (SIGKILL on Unix, TerminateProcess on Windows).
func (c *t5Cluster) KillProc(np *t5NodeProc) {
	c.t.Helper()
	if np.cmd == nil {
		return
	}
	if np.cmd.Process != nil {
		_ = np.cmd.Process.Kill()
	}
	if np.exitDone != nil {
		<-np.exitDone
		np.exitDone = nil
	}
	np.cmd = nil
	if np.logFile != nil {
		_ = np.logFile.Close()
		np.logFile = nil
	}
}

// KillAllValidatorsSimultaneously sends Process.Kill() to all 4 validator
// processes back-to-back with zero wait between kills, then waits for all 4
// processes to exit cleanly.
func (c *t5Cluster) KillAllValidatorsSimultaneously() {
	c.t.Helper()
	for _, v := range c.vals {
		if v.cmd != nil && v.cmd.Process != nil {
			_ = v.cmd.Process.Kill()
		}
	}
	for _, v := range c.vals {
		if v.cmd == nil {
			continue
		}
		if v.exitDone != nil {
			<-v.exitDone
			v.exitDone = nil
		}
		v.cmd = nil
		if v.logFile != nil {
			_ = v.logFile.Close()
			v.logFile = nil
		}
	}
}

func (c *t5Cluster) StopAll() {
	for _, v := range c.vals {
		c.KillProc(v)
	}
	for _, e := range c.extraNodes {
		c.KillProc(e)
	}
}

func (c *t5Cluster) StartLateFullNode(name string) *t5NodeProc {
	c.t.Helper()
	dataDir := filepath.Join(c.rootDir, name)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		c.t.Fatalf("mkdir %s: %v", dataDir, err)
	}
	peers := make([]string, len(c.vals))
	for i, v := range c.vals {
		peers[i] = v.p2pAddr
	}
	latePorts := reserveTCPPorts(c.t, 2)
	np := &t5NodeProc{
		name:         name,
		httpAddr:     latePorts.Addr(0),
		p2pAddr:      latePorts.Addr(1),
		dataDir:      dataDir,
		peers:        peers,
		logPath:      filepath.Join(c.rootDir, name+".log"),
		bftEnabled:   false,
		releasePorts: latePorts.Release,
	}
	c.extraNodes = append(c.extraNodes, np)
	c.startProc(np)
	return np
}

func (c *t5Cluster) ValidatorURLs() []string {
	urls := make([]string, len(c.vals))
	for i, v := range c.vals {
		urls[i] = v.URL()
	}
	return urls
}

func (c *t5Cluster) AllNodes() []*t5NodeProc {
	out := make([]*t5NodeProc, 0, len(c.vals)+len(c.extraNodes))
	out = append(out, c.vals...)
	out = append(out, c.extraNodes...)
	return out
}

func (c *t5Cluster) fetchStatus(url string) (*node.StatusResponse, error) {
	resp, err := c.httpClient.Get(url + "/api/status")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s/api/status: HTTP %d", url, resp.StatusCode)
	}
	var st node.StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *t5Cluster) dumpLogsOnFailure() string {
	var sb strings.Builder
	for _, np := range c.AllNodes() {
		raw, err := os.ReadFile(np.logPath)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) > 30 {
			lines = lines[len(lines)-30:]
		}
		fmt.Fprintf(&sb, "\n--- tail %s ---\n%s\n", np.name, strings.Join(lines, "\n"))
	}
	return sb.String()
}

func (c *t5Cluster) waitForCondition(timeout time.Duration, desc string, fn func() (bool, string)) {
	c.t.Helper()
	deadline := time.Now().Add(timeout)
	var lastMsg string
	for time.Now().Before(deadline) {
		ok, msg := fn()
		if ok {
			return
		}
		lastMsg = msg
		time.Sleep(150 * time.Millisecond)
	}
	c.t.Fatalf("timed out after %s waiting for %s (last=%s)%s", timeout, desc, lastMsg, c.dumpLogsOnFailure())
}

func (c *t5Cluster) waitForMinHeightAndPeers(nodes []*t5NodeProc, minHeight uint64, minPeers int, timeout time.Duration) map[string]uint64 {
	c.t.Helper()
	heights := make(map[string]uint64, len(nodes))
	c.waitForCondition(timeout, fmt.Sprintf("nodes height>=%d peers>=%d", minHeight, minPeers), func() (bool, string) {
		for _, np := range nodes {
			if err, exited := np.exitedErr(); exited {
				c.t.Fatalf("%s exited unexpectedly while waiting: %v%s", np.name, err, c.dumpLogsOnFailure())
			}
			st, err := c.fetchStatus(np.URL())
			if err != nil {
				return false, fmt.Sprintf("%s unreachable: %v", np.name, err)
			}
			heights[np.name] = st.Height
			if st.Height < minHeight || st.PeerCount < minPeers {
				return false, fmt.Sprintf("%s height=%d (want>=%d) peers=%d (want>=%d)", np.name, st.Height, minHeight, st.PeerCount, minPeers)
			}
		}
		return true, ""
	})
	return heights
}

func (c *t5Cluster) waitForExactPeerCount(nodes []*t5NodeProc, wantPeers int, timeout time.Duration) {
	c.t.Helper()
	c.waitForCondition(timeout, fmt.Sprintf("nodes peer_count==%d", wantPeers), func() (bool, string) {
		for _, np := range nodes {
			st, err := c.fetchStatus(np.URL())
			if err != nil {
				return false, fmt.Sprintf("%s unreachable: %v", np.name, err)
			}
			if st.PeerCount != wantPeers {
				return false, fmt.Sprintf("%s peers=%d (want %d)", np.name, st.PeerCount, wantPeers)
			}
		}
		return true, ""
	})
}

// waitForSettledHeights waits until all listed nodes keep constant heights for
// stableFor (bounding any in-flight commit right at a kill or partition edge).
func (c *t5Cluster) waitForSettledHeights(nodes []*t5NodeProc, stableFor, maxWait time.Duration) map[string]uint64 {
	c.t.Helper()
	deadline := time.Now().Add(maxWait)
	var prev map[string]uint64
	var stableSince time.Time

	for time.Now().Before(deadline) {
		cur := make(map[string]uint64, len(nodes))
		ok := true
		for _, np := range nodes {
			st, err := c.fetchStatus(np.URL())
			if err != nil {
				ok = false
				break
			}
			cur[np.name] = st.Height
		}
		if ok {
			same := prev != nil && len(prev) == len(cur)
			if same {
				for k, v := range cur {
					if prev[k] != v {
						same = false
						break
					}
				}
			}
			if same {
				if time.Since(stableSince) >= stableFor {
					return cur
				}
			} else {
				prev = cur
				stableSince = time.Now()
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	c.t.Fatalf("heights did not settle within %s (last=%v)%s", maxWait, prev, c.dumpLogsOnFailure())
	return nil
}

func (c *t5Cluster) maxObservedSigningHeight(observerURL, valAddr string) (uint64, bool) {
	st, err := c.fetchStatus(observerURL)
	if err != nil {
		return 0, false
	}
	for _, vs := range st.ValidatorSigning {
		if vs.Address == valAddr && vs.LastSignedHeight != nil {
			return *vs.LastSignedHeight, true
		}
	}
	return 0, false
}

// runCompareNodesCLI invokes the real `noegesis-node compare-nodes -json` binary.
func (c *t5Cluster) runCompareNodesCLI(observe time.Duration, urls []string) (*node.CompareNodesReport, int, string) {
	c.t.Helper()
	args := []string{
		"compare-nodes",
		"-json",
		"-observe", observe.String(),
		"-max-lag", "2",
		"-timeout", "3s",
	}
	args = append(args, urls...)
	cmd := exec.Command(c.binPath, args...)
	out, err := cmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			c.t.Fatalf("exec compare-nodes failed: %v\n%s", err, string(out))
		}
	}
	var rep node.CompareNodesReport
	if uerr := json.Unmarshal(out, &rep); uerr != nil {
		return nil, exitCode, string(out)
	}
	return &rep, exitCode, string(out)
}

// verifyAllBlockStateRootsMatch queries GET /api/block?height=h across every
// node for ALL heights 1..commonHeight and asserts identical genesis_hash,
// block hash, and state_root at every single height.
func verifyAllBlockStateRootsMatch(client *http.Client, urls []string, commonHeight uint64) error {
	if len(urls) < 2 {
		return fmt.Errorf("need at least 2 URLs, got %d", len(urls))
	}
	if commonHeight == 0 {
		return fmt.Errorf("commonHeight must be >= 1")
	}
	for h := uint64(1); h <= commonHeight; h++ {
		var ref node.BlockCommitmentResponse
		for i, u := range urls {
			resp, err := client.Get(fmt.Sprintf("%s/api/block?height=%d", u, h))
			if err != nil {
				return fmt.Errorf("node %s height %d request failed: %w", u, h, err)
			}
			var blk node.BlockCommitmentResponse
			decErr := json.NewDecoder(resp.Body).Decode(&blk)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("node %s height %d HTTP %d", u, h, resp.StatusCode)
			}
			if decErr != nil {
				return fmt.Errorf("node %s height %d decode failed: %w", u, h, decErr)
			}
			if blk.Height != h {
				return fmt.Errorf("node %s height mismatch: got %d want %d", u, blk.Height, h)
			}
			if len(blk.Hash) != 64 || len(blk.StateRoot) != 64 || len(blk.GenesisHash) != 64 {
				return fmt.Errorf("node %s height %d incomplete commitment: %+v", u, h, blk)
			}
			blk.Hash = strings.ToLower(blk.Hash)
			blk.StateRoot = strings.ToLower(blk.StateRoot)
			blk.GenesisHash = strings.ToLower(blk.GenesisHash)
			if i == 0 {
				ref = blk
				continue
			}
			if blk.GenesisHash != ref.GenesisHash {
				return fmt.Errorf("genesis_hash mismatch at height %d between %s (%s) and %s (%s)", h, urls[0], ref.GenesisHash, u, blk.GenesisHash)
			}
			if blk.Hash != ref.Hash {
				return fmt.Errorf("block hash mismatch at height %d between %s (%s) and %s (%s)", h, urls[0], ref.Hash, u, blk.Hash)
			}
			if blk.StateRoot != ref.StateRoot {
				return fmt.Errorf("state_root mismatch at height %d between %s (%s) and %s (%s)", h, urls[0], ref.StateRoot, u, blk.StateRoot)
			}
		}
	}
	return nil
}

// assertFullClusterHealthyAndIdentical performs the mandatory end-of-scenario
// consistency check across all listed nodes:
//  1. Real `noegesis-node compare-nodes -json` exits 0 with CommonHeight >= minCommonHeight.
//  2. Every height 1..CommonHeight has bit-identical hash & state_root on every node.
//  3. Every node reports chain_verified=true and identical genesis_hash.
//  4. Zero fatal consensus stops or panics appear in any node's process log.
func (c *t5Cluster) assertFullClusterHealthyAndIdentical(nodes []*t5NodeProc, minCommonHeight uint64) uint64 {
	c.t.Helper()
	urls := make([]string, len(nodes))
	for i, np := range nodes {
		urls[i] = np.URL()
	}

	// Use >= 6x the target BFT block interval (matching `compare-nodes -h` guidance)
	// so a single round-timeout recovery never triggers a false stall report.
	healthyObserve := 6 * c.bftInterval
	if healthyObserve < 6*time.Second {
		healthyObserve = 6 * time.Second
	}
	rep, code, raw := c.runCompareNodesCLI(healthyObserve, urls)
	if code != node.CompareExitOK || rep == nil || rep.CommonHeight == nil || *rep.CommonHeight < minCommonHeight {
		c.t.Fatalf("compare-nodes failed (exit=%d want=0 minCommon=%d):\n%s%s", code, minCommonHeight, raw, c.dumpLogsOnFailure())
	}
	commonH := *rep.CommonHeight

	if err := verifyAllBlockStateRootsMatch(c.httpClient, urls, commonH); err != nil {
		c.t.Fatalf("full-history state_root/hash check failed: %v%s", err, c.dumpLogsOnFailure())
	}

	var refGenesis string
	for _, np := range nodes {
		st, err := c.fetchStatus(np.URL())
		if err != nil {
			c.t.Fatalf("final status %s: %v", np.name, err)
		}
		if !st.ChainVerified {
			c.t.Fatalf("node %s reports chain_verified=false", np.name)
		}
		if st.ValidatorCount != len(c.vals) {
			c.t.Fatalf("node %s reports validator_count=%d, want %d (possible slashing/jailing)", np.name, st.ValidatorCount, len(c.vals))
		}
		if refGenesis == "" {
			refGenesis = st.GenesisHash
		} else if st.GenesisHash != refGenesis {
			c.t.Fatalf("node %s genesis_hash=%s != %s", np.name, st.GenesisHash, refGenesis)
		}
	}

	c.assertNoDoubleSignEvidence(nodes)

	tipSR := ""
	if len(rep.CommonHeightValues) > 0 && len(rep.CommonHeightValues[0].StateRoot) >= 16 {
		tipSR = rep.CommonHeightValues[0].StateRoot[:16]
	}
	c.t.Logf("verified %d nodes identical across heights 1..%d (common state_root=%s)",
		len(nodes), commonH, tipSR)
	return commonH
}

// assertNoDoubleSignEvidence checks every node's read-only HTTP APIs
// (GET /api/validators) and process logs for any double-sign / equivocation
// evidence or slashing, and verifies persisted blocks.log has zero Evidence
// entries once processes stop. Lines containing t5AllowedDoubleSignGuardLog
// ("double-sign prevented by persisted priv_validator_state") reflect the WAL
// protection working properly and are explicitly permitted.
func (c *t5Cluster) assertNoDoubleSignEvidence(nodes []*t5NodeProc) {
	c.t.Helper()

	type validatorsAPIResp struct {
		BFTActive      bool   `json:"bft_active"`
		ValidatorCount int    `json:"validator_count"`
		QuorumPower    uint64 `json:"quorum_power"`
		Validators     []struct {
			Address     string `json:"address"`
			VotingPower uint64 `json:"voting_power"`
		} `json:"validators"`
	}

	for _, np := range nodes {
		// 1. Read-only /api/validators: all 4 validators must remain active with intact voting power 100.
		resp, err := c.httpClient.Get(np.URL() + "/api/validators")
		if err != nil {
			c.t.Fatalf("GET %s/api/validators: %v", np.URL(), err)
		}
		var vResp validatorsAPIResp
		decErr := json.NewDecoder(resp.Body).Decode(&vResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil {
			c.t.Fatalf("GET %s/api/validators HTTP %d err=%v", np.URL(), resp.StatusCode, decErr)
		}
		if !vResp.BFTActive || vResp.ValidatorCount != len(c.vals) || len(vResp.Validators) != len(c.vals) {
			c.t.Fatalf("node %s /api/validators mismatch (possible equivocation slash/jail): %+v", np.name, vResp)
		}
		for _, v := range vResp.Validators {
			if v.VotingPower != 100 {
				c.t.Fatalf("node %s reports validator %s voting_power=%d != 100 (possible slashing)", np.name, v.Address, v.VotingPower)
			}
		}

		// 2. Process log scan: forbid fatal stops, panics, and any equivocation/double-sign evidence.
		c.assertLogCleanOfDoubleSign(np)
	}
}

func (c *t5Cluster) assertLogCleanOfDoubleSign(np *t5NodeProc) {
	c.t.Helper()
	logBytes, err := os.ReadFile(np.logPath)
	if err != nil {
		return
	}
	guardCount := 0
	for lineNo, rawLine := range strings.Split(string(logBytes), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		for _, fatalTok := range []string{"fatal consensus stop", "panic:", "SIGSEGV"} {
			if strings.Contains(line, fatalTok) {
				c.t.Fatalf("node %s log line %d contains forbidden fatal token %q: %s%s",
					np.name, lineNo+1, fatalTok, line, c.dumpLogsOnFailure())
			}
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, t5AllowedDoubleSignGuardLog) {
			guardCount++
			continue
		}
		for _, dsTok := range []string{"equivocation", "double-sign", "double_sign", "doublesign", "slashed"} {
			if strings.Contains(lower, dsTok) {
				c.t.Fatalf("node %s log line %d contains unexpected double-sign/equivocation token %q: %s%s",
					np.name, lineNo+1, dsTok, line, c.dumpLogsOnFailure())
			}
		}
	}
	if guardCount > 0 {
		c.t.Logf("node %s log recorded %d expected WAL anti-double-sign guard event(s) (%q)",
			np.name, guardCount, t5AllowedDoubleSignGuardLog)
	}
}

// assertPersistedBlocksZeroEvidence opens each stopped node's blocks.log
// read-only and asserts zero EquivocationEvidence entries were ever committed.
func (c *t5Cluster) assertPersistedBlocksZeroEvidence(nodes []*t5NodeProc) {
	c.t.Helper()
	for _, np := range nodes {
		ds, err := node.OpenDiskStore(np.dataDir)
		if err != nil {
			c.t.Fatalf("open DiskStore %s: %v", np.name, err)
		}
		blocks, err := ds.LoadBlocks()
		if err != nil {
			c.t.Fatalf("load persisted blocks.log for %s: %v", np.name, err)
		}
		for _, blk := range blocks {
			if len(blk.Evidence) > 0 {
				c.t.Fatalf("node %s persisted block height=%d contains %d equivocation evidence entry(ies)",
					np.name, blk.Header.Height, len(blk.Evidence))
			}
		}
		c.assertLogCleanOfDoubleSign(np)
	}
}

// assertContinuousNoQuorumStall observes nodes for the full dur (e.g. 20s)
// while BOTH:
//  1. Continuously polling /api/status on every node every t5StallPollInterval
//     and failing immediately if ANY poll observes ANY height change from settled.
//  2. Running real `noegesis-node compare-nodes -json -observe <dur>` and
//     asserting exit 4 (stalled_or_lagging), Diverged==false, Stalled==true.
//  3. Verifying full-history hash & state_root agreement across heights 1..minSettled.
func (c *t5Cluster) assertContinuousNoQuorumStall(label string, nodes []*t5NodeProc, settled map[string]uint64, dur time.Duration) (minSettled, maxSettled uint64) {
	c.t.Helper()
	urls := make([]string, len(nodes))
	minSettled = ^uint64(0)
	for i, np := range nodes {
		urls[i] = np.URL()
		h := settled[np.name]
		if h < minSettled {
			minSettled = h
		}
		if h > maxSettled {
			maxSettled = h
		}
	}

	type compareResult struct {
		rep  *node.CompareNodesReport
		code int
		raw  string
	}
	cmpDone := make(chan compareResult, 1)
	go func() {
		args := []string{
			"compare-nodes",
			"-json",
			"-observe", dur.String(),
			"-max-lag", "2",
			"-timeout", "3s",
		}
		args = append(args, urls...)
		cmd := exec.Command(c.binPath, args...)
		out, err := cmd.CombinedOutput()
		exitCode := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				cmpDone <- compareResult{code: -1, raw: fmt.Sprintf("exec error: %v\n%s", err, string(out))}
				return
			}
		}
		var rep node.CompareNodesReport
		if uerr := json.Unmarshal(out, &rep); uerr != nil {
			cmpDone <- compareResult{code: exitCode, raw: string(out)}
			return
		}
		cmpDone <- compareResult{rep: &rep, code: exitCode, raw: string(out)}
	}()

	// Continuously poll every node's height throughout the entire stall window.
	// Any single height advance (or regression) fails immediately.
	start := time.Now()
	pollCount := 0
	ticker := time.NewTicker(t5StallPollInterval)
	defer ticker.Stop()

	var cmpRes compareResult
	gotCmp := false
	for !gotCmp || time.Since(start) < dur {
		select {
		case res := <-cmpDone:
			cmpRes = res
			gotCmp = true
		case <-ticker.C:
			pollCount++
			for _, np := range nodes {
				if err, exited := np.exitedErr(); exited {
					c.t.Fatalf("%s: %s exited unexpectedly during stall window: %v%s", label, np.name, err, c.dumpLogsOnFailure())
				}
				st, err := c.fetchStatus(np.URL())
				if err != nil {
					c.t.Fatalf("%s: status poll #%d for %s failed during stall window: %v", label, pollCount, np.name, err)
				}
				if st.Height != settled[np.name] {
					c.t.Fatalf("%s: node %s height changed during %s no-quorum stall window (poll #%d at +%s): settled=%d observed=%d%s",
						label, np.name, dur, pollCount, time.Since(start).Round(time.Millisecond), settled[np.name], st.Height, c.dumpLogsOnFailure())
				}
			}
		}
	}

	if pollCount < 10 {
		c.t.Fatalf("%s: expected continuous height polls during %s window, got only %d", label, dur, pollCount)
	}
	if cmpRes.code != node.CompareExitStallOrLag || cmpRes.rep == nil {
		c.t.Fatalf("%s: compare-nodes over %s expected exit 4 (stalled), got %d:\n%s", label, dur, cmpRes.code, cmpRes.raw)
	}
	if cmpRes.rep.Diverged {
		c.t.Fatalf("%s: caused a FORK:\n%s", label, cmpRes.raw)
	}
	if !cmpRes.rep.Stalled {
		c.t.Fatalf("%s: expected rep.Stalled=true over %s:\n%s", label, dur, cmpRes.raw)
	}
	if err := verifyAllBlockStateRootsMatch(c.httpClient, urls, minSettled); err != nil {
		c.t.Fatalf("%s: full-history consistency check failed (fork detected): %v", label, err)
	}
	c.t.Logf("%s: verified continuous stall over %s (%d height polls, 0 advances, 0 fork across heights 1..%d)",
		label, time.Since(start).Round(time.Millisecond), pollCount, minSettled)
	return minSettled, maxSettled
}

// ============================================================================
// Self-Guard Tests for the T5 Proxy & State-Root Checker
// ============================================================================

func TestT5_FaultProxyAndConsistencyGuard(t *testing.T) {
	t.Run("ProxyOneWayDelayAndFIFOIntegrity", func(t *testing.T) {
		echoLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echoLn.Close()
		var srvWG sync.WaitGroup
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}()

		proxy, err := newT5LinkProxy(echoLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()
		proxy.SetOneWayDelay(45 * time.Millisecond)

		c, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		// 1. Verify RTT includes both one-way delays (>= 80ms for 2*45ms).
		start := time.Now()
		if _, err := c.Write([]byte("ping-t5")); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 7)
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatal(err)
		}
		rtt := time.Since(start)
		if string(reply) != "ping-t5" {
			t.Fatalf("corrupted echo payload: got %q", string(reply))
		}
		if rtt < 75*time.Millisecond {
			t.Fatalf("expected RTT >= 75ms under 45ms one-way delay, got %s", rtt)
		}
		if proxy.DelayedChunks() < 2 {
			t.Fatalf("expected >= 2 delayed chunks (both directions), got %d", proxy.DelayedChunks())
		}

		// 2. Verify FIFO byte-exact integrity for a 64 KiB ordered payload.
		proxy.SetOneWayDelay(5 * time.Millisecond)
		payload := make([]byte, 64*1024)
		for i := range payload {
			payload[i] = byte((i*31 + 7) & 0xff)
		}
		errCh := make(chan error, 1)
		go func() {
			errCh <- writeAll(c, payload)
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatal(err)
		}
		if werr := <-errCh; werr != nil {
			t.Fatal(werr)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("FIFO byte order corrupted through delayed proxy")
		}
		_ = c.Close()
		srvWG.Wait()
	})

	t.Run("ProxyPartitionCutsActiveAndBlocksNewUntilHealed", func(t *testing.T) {
		echoLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echoLn.Close()
		go func() {
			for {
				conn, err := echoLn.Accept()
				if err != nil {
					return
				}
				go func(nc net.Conn) {
					defer nc.Close()
					_, _ = io.Copy(nc, nc)
				}(conn)
			}
		}()

		proxy, err := newT5LinkProxy(echoLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.Close()

		// Establish active connection before partition.
		c1, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c1.Close()
		if _, err := c1.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(c1, buf); err != nil || string(buf) != "ok" {
			t.Fatalf("pre-partition echo failed: %v %q", err, string(buf))
		}

		// Activate partition -> active socket MUST be severed immediately.
		proxy.SetBlocked(true)
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c1.Read(buf); err == nil {
			t.Fatal("expected active connection to close when link is blocked")
		}

		// New connection while blocked MUST fail to echo and increment BlockedAttempts.
		c2, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
		if err == nil {
			_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = c2.Write([]byte("blocked"))
			if _, rerr := io.ReadFull(c2, make([]byte, 7)); rerr == nil {
				t.Fatal("blocked proxy MUST NOT forward bytes")
			}
			_ = c2.Close()
		}
		if proxy.BlockedAttempts() == 0 {
			t.Fatal("expected BlockedAttempts > 0 while partitioned")
		}

		// Heal -> new connection MUST work cleanly again.
		proxy.SetBlocked(false)
		c3, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c3.Close()
		if _, err := c3.Write([]byte("healed")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 6)
		if _, err := io.ReadFull(c3, got); err != nil || string(got) != "healed" {
			t.Fatalf("post-heal echo failed: %v %q", err, string(got))
		}
	})

	t.Run("ConsistencyGuardCatchesStateRootAndHashMismatch", func(t *testing.T) {
		gen := strings.Repeat("a", 64)
		makeMock := func(tamperHeight uint64, tamperField string) *httptest.Server {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h, _ := strconv.ParseUint(r.URL.Query().Get("height"), 10, 64)
				hash := ncrypto.DomainHash("t5-mock-hash", []byte(strconv.FormatUint(h, 10))).Hex()
				sr := ncrypto.DomainHash("t5-mock-sr", []byte(strconv.FormatUint(h, 10))).Hex()
				if h == tamperHeight {
					if tamperField == "state_root" {
						sr = strings.Repeat("f", 64)
					} else if tamperField == "hash" {
						hash = strings.Repeat("e", 64)
					}
				}
				_ = json.NewEncoder(w).Encode(node.BlockCommitmentResponse{
					Height:      h,
					Hash:        hash,
					StateRoot:   sr,
					GenesisHash: gen,
				})
			}))
			t.Cleanup(srv.Close)
			return srv
		}

		honest := makeMock(0, "")
		badSR := makeMock(3, "state_root")
		badHash := makeMock(2, "hash")

		if err := verifyAllBlockStateRootsMatch(http.DefaultClient, []string{honest.URL, honest.URL}, 5); err != nil {
			t.Fatalf("identical honest nodes should pass: %v", err)
		}
		if err := verifyAllBlockStateRootsMatch(http.DefaultClient, []string{honest.URL, badSR.URL}, 5); err == nil || !strings.Contains(err.Error(), "state_root mismatch at height 3") {
			t.Fatalf("expected state_root mismatch at height 3, got: %v", err)
		}
		if err := verifyAllBlockStateRootsMatch(http.DefaultClient, []string{honest.URL, badHash.URL}, 5); err == nil || !strings.Contains(err.Error(), "block hash mismatch at height 2") {
			t.Fatalf("expected block hash mismatch at height 2, got: %v", err)
		}
	})
}

// ============================================================================
// T5 Six Real Multi-Process Fault Scenarios (4 Validators, Separate Data Dirs)
// ============================================================================

func t5BuildNodeBinary(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "noegesis-node")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "test", "-c", "-tags=legacyfixture", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build noegesis-node: %v\n%s", err, string(out))
	}
	return binPath
}

func TestT5_MultiProcessFaultScenarios(t *testing.T) {
	binPath := t5BuildNodeBinary(t)
	const bftInterval = 1 * time.Second

	// 1. Rolling SIGKILL and restart of each validator one by one (0 -> 1 -> 2 -> 3).
	t.Run("1_RollingKillAndRestart", func(t *testing.T) {
		cl := newT5Cluster(t, binPath, "rolling-kill", bftInterval)
		cl.StartAllValidators()
		cl.waitForMinHeightAndPeers(cl.vals, 2, 3, 35*time.Second)
		observer := newT5VoteObserver(t, cl.genesisFile)
		watches := make([]*t5VoteWatch, len(cl.vals))
		for i, v := range cl.vals {
			watches[i] = observer.watch(t, v)
		}
		for _, v := range cl.vals {
			observer.waitForVote(cl, v, 2)
		}

		for i := 0; i < len(cl.vals); i++ {
			victim := cl.vals[i]
			others := make([]*t5NodeProc, 0, len(cl.vals)-1)
			for j, v := range cl.vals {
				if j != i {
					others = append(others, v)
				}
			}

			stBefore, err := cl.fetchStatus(victim.URL())
			if err != nil {
				t.Fatalf("fetch status before killing %s: %v", victim.name, err)
			}
			killH := stBefore.Height

			// Abrupt forceful termination (SIGKILL / TerminateProcess).
			watches[i].killing.Store(true)
			cl.KillProc(victim)
			watches[i].stop()

			// Remaining 3 validators MUST continue committing blocks without victim.
			otherHeights := cl.waitForMinHeightAndPeers(others, killH+2, 2, 30*time.Second)
			maxOtherH := uint64(0)
			for _, h := range otherHeights {
				if h > maxOtherH {
					maxOtherH = h
				}
			}

			// Restart victim with the exact same data directory (WAL + sign-state replay).
			if _, err := os.Stat(filepath.Join(victim.dataDir, "priv_validator_state.json")); err != nil {
				t.Fatalf("expected priv_validator_state.json in %s before restart: %v", victim.dataDir, err)
			}
			cl.startProc(victim)

			// Victim MUST catch up to cluster tip, restore 3 peers, and resume signing.
			cl.waitForMinHeightAndPeers(cl.vals, maxOtherH, 3, 35*time.Second)
			watches[i] = observer.watch(t, victim)
			observer.waitForVote(cl, victim, maxOtherH)
			statusPeer := others[0]
			cl.waitForCondition(25*time.Second, fmt.Sprintf("%s resumes signing above height %d", victim.name, killH), func() (bool, string) {
				signedH, ok := cl.maxObservedSigningHeight(statusPeer.URL(), victim.valAddr)
				if !ok || signedH <= killH {
					return false, fmt.Sprintf("%s last_signed_height=%d (ok=%v want>%d)", victim.name, signedH, ok, killH)
				}
				return true, ""
			})
			t.Logf("rolling kill/restart %s OK: killed@%d -> others@%d -> caught up & resumed signing", victim.name, killH, maxOtherH)
		}

		cl.assertFullClusterHealthyAndIdentical(cl.vals, 8)
		for _, watch := range watches {
			watch.stop()
		}
		if observer.err != nil {
			t.Fatal(observer.err)
		}
		t.Logf("observer verified %d distinct signed vote slots across rolling restarts", len(observer.seen))
		cl.StopAll()
		cl.assertPersistedBlocksZeroEvidence(cl.vals)
	})

	// 2. Stop 1 validator -> remaining 3 still produce blocks -> restart -> all 4 identical.
	t.Run("2_StopOneStillProduces", func(t *testing.T) {
		cl := newT5Cluster(t, binPath, "stop-one", bftInterval)
		cl.StartAllValidators()
		heights := cl.waitForMinHeightAndPeers(cl.vals, 2, 3, 35*time.Second)

		stopped := cl.vals[3]
		survivors := cl.vals[:3]
		hAtKill := heights[stopped.name]
		cl.KillProc(stopped)

		// Remaining 3/4 quorum MUST advance by >= 3 blocks.
		survHeights := cl.waitForMinHeightAndPeers(survivors, hAtKill+3, 2, 30*time.Second)
		maxSurvH := uint64(0)
		for _, h := range survHeights {
			if h > maxSurvH {
				maxSurvH = h
			}
		}

		// compare-nodes on the 3 survivors MUST exit 0 (observe >= 6x block interval
		// since 1 of 4 proposers is down and its proposer rounds time out to round+1).
		survURLs := []string{survivors[0].URL(), survivors[1].URL(), survivors[2].URL()}
		if rep, code, raw := cl.runCompareNodesCLI(6*bftInterval, survURLs); code != node.CompareExitOK || rep == nil {
			t.Fatalf("compare-nodes on 3 survivors expected exit 0, got %d:\n%s", code, raw)
		}

		// compare-nodes on all 4 MUST exit 5 and identify the stopped validator.
		if _, code, raw := cl.runCompareNodesCLI(2*time.Second, cl.ValidatorURLs()); code != node.CompareExitUnreachableOrInvalid || !strings.Contains(raw, stopped.URL()) {
			t.Fatalf("compare-nodes on 4 (1 stopped) expected exit 5 naming %s, got %d:\n%s", stopped.URL(), code, raw)
		}

		// Restart stopped validator -> catches up and all 4 advance together.
		cl.startProc(stopped)
		cl.waitForMinHeightAndPeers(cl.vals, maxSurvH+2, 3, 35*time.Second)
		cl.assertFullClusterHealthyAndIdentical(cl.vals, maxSurvH+2)
		cl.StopAll()
		cl.assertPersistedBlocksZeroEvidence(cl.vals)
	})

	// 3. Stop 2 validators -> remaining 2 halt cleanly with NO fork -> recover & resume -> all 4 identical.
	t.Run("3_StopTwoHaltsNoForkAndResumes", func(t *testing.T) {
		cl := newT5Cluster(t, binPath, "stop-two", bftInterval)
		cl.StartAllValidators()
		cl.waitForMinHeightAndPeers(cl.vals, 2, 3, 35*time.Second)

		// Stop 2/4 validators -> below >2/3 quorum.
		cl.KillProc(cl.vals[2])
		cl.KillProc(cl.vals[3])

		survivors := cl.vals[:2]
		settled := cl.waitForSettledHeights(survivors, 1200*time.Millisecond, 10*time.Second)

		// Continuously observe for t5NoQuorumStallObserveDuration (20s):
		// ANY height change on ANY poll fails immediately; MUST exit 4 with zero fork.
		_, maxSettled := cl.assertContinuousNoQuorumStall("2/4 stopped", survivors, settled, t5NoQuorumStallObserveDuration)

		// Restart both stopped validators -> quorum MUST resume and advance >= 3 blocks.
		cl.startProc(cl.vals[2])
		cl.startProc(cl.vals[3])
		cl.waitForMinHeightAndPeers(cl.vals, maxSettled+3, 3, 40*time.Second)
		cl.assertFullClusterHealthyAndIdentical(cl.vals, maxSettled+3)
		cl.StopAll()
		cl.assertPersistedBlocksZeroEvidence(cl.vals)
	})

	// 4. 2-vs-2 network partition ({0,1} vs {2,3}) -> neither side advances, no fork -> heal -> resume -> all 4 identical.
	t.Run("4_Partition2v2AndHeal", func(t *testing.T) {
		cl := newT5Cluster(t, binPath, "partition-2v2", bftInterval)
		cl.StartAllValidators()
		cl.waitForMinHeightAndPeers(cl.vals, 2, 3, 35*time.Second)

		if fwd := cl.mesh.CrossPartitionForwardedBytes(); fwd <= 0 {
			t.Fatalf("expected cross-partition proxy traffic before cut, got %d bytes", fwd)
		}

		// Cut all 4 cross-partition TCP links; keep 1->0 and 3->2 open.
		cl.mesh.SetPartition2v2(true)

		// Verify genuine OS-level 2-vs-2 isolation: every validator sees exactly 1 peer (its partner).
		cl.waitForExactPeerCount(cl.vals, 1, 10*time.Second)

		settled := cl.waitForSettledHeights(cl.vals, 1200*time.Millisecond, 10*time.Second)

		// Continuously observe all 4 for t5NoQuorumStallObserveDuration (20s):
		// ANY height change on ANY poll fails immediately; MUST exit 4 with zero fork.
		_, maxSettled := cl.assertContinuousNoQuorumStall("2v2 partition", cl.vals, settled, t5NoQuorumStallObserveDuration)

		if blocked := cl.mesh.CrossPartitionBlockedAttempts(); blocked == 0 {
			t.Fatalf("expected proxy to block cross-partition reconnect attempts, got 0")
		}

		// Heal partition -> full mesh restores (3 peers each) and chain resumes advancing.
		cl.mesh.SetPartition2v2(false)
		cl.waitForMinHeightAndPeers(cl.vals, maxSettled+3, 3, 45*time.Second)
		cl.assertFullClusterHealthyAndIdentical(cl.vals, maxSettled+3)
		cl.StopAll()
		cl.assertPersistedBlocksZeroEvidence(cl.vals)
	})

	// 5. Real bidirectional TCP latency (45-80ms one-way = 90-160ms RTT) across all links.
	t.Run("5_NetworkLatency", func(t *testing.T) {
		cl := newT5Cluster(t, binPath, "network-latency", bftInterval)
		// Configure heterogeneous WAN-like one-way propagation delays before startup.
		cl.mesh.SetLinkDelay(1, 0, 45*time.Millisecond)
		cl.mesh.SetLinkDelay(2, 0, 60*time.Millisecond)
		cl.mesh.SetLinkDelay(2, 1, 75*time.Millisecond)
		cl.mesh.SetLinkDelay(3, 0, 80*time.Millisecond)
		cl.mesh.SetLinkDelay(3, 1, 55*time.Millisecond)
		cl.mesh.SetLinkDelay(3, 2, 65*time.Millisecond)

		cl.StartAllValidators()
		cl.waitForMinHeightAndPeers(cl.vals, 6, 3, 45*time.Second)

		if delayed := cl.mesh.TotalDelayedChunks(); delayed == 0 {
			t.Fatal("expected delayed proxy chunks > 0 under network latency")
		}

		// Verify all 4 validators (including highest-latency val-3) have observed commit signatures.
		cl.waitForCondition(15*time.Second, "all 4 validators have observed commit signatures under latency", func() (bool, string) {
			for _, v := range cl.vals {
				if h, ok := cl.maxObservedSigningHeight(cl.vals[0].URL(), v.valAddr); !ok || h == 0 {
					return false, fmt.Sprintf("%s last_signed_height=%d (ok=%v)", v.name, h, ok)
				}
			}
			return true, ""
		})

		t.Logf("latency scenario delayed %d TCP chunks across 6 inter-validator links", cl.mesh.TotalDelayedChunks())
		cl.assertFullClusterHealthyAndIdentical(cl.vals, 6)
		cl.StopAll()
		cl.assertPersistedBlocksZeroEvidence(cl.vals)
	})

	// 6. Midway new node join: fresh 5th full node joins after cluster reaches height >= 6,
	//    syncs from height 0 to tip, follows new blocks, and matches all 4 validators' state roots.
	t.Run("6_MidwayNewNodeJoin", func(t *testing.T) {
		cl := newT5Cluster(t, binPath, "midway-join", bftInterval)
		cl.StartAllValidators()
		heightsAtJoin := cl.waitForMinHeightAndPeers(cl.vals, 6, 3, 40*time.Second)

		minJoinH := ^uint64(0)
		for _, h := range heightsAtJoin {
			if h < minJoinH {
				minJoinH = h
			}
		}

		// Start brand-new 5th full node with empty dataDir pointing at the 4 validators.
		joiner := cl.StartLateFullNode("full-4")
		allFive := cl.AllNodes()

		// Joiner MUST sync all historical blocks 1..minJoinH AND follow >= 3 new blocks live.
		targetH := minJoinH + 3
		cl.waitForMinHeightAndPeers([]*t5NodeProc{joiner}, targetH, 1, 40*time.Second)
		cl.waitForMinHeightAndPeers(cl.vals, targetH, 3, 30*time.Second)
		if info, err := os.Stat(filepath.Join(joiner.dataDir, "blocks.log")); err != nil || info.Size() == 0 {
			t.Fatalf("expected late joiner to persist non-empty blocks.log in %s (err=%v)", joiner.dataDir, err)
		}

		cl.assertFullClusterHealthyAndIdentical(allFive, targetH)
		cl.StopAll()
		cl.assertPersistedBlocksZeroEvidence(allFive)
	})
}

// ============================================================================
// T5 Extended Multi-Process Fault Scenarios (A, B, C) — run via `make fault-test`
// ============================================================================

func requireExtendedFaultTests(t *testing.T) {
	t.Helper()
	if os.Getenv(t5ExtendedFaultEnvVar) != "1" {
		t.Skipf("T5 extended fault test runs only under `make fault-test` (set %s=1 to run)", t5ExtendedFaultEnvVar)
	}
}

type t5BlockCommitment struct {
	hash      string
	stateRoot string
}

func recordPreKillCommitments(cl *t5Cluster, recorded map[uint64]t5BlockCommitment) uint64 {
	cl.t.Helper()
	var maxH uint64
	for _, v := range cl.vals {
		st, err := cl.fetchStatus(v.URL())
		if err != nil {
			cl.t.Fatalf("pre-kill status %s: %v", v.name, err)
		}
		if st.Height > maxH {
			maxH = st.Height
		}
		for h := uint64(1); h <= st.Height; h++ {
			resp, err := cl.httpClient.Get(fmt.Sprintf("%s/api/block?height=%d", v.URL(), h))
			if err != nil {
				cl.t.Fatalf("pre-kill GET %s/api/block?height=%d: %v", v.URL(), h, err)
			}
			var blk node.BlockCommitmentResponse
			decErr := json.NewDecoder(resp.Body).Decode(&blk)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || decErr != nil {
				cl.t.Fatalf("pre-kill %s height %d HTTP %d err=%v", v.name, h, resp.StatusCode, decErr)
			}
			if blk.Height != h || len(blk.Hash) != 64 || len(blk.StateRoot) != 64 {
				cl.t.Fatalf("pre-kill %s height %d invalid commitment: %+v", v.name, h, blk)
			}
			cur := t5BlockCommitment{
				hash:      strings.ToLower(blk.Hash),
				stateRoot: strings.ToLower(blk.StateRoot),
			}
			if prev, exists := recorded[h]; exists {
				if prev.hash != cur.hash || prev.stateRoot != cur.stateRoot {
					cl.t.Fatalf("pre-kill divergence at height %d on %s: prev=%+v cur=%+v", h, v.name, prev, cur)
				}
			} else {
				recorded[h] = cur
			}
		}
	}
	return maxH
}

func verifyRecordedCommitmentsUnchanged(client *http.Client, urls []string, recorded map[uint64]t5BlockCommitment) error {
	if len(recorded) == 0 {
		return fmt.Errorf("no pre-kill commitments recorded")
	}
	var maxH uint64
	for h := range recorded {
		if h > maxH {
			maxH = h
		}
	}
	for h := uint64(1); h <= maxH; h++ {
		want, ok := recorded[h]
		if !ok {
			continue
		}
		for _, u := range urls {
			resp, err := client.Get(fmt.Sprintf("%s/api/block?height=%d", u, h))
			if err != nil {
				return fmt.Errorf("post-restart GET %s/api/block?height=%d: %w", u, h, err)
			}
			var blk node.BlockCommitmentResponse
			decErr := json.NewDecoder(resp.Body).Decode(&blk)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || decErr != nil {
				return fmt.Errorf("post-restart %s height %d HTTP %d err=%v", u, h, resp.StatusCode, decErr)
			}
			gotHash := strings.ToLower(blk.Hash)
			gotSR := strings.ToLower(blk.StateRoot)
			if gotHash != want.hash {
				return fmt.Errorf("post-restart hash changed at height %d on %s: got %s want %s", h, u, gotHash, want.hash)
			}
			if gotSR != want.stateRoot {
				return fmt.Errorf("post-restart state_root changed at height %d on %s: got %s want %s", h, u, gotSR, want.stateRoot)
			}
		}
	}
	return nil
}

// TestT5A_SimultaneousKillAllRestart5x forcefully kills all 4 validators
// back-to-back with zero wait between kills, restarts all 4 together, advances
// >= 3 blocks, and verifies every pre-kill recorded height's hash and state_root
// remains unchanged across all 4 nodes — repeated 5 times.
func TestT5A_SimultaneousKillAllRestart5x(t *testing.T) {
	requireExtendedFaultTests(t)
	binPath := t5BuildNodeBinary(t)
	const (
		bftInterval = 1 * time.Second
		rounds      = 5
	)

	cl := newT5Cluster(t, binPath, "simultaneous-kill-5x", bftInterval)
	cl.StartAllValidators()
	cl.waitForMinHeightAndPeers(cl.vals, 2, 3, 35*time.Second)

	recorded := make(map[uint64]t5BlockCommitment)
	var lastTarget uint64
	for round := 1; round <= rounds; round++ {
		maxRecH := recordPreKillCommitments(cl, recorded)
		if maxRecH == 0 {
			t.Fatalf("round %d: expected maxRecH > 0 before kill", round)
		}

		// Force-kill all 4 processes consecutively without waiting between kills.
		cl.KillAllValidatorsSimultaneously()

		// Restart all 4 together.
		cl.StartAllValidators()

		// Must reconnect and produce at least 3 new blocks beyond the highest pre-kill height.
		lastTarget = maxRecH + 3
		cl.waitForMinHeightAndPeers(cl.vals, lastTarget, 3, 45*time.Second)

		// Every previously recorded height MUST match its pre-kill hash & state_root on all 4 nodes.
		if err := verifyRecordedCommitmentsUnchanged(cl.httpClient, cl.ValidatorURLs(), recorded); err != nil {
			t.Fatalf("round %d post-restart immutability check failed: %v%s", round, err, cl.dumpLogsOnFailure())
		}
		t.Logf("T5A round %d/%d OK: simultaneous kill@maxH=%d -> restarted & reached >=%d, all %d recorded heights unchanged",
			round, rounds, maxRecH, lastTarget, len(recorded))
	}

	cl.assertFullClusterHealthyAndIdentical(cl.vals, lastTarget)
	cl.StopAll()
	cl.assertPersistedBlocksZeroEvidence(cl.vals)
}

// TestT5B_RandomTimingSingleValidatorKill20x forcefully kills and restarts the
// same validator 20 times at random instants across BFT phases, verifying every
// restart boots cleanly, catches up to tip, and resumes signing. The PRNG seed
// is logged and can be pinned via NOEGESIS_T5B_SEED for exact reproduction.
func TestT5B_RandomTimingSingleValidatorKill20x(t *testing.T) {
	requireExtendedFaultTests(t)
	binPath := t5BuildNodeBinary(t)
	const (
		bftInterval = 1 * time.Second
		iterations  = 20
	)

	seed := time.Now().UnixNano()
	if rawSeed := strings.TrimSpace(os.Getenv(t5RandomSeedEnvVar)); rawSeed != "" {
		parsed, err := strconv.ParseInt(rawSeed, 10, 64)
		if err != nil {
			t.Fatalf("invalid %s=%q: %v", t5RandomSeedEnvVar, rawSeed, err)
		}
		seed = parsed
	}
	t.Logf("T5B random seed=%d (reproduce with %s=%d)", seed, t5RandomSeedEnvVar, seed)
	rng := rand.New(rand.NewSource(seed))

	cl := newT5Cluster(t, binPath, "random-single-kill-20x", bftInterval)
	cl.StartAllValidators()
	cl.waitForMinHeightAndPeers(cl.vals, 2, 3, 35*time.Second)

	victim := cl.vals[2]
	others := []*t5NodeProc{cl.vals[0], cl.vals[1], cl.vals[3]}

	maxObservedVictimSigned := func() uint64 {
		var best uint64
		for _, obs := range others {
			if h, ok := cl.maxObservedSigningHeight(obs.URL(), victim.valAddr); ok && h > best {
				best = h
			}
		}
		return best
	}

	var lastTip uint64
	for iter := 1; iter <= iterations; iter++ {
		preKillWait := time.Duration(rng.Intn(850)) * time.Millisecond
		time.Sleep(preKillWait)

		// Capture pre-kill height & victim's highest observed signing height.
		var killH uint64
		for _, obs := range others {
			if st, err := cl.fetchStatus(obs.URL()); err == nil && st.Height > killH {
				killH = st.Height
			}
		}
		prevSigned := maxObservedVictimSigned()
		targetSigned := killH
		if prevSigned > targetSigned {
			targetSigned = prevSigned
		}

		// Force-kill victim at random BFT phase, hold briefly, then restart.
		cl.KillProc(victim)
		downDur := time.Duration(100+rng.Intn(350)) * time.Millisecond
		time.Sleep(downDur)

		cl.startProc(victim)

		// Victim MUST start cleanly, restore 3 peers, catch up to max survivor height,
		// and resume signing strictly above targetSigned.
		var maxOtherH uint64
		for _, obs := range others {
			if st, err := cl.fetchStatus(obs.URL()); err == nil && st.Height > maxOtherH {
				maxOtherH = st.Height
			}
		}
		if maxOtherH < killH {
			maxOtherH = killH
		}
		cl.waitForMinHeightAndPeers(cl.vals, maxOtherH, 3, 25*time.Second)
		cl.waitForCondition(20*time.Second, fmt.Sprintf("iter %d/%d %s resumes signing > %d", iter, iterations, victim.name, targetSigned), func() (bool, string) {
			if err, exited := victim.exitedErr(); exited {
				t.Fatalf("iter %d/%d: %s exited unexpectedly after restart: %v%s", iter, iterations, victim.name, err, cl.dumpLogsOnFailure())
			}
			signedH := maxObservedVictimSigned()
			if signedH <= targetSigned {
				return false, fmt.Sprintf("%s last_signed_height=%d (want > %d)", victim.name, signedH, targetSigned)
			}
			return true, ""
		})
		lastTip = maxOtherH
		t.Logf("T5B iter %02d/%d OK (preWait=%s down=%s): killed@%d -> caught up >=%d & signed >%d",
			iter, iterations, preKillWait, downDur, killH, maxOtherH, targetSigned)
	}

	cl.assertFullClusterHealthyAndIdentical(cl.vals, lastTip)
	cl.StopAll()
	cl.assertPersistedBlocksZeroEvidence(cl.vals)
}

// TestT5C_HighLatency300msSustained30s applies 300ms one-way delay (600ms RTT)
// to every inter-validator link, empirically verifies measured RTT >= 550ms on
// every proxy link, sustains operation for >= 30s while verifying continued
// block production and active signing by all 4 validators, and asserts zero fork
// and zero double-sign evidence.
func TestT5C_HighLatency300msSustained30s(t *testing.T) {
	requireExtendedFaultTests(t)
	binPath := t5BuildNodeBinary(t)
	const bftInterval = 1 * time.Second

	cl := newT5Cluster(t, binPath, "high-latency-300ms-30s", bftInterval)
	for _, key := range [][2]int{{1, 0}, {2, 0}, {2, 1}, {3, 0}, {3, 1}, {3, 2}} {
		cl.mesh.SetLinkDelay(key[0], key[1], t5HighLatencyOneWay)
	}

	// Empirically measure RTT on every single proxy link before booting validators.
	rtts := cl.mesh.MeasureAllLinkRTTs(t, t5HighLatencyMinMeasuredRTT)
	for _, key := range [][2]int{{1, 0}, {2, 0}, {2, 1}, {3, 0}, {3, 1}, {3, 2}} {
		t.Logf("T5C proxy link %d->%d measured RTT=%s (>= %s required)", key[0], key[1], rtts[key].Round(time.Millisecond), t5HighLatencyMinMeasuredRTT)
	}

	cl.StartAllValidators()
	startHeights := cl.waitForMinHeightAndPeers(cl.vals, 2, 3, 45*time.Second)

	minHeightOf := func(m map[string]uint64) uint64 {
		minH := ^uint64(0)
		for _, h := range m {
			if h < minH {
				minH = h
			}
		}
		return minH
	}
	maxObservedSigningAll := func(valAddr string) uint64 {
		var best uint64
		for _, obs := range cl.vals {
			if h, ok := cl.maxObservedSigningHeight(obs.URL(), valAddr); ok && h > best {
				best = h
			}
		}
		return best
	}

	startMinH := minHeightOf(startHeights)
	startSigned := make([]uint64, len(cl.vals))
	for i, v := range cl.vals {
		startSigned[i] = maxObservedSigningAll(v.valAddr)
	}

	sustainStart := time.Now()
	var midMinH uint64
	midCaptured := false
	for time.Since(sustainStart) < t5HighLatencySustainDuration {
		time.Sleep(1 * time.Second)
		curHeights := make(map[string]uint64, len(cl.vals))
		for _, v := range cl.vals {
			if err, exited := v.exitedErr(); exited {
				t.Fatalf("T5C: %s exited unexpectedly during 30s latency run: %v%s", v.name, err, cl.dumpLogsOnFailure())
			}
			st, err := cl.fetchStatus(v.URL())
			if err != nil {
				t.Fatalf("T5C: status %s failed at +%s: %v", v.name, time.Since(sustainStart).Round(time.Millisecond), err)
			}
			curHeights[v.name] = st.Height
		}
		if !midCaptured && time.Since(sustainStart) >= t5HighLatencySustainDuration/2 {
			midMinH = minHeightOf(curHeights)
			midCaptured = true
			t.Logf("T5C midpoint (+%s): minHeight=%d (started at %d)", time.Since(sustainStart).Round(time.Millisecond), midMinH, startMinH)
		}
	}
	elapsed := time.Since(sustainStart)
	if elapsed < t5HighLatencySustainDuration {
		t.Fatalf("T5C sustained duration=%s < required %s", elapsed, t5HighLatencySustainDuration)
	}

	finalHeights := make(map[string]uint64, len(cl.vals))
	for _, v := range cl.vals {
		st, err := cl.fetchStatus(v.URL())
		if err != nil {
			t.Fatalf("T5C final status %s: %v", v.name, err)
		}
		finalHeights[v.name] = st.Height
	}
	finalMinH := minHeightOf(finalHeights)
	if !midCaptured || midMinH <= startMinH {
		t.Fatalf("T5C chain did not advance during first half of 30s latency window: start=%d mid=%d", startMinH, midMinH)
	}
	if finalMinH <= midMinH || finalMinH < startMinH+6 {
		t.Fatalf("T5C chain did not sustain block production across 30s latency window: start=%d mid=%d final=%d (want >= start+6)",
			startMinH, midMinH, finalMinH)
	}

	// Verify all 4 validators actively continued signing during the 30s latency window.
	cl.waitForCondition(10*time.Second, "all 4 validators advanced last_signed_height during 30s latency window", func() (bool, string) {
		for i, v := range cl.vals {
			curSigned := maxObservedSigningAll(v.valAddr)
			if curSigned <= startSigned[i] {
				return false, fmt.Sprintf("%s signed=%d (want > start=%d)", v.name, curSigned, startSigned[i])
			}
		}
		return true, ""
	})

	if delayed := cl.mesh.TotalDelayedChunks(); delayed == 0 {
		t.Fatal("T5C expected delayed proxy chunks > 0")
	}
	t.Logf("T5C sustained %s under 300ms one-way delay: height %d -> %d -> %d, delayed_chunks=%d, all 4 validators signing",
		elapsed.Round(time.Millisecond), startMinH, midMinH, finalMinH, cl.mesh.TotalDelayedChunks())

	cl.assertFullClusterHealthyAndIdentical(cl.vals, finalMinH)
	cl.StopAll()
	cl.assertPersistedBlocksZeroEvidence(cl.vals)
}
