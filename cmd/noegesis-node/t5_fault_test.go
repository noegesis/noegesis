package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	upstreamConn, err := dialer.DialContext(ctx, "tcp", p.target)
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

func (m *t5ProxyMesh) Close() {
	for _, lp := range m.links {
		lp.Close()
	}
}

// ============================================================================
// Multi-Process Cluster Harness
// ============================================================================

type t5NodeProc struct {
	name       string
	httpAddr   string
	p2pAddr    string
	dataDir    string
	keyFile    string // empty for non-validator full node
	peers      []string
	logPath    string
	valAddr    string
	cmd        *exec.Cmd
	logFile    *os.File
	exitDone   chan struct{}
	exitErr    error
	bftEnabled bool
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

	httpAddrs := make([]string, nVals)
	p2pAddrs := make([]string, nVals)
	keyFiles := make([]string, nVals)
	valAddrs := make([]string, nVals)
	dataDirs := make([]string, nVals)
	committee := make([]node.ValidatorPubEntry, nVals)

	for i := 0; i < nVals; i++ {
		httpAddrs[i] = reserveFreeTCPAddr(t)
		p2pAddrs[i] = reserveFreeTCPAddr(t)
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
		c.vals[i] = &t5NodeProc{
			name:       fmt.Sprintf("val-%d", i),
			httpAddr:   httpAddrs[i],
			p2pAddr:    p2pAddrs[i],
			dataDir:    dataDirs[i],
			keyFile:    keyFiles[i],
			peers:      mesh.PeersFor(i),
			logPath:    filepath.Join(rootDir, fmt.Sprintf("val-%d.log", i)),
			valAddr:    valAddrs[i],
			bftEnabled: true,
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
	np := &t5NodeProc{
		name:       name,
		httpAddr:   reserveFreeTCPAddr(c.t),
		p2pAddr:    reserveFreeTCPAddr(c.t),
		dataDir:    dataDir,
		peers:      peers,
		logPath:    filepath.Join(c.rootDir, name+".log"),
		bftEnabled: false,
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
		if refGenesis == "" {
			refGenesis = st.GenesisHash
		} else if st.GenesisHash != refGenesis {
			c.t.Fatalf("node %s genesis_hash=%s != %s", np.name, st.GenesisHash, refGenesis)
		}

		logBytes, err := os.ReadFile(np.logPath)
		if err == nil {
			logText := string(logBytes)
			for _, bad := range []string{"fatal consensus stop", "panic:", "SIGSEGV"} {
				if strings.Contains(logText, bad) {
					c.t.Fatalf("node %s log contains forbidden fatal token %q:%s", np.name, bad, c.dumpLogsOnFailure())
				}
			}
		}
	}

	tipSR := ""
	if len(rep.CommonHeightValues) > 0 && len(rep.CommonHeightValues[0].StateRoot) >= 16 {
		tipSR = rep.CommonHeightValues[0].StateRoot[:16]
	}
	c.t.Logf("verified %d nodes identical across heights 1..%d (common state_root=%s)",
		len(nodes), commonH, tipSR)
	return commonH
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

func TestT5_MultiProcessFaultScenarios(t *testing.T) {
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "noegesis-node")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build noegesis-node: %v\n%s", err, string(out))
	}

	const bftInterval = 1 * time.Second

	// 1. Rolling SIGKILL and restart of each validator one by one (0 -> 1 -> 2 -> 3).
	t.Run("1_RollingKillAndRestart", func(t *testing.T) {
		cl := newT5Cluster(t, binPath, "rolling-kill", bftInterval)
		cl.StartAllValidators()
		cl.waitForMinHeightAndPeers(cl.vals, 2, 3, 35*time.Second)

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
			cl.KillProc(victim)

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
			observer := others[0]
			cl.waitForCondition(25*time.Second, fmt.Sprintf("%s resumes signing above height %d", victim.name, killH), func() (bool, string) {
				signedH, ok := cl.maxObservedSigningHeight(observer.URL(), victim.valAddr)
				if !ok || signedH <= killH {
					return false, fmt.Sprintf("%s last_signed_height=%d (ok=%v want>%d)", victim.name, signedH, ok, killH)
				}
				return true, ""
			})
			t.Logf("rolling kill/restart %s OK: killed@%d -> others@%d -> caught up & resumed signing", victim.name, killH, maxOtherH)
		}

		cl.assertFullClusterHealthyAndIdentical(cl.vals, 8)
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
		survURLs := []string{survivors[0].URL(), survivors[1].URL()}

		// Observe for 3.5s: MUST report stalled (exit 4) with ZERO divergence (no fork).
		rep, code, raw := cl.runCompareNodesCLI(3500*time.Millisecond, survURLs)
		if code != node.CompareExitStallOrLag || rep == nil {
			t.Fatalf("2/4 survivors expected exit 4 (stalled), got %d:\n%s", code, raw)
		}
		if rep.Diverged {
			t.Fatalf("2/4 halt caused a FORK:\n%s", raw)
		}
		if !rep.Stalled {
			t.Fatalf("expected rep.Stalled=true with 2/4 halted:\n%s", raw)
		}
		for _, s := range survivors {
			st, err := cl.fetchStatus(s.URL())
			if err != nil {
				t.Fatalf("status %s after stall: %v", s.name, err)
			}
			if st.Height != settled[s.name] {
				t.Fatalf("2/4 survivor %s advanced during no-quorum window (%d -> %d)", s.name, settled[s.name], st.Height)
			}
		}

		minSettled := settled[survivors[0].name]
		maxSettled := settled[survivors[0].name]
		if settled[survivors[1].name] < minSettled {
			minSettled = settled[survivors[1].name]
		}
		if settled[survivors[1].name] > maxSettled {
			maxSettled = settled[survivors[1].name]
		}
		if err := verifyAllBlockStateRootsMatch(cl.httpClient, survURLs, minSettled); err != nil {
			t.Fatalf("2/4 halt full-history consistency check failed (fork detected): %v", err)
		}

		// Restart both stopped validators -> quorum MUST resume and advance >= 3 blocks.
		cl.startProc(cl.vals[2])
		cl.startProc(cl.vals[3])
		cl.waitForMinHeightAndPeers(cl.vals, maxSettled+3, 3, 40*time.Second)
		cl.assertFullClusterHealthyAndIdentical(cl.vals, maxSettled+3)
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

		// Observe all 4 during partition: MUST stall (exit 4) with ZERO fork across halves.
		rep, code, raw := cl.runCompareNodesCLI(3500*time.Millisecond, cl.ValidatorURLs())
		if code != node.CompareExitStallOrLag || rep == nil {
			t.Fatalf("2v2 partition expected exit 4 (stalled), got %d:\n%s", code, raw)
		}
		if rep.Diverged {
			t.Fatalf("2v2 partition caused a FORK:\n%s", raw)
		}
		if !rep.Stalled {
			t.Fatalf("expected rep.Stalled=true during 2v2 partition:\n%s", raw)
		}
		for _, v := range cl.vals {
			st, err := cl.fetchStatus(v.URL())
			if err != nil {
				t.Fatalf("status %s during partition: %v", v.name, err)
			}
			if st.Height != settled[v.name] {
				t.Fatalf("validator %s advanced during 2v2 partition (%d -> %d)", v.name, settled[v.name], st.Height)
			}
		}
		if blocked := cl.mesh.CrossPartitionBlockedAttempts(); blocked == 0 {
			t.Fatalf("expected proxy to block cross-partition reconnect attempts, got 0")
		}

		minSettled := ^uint64(0)
		maxSettled := uint64(0)
		for _, h := range settled {
			if h < minSettled {
				minSettled = h
			}
			if h > maxSettled {
				maxSettled = h
			}
		}
		if err := verifyAllBlockStateRootsMatch(cl.httpClient, cl.ValidatorURLs(), minSettled); err != nil {
			t.Fatalf("2v2 partition full-history consistency check failed across halves: %v", err)
		}

		// Heal partition -> full mesh restores (3 peers each) and chain resumes advancing.
		cl.mesh.SetPartition2v2(false)
		cl.waitForMinHeightAndPeers(cl.vals, maxSettled+3, 3, 45*time.Second)
		cl.assertFullClusterHealthyAndIdentical(cl.vals, maxSettled+3)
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
	})
}
