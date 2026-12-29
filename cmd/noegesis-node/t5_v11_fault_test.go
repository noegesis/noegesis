package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/protocol"
)

// Reuse only the TCP proxies, process cleanup and HTTP checks from T5.
// Every child runs the current operator CLI, without legacyfixture.
type faultNetV11 struct {
	*t5Cluster
	observer *t5VoteObserver
}

func buildFaultNodeV11(t *testing.T, extra ...string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "noegesis-node")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	args := append([]string{"build", "-o", bin}, extra...)
	if out, err := exec.Command("go", append(args, ".")...).CombinedOutput(); err != nil {
		t.Fatalf("build node: %v %s", err, out)
	}
	return bin
}

func newFaultNetV11(t *testing.T, bin string) *faultNetV11 {
	t.Helper()
	root := t.TempDir()
	// No external feeds or public seeds. Exercise the techtest policy with
	// a short proposal interval, entirely within the first commit window.
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	t.Cleanup(feed.Close)
	c := &faultNetV11{t5Cluster: &t5Cluster{
		t: t, rootDir: root, binPath: bin,
		genesisFile:  filepath.Join(root, "genesis.json"),
		realityFeeds: "wikipedia=" + feed.URL + "/wiki,github=" + feed.URL + "/git",
		httpClient:   &http.Client{Timeout: 3 * time.Second},
	}}
	command := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command(bin, args...)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v %s", args[0], err, stderr.String())
		}
		return out
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	common := []string{"-network", "techtest",
		"-anchor", "btc:880000:" + strings.Repeat("a", 64) + " | isolated fault rehearsal",
		"-unix", strconv.FormatInt(time.Now().Unix()-60, 10)}
	genesis := append([]string{"genesis"}, common...)
	ports := reserveTCPPorts(t, 8)
	var targets []string
	for i := range 4 {
		name := fmt.Sprintf("val-%d", i)
		key, err := ncrypto.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		p := &t5NodeProc{name: name, httpAddr: ports.Addr(2 * i), p2pAddr: ports.Addr(2*i + 1),
			keyFile: filepath.Join(root, name+".key"), valAddr: key.Address.String(),
			dataDir:      filepath.Join(root, name),
			logPath:      filepath.Join(root, name+".log"),
			releasePorts: func() { ports.ReleaseRange(2*i, 2*i+2) }}
		seed := key.Seed()
		write(p.keyFile, []byte(fmt.Sprintf("%x", seed[:])))
		tx := filepath.Join(root, name+".gentx")
		write(tx, command(append([]string{"gentx", "-validator-key", p.keyFile, "-power", "20000000000"}, common...)...))
		genesis = append(genesis, "-gentx", tx)
		c.vals = append(c.vals, p)
		targets = append(targets, p.p2pAddr)
	}
	raw := command(genesis...)
	write(c.genesisFile, raw)
	block, _, err := node.LoadNetworkGenesisV11(raw, protocol.TechTestnetID)
	if err != nil {
		t.Fatal(err)
	}
	c.observer = &t5VoteObserver{genesis: block.Header.Hash(),
		committee: block.State.Committee.Validators,
		seen:      make(map[t5VoteSlot]ncrypto.Hash), latest: make(map[string]uint64)}
	c.mesh, err = newT5ProxyMesh(targets)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.StopAll(); c.mesh.Close(); c.httpClient.CloseIdleConnections() })
	for i, p := range c.vals {
		p.peers = c.mesh.PeersFor(i)
		command(c.localArgs("init-validator-state", p)...)
	}
	return c
}

func (c *faultNetV11) localArgs(op string, p *t5NodeProc) []string {
	return []string{op, "-network", "techtest", "-genesis-file", c.genesisFile, "-genesis-hash", c.observer.genesis.Hex(), "-data-dir", p.dataDir}
}

func (c *faultNetV11) start(nodes ...*t5NodeProc) {
	c.t.Helper()
	for _, p := range nodes {
		if p.cmd != nil {
			c.t.Fatalf("already running %s", p.name)
		}
		args := append(c.localArgs("run", p), "-http-addr", p.httpAddr, "-p2p-addr", p.p2pAddr)
		if p.keyFile != "" {
			args = append(args, "-validator-key", p.keyFile, "-reality-feeds", c.realityFeeds, "-block-interval", "1s")
		}
		for _, addr := range p.peers {
			args = append(args, "-peer", addr)
		}
		log, err := os.OpenFile(p.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			c.t.Fatal(err)
		}
		cmd := exec.Command(c.binPath, args...)
		cmd.Stdout, cmd.Stderr = log, log
		if p.releasePorts != nil {
			p.releasePorts()
			p.releasePorts = nil
		}
		if err := cmd.Start(); err != nil {
			log.Close()
			c.t.Fatal(err)
		}
		done := make(chan struct{})
		p.cmd, p.logFile, p.exitDone, p.exitErr = cmd, log, done, nil
		go func() { p.exitErr = cmd.Wait(); close(done) }()
	}
}

func (c *faultNetV11) status(p *t5NodeProc) *node.StatusResponse {
	c.t.Helper()
	s, err := c.fetchStatus(p.URL())
	if err != nil || !s.ChainVerified || s.NetworkID != protocol.TechTestnetID || s.GenesisHash != c.observer.genesis.Hex() || s.ProtocolVersion != 11 || s.ValidatorCount != 4 {
		c.t.Fatalf("%s invalid status %+v err=%v%s", p.name, s, err, c.dumpLogsOnFailure())
	}
	return s
}

// Compare the entire common prefix, not just the newest tip. Return the
// highest sampled height so recovery must advance beyond all observed tips.
func (c *faultNetV11) check(label string, nodes []*t5NodeProc, minHeight uint64, peers int) uint64 {
	c.t.Helper()
	// The techtest round-zero timers are 35+15+15 seconds. Rejoining
	// nodes may also need a second round (5s increase per step).
	start := time.Now()
	nextReport := 15 * time.Second
	c.waitForCondition(3*time.Minute, label, func() (bool, string) {
		ready := true
		var detail strings.Builder
		for _, p := range nodes {
			if err, exited := p.exitedErr(); exited {
				c.t.Fatalf("%s exited during %s: %v%s", p.name, label, err, c.dumpLogsOnFailure())
			}
			s, err := c.fetchStatus(p.URL())
			if err != nil {
				ready = false
				fmt.Fprintf(&detail, " %s: %v", p.name, err)
				continue
			}
			ready = ready && s.Height >= minHeight && s.PeerCount >= peers
			fmt.Fprintf(&detail, " %s h=%d peers=%d", p.name, s.Height, s.PeerCount)
			if s.CurrentRound != nil && s.CurrentStep != nil {
				fmt.Fprintf(&detail, " round=%d step=%d", *s.CurrentRound, *s.CurrentStep)
			}
		}
		if time.Since(start) >= nextReport {
			c.t.Logf("%s after %s:%s", label, time.Since(start).Round(time.Second), detail.String())
			nextReport += 15 * time.Second
		}
		return ready, detail.String()
	})
	low, high := ^uint64(0), uint64(0)
	var urls []string
	for _, p := range nodes {
		s := c.status(p)
		low, high = min(low, s.Height), max(high, s.Height)
		urls = append(urls, p.URL())
	}
	if err := verifyAllBlockStateRootsMatch(c.httpClient, urls, low); err != nil {
		c.t.Fatal(label, err)
	}
	c.t.Logf("%s: %d nodes, identical genesis, hashes and roots 1..%d (max %d)", label, len(nodes), low, high)
	return high
}

func (c *faultNetV11) stall(label string, nodes []*t5NodeProc, before uint64) uint64 {
	c.t.Helper()
	c.waitForExactPeerCount(nodes, 1, 15*time.Second)
	settled := c.waitForSettledHeights(nodes, time.Second, 10*time.Second)
	// Allow one commit already in flight at the cut, never a second.
	for name, h := range settled {
		if h > before+1 {
			c.t.Fatalf("%s: %s advanced from %d to %d without quorum", label, name, before, h)
		}
	}
	// Span the default proposal, prevote and precommit timeouts. Keep
	// checking the topology too, so a direct connection cannot mask a cut.
	until := time.Now().Add(70 * time.Second)
	for time.Now().Before(until) {
		for _, p := range nodes {
			s := c.status(p)
			if s.PeerCount != 1 || s.Height != settled[p.name] {
				c.t.Fatalf("%s: %s height=%d peers=%d settled=%v", label, p.name, s.Height, s.PeerCount, settled)
			}
		}
		time.Sleep(t5StallPollInterval)
	}
	return c.check(label, nodes, 1, 1)
}

func TestT5_WireV11ProcessFaults(t *testing.T) {
	requireExtendedFaultTests(t)
	c := newFaultNetV11(t, buildFaultNodeV11(t))
	v := c.vals
	c.start(v...)
	h := c.check("initial", v, 2, 3)
	watches := make([]*t5VoteWatch, len(v))
	for i, p := range v {
		watches[i] = c.watch(p)
	}
	for _, p := range v {
		c.observer.waitForVote(c.t5Cluster, p, h)
	}
	for i, p := range v {
		if err, exited := p.exitedErr(); exited {
			t.Fatalf("%s exited before kill: %v", p.name, err)
		}
		watches[i].killing.Store(true)
		c.KillProc(p)
		watches[i].stop()
		live := append(append([]*t5NodeProc{}, v[:i]...), v[i+1:]...)
		// Sample after exit. Two further blocks exclude an in-flight commit.
		for _, other := range live {
			h = max(h, c.status(other).Height)
		}
		h = c.check("without "+p.name, live, h+2, 3)
		c.start(p)
		c.waitForMinHeightAndPeers([]*t5NodeProc{p}, h, 3, 75*time.Second)
		watches[i] = c.watch(p)
		after := max(h, c.status(p).Height)
		h = c.check("restarted "+p.name, v, after+1, 4)
		c.observer.waitForVote(c.t5Cluster, p, after)
	}
	for _, w := range watches {
		w.stop()
	}
	c.waitForExactPeerCount(v, 3, 10*time.Second)
	for _, p := range v {
		h = max(h, c.status(p).Height)
	}
	c.KillProc(v[2])
	c.KillProc(v[3])
	h = c.stall("two stopped", v[:2], h)
	c.start(v[2:]...)
	h = c.check("quorum restored", v, h+2, 3)

	for _, p := range v {
		h = max(h, c.status(p).Height)
	}
	blockedBefore := c.mesh.CrossPartitionBlockedAttempts()
	c.mesh.SetPartition2v2(true)
	c.waitForExactPeerCount(v, 1, 15*time.Second)
	bytesBefore := c.mesh.CrossPartitionForwardedBytes()
	h = c.stall("2+2", v, h)
	if c.mesh.CrossPartitionForwardedBytes() != bytesBefore || c.mesh.CrossPartitionBlockedAttempts() <= blockedBefore {
		t.Fatal("partition leaked traffic or observed no blocked reconnect")
	}
	c.mesh.SetPartition2v2(false)
	h = c.check("healed", v, h+2, 3)

	for _, link := range c.mesh.links {
		link.SetOneWayDelay(t5HighLatencyOneWay)
	}
	for _, p := range v {
		h = max(h, c.status(p).Height)
	}
	start := time.Now()
	h = c.check("delayed", v, h+3, 3)
	for time.Since(start) < t5HighLatencySustainDuration {
		c.waitForMinHeightAndPeers(v, h+1, 3, 30*time.Second)
		h++
	}
	h = c.check("sustained delay", v, h, 3)
	for pair, link := range c.mesh.links {
		if link.DelayedChunks() == 0 {
			t.Fatalf("link %v bypassed delay", pair)
		}
		link.SetOneWayDelay(0)
	}
	ports := reserveTCPPorts(t, 2)
	late := &t5NodeProc{name: "late", httpAddr: ports.Addr(0), p2pAddr: ports.Addr(1),
		dataDir: filepath.Join(c.rootDir, "late"),
		logPath: filepath.Join(c.rootDir, "late.log"), peers: []string{v[0].p2pAddr},
		releasePorts: ports.Release}
	c.extraNodes = append(c.extraNodes, late)
	c.start(late)
	c.check("fresh follower", c.AllNodes(), h+2, 1)
}
