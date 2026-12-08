package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/storage"
)

type peerConn struct {
	conn         net.Conn
	wmu          sync.Mutex
	helloSeen    bool
	remoteID     string
	remoteNetID  string
	remoteProto  uint32
	remoteMin    uint32
	remoteClient string
	remoteListen string
}

// UpgradeStatus summarizes decentralized upgrade signals observed from connected
// P2P peers. Nodes NEVER silently auto-execute remote binaries; instead, once a
// threshold of peers (>=30%) advertise a higher ProtocolVersion or require a
// higher MinPeerVersion, operators receive a clear advisory to verify
// SHA256SUMS + post-quantum release signatures and upgrade voluntarily.
type UpgradeStatus struct {
	NetworkID           string `json:"network_id"`
	LocalProtocol       uint32 `json:"local_protocol_version"`
	LocalClient         string `json:"local_client_version"`
	ConnectedPeers      int    `json:"connected_peers"`
	HigherVersionPeers  int    `json:"higher_version_peers"`
	HighestPeerProtocol uint32 `json:"highest_peer_protocol"`
	HighestPeerClient   string `json:"highest_peer_client,omitempty"`
	UpgradeRecommended  bool   `json:"upgrade_recommended"`
	UpgradeRequired     bool   `json:"upgrade_required"`
	Notice              string `json:"notice,omitempty"`
}

func (pc *peerConn) send(msgType byte, payload any) error {
	pc.wmu.Lock()
	defer pc.wmu.Unlock()
	return writeFrame(pc.conn, msgType, payload)
}

// PeerNode wraps a local ledger.Chain with a zero-dependency TCP gossip and
// block/brain synchronization server.
type PeerNode struct {
	ID              string
	NetworkID       string
	ProtocolVersion uint32
	MinPeerVersion  uint32
	ClientVersion   string
	AdvertiseAddr   string // Optional public/service host:port advertised in HelloMsg for PEX behind 0.0.0.0/NAT
	Chain           *ledger.Chain
	chainMu         *sync.RWMutex
	ln              net.Listener
	peersMu                sync.RWMutex
	peers                  map[*peerConn]struct{}
	knownAddrs             map[string]struct{}
	persistentPeers        map[string]struct{}
	incompatiblePeers      map[string]struct{}
	dialingAddrs           map[string]bool
	reconnectStarted       bool
	rejectedPeers          int
	lastAlertProto  uint32
	seenMu          sync.Mutex
	seen            map[ncrypto.Hash]bool
	seenTxMu        sync.Mutex
	seenTx          map[ncrypto.Hash]bool
	rejected        int
	examMu                 sync.RWMutex
	examBundles            map[uint64]*miner.RealityBundle
	examCandidates         map[ncrypto.Hash]*miner.RealityBundle // Verified candidate bundles keyed by ExamRoot for H_exam+1 BFT convergence
	rejectedExams          int
	bftMu                  sync.Mutex
	bft                    bftState
	OnBlockApplied         func(*ledger.Block)                                                                      // Optional hook invoked after a remote block is verified & applied
	OnTxDropped            func([]ledger.TxRejection)                                                               // Optional hook invoked when mempool txs are rejected or dropped
	OnExamBundle           func(*miner.RealityBundle)                                                               // Optional hook invoked after a verified Layer 1 RealityBundle arrives
	BuildExamPayload       func(epoch uint64, hCommitTs int64, futureBlockHash ncrypto.Hash) (*ledger.BlockExamPayload, error) // Off-consensus proposer-only callback invoked strictly before proposing H_exam+1
	OnUpgradeSignal        func(UpgradeStatus)                                                                      // Optional hook invoked when peers signal a newer protocol version
	closed          chan struct{}
	wg              sync.WaitGroup
}

// NewPeerNode initializes a P2P node around an existing ledger.Chain.
func NewPeerNode(id string, chain *ledger.Chain) *PeerNode {
	return NewPeerNodeWithLock(id, chain, &sync.RWMutex{})
}

// NewPeerNodeWithLock initializes a P2P node sharing an external RWMutex with
// a host node (e.g. DevnetNode) so all concurrent Chain accesses are race-free.
func NewPeerNodeWithLock(id string, chain *ledger.Chain, mu *sync.RWMutex) *PeerNode {
	if mu == nil {
		mu = &sync.RWMutex{}
	}
	seen := make(map[ncrypto.Hash]bool, len(chain.Blocks))
	for _, b := range chain.Blocks {
		seen[b.Hash()] = true
	}
	return &PeerNode{
		ID:              id,
		NetworkID:       DefaultNetworkID,
		ProtocolVersion: CurrentProtocolVersion,
		MinPeerVersion:  DefaultMinPeerVersion,
		ClientVersion:   CurrentClientVersion,
		Chain:           chain,
		chainMu:         mu,
		peers:             make(map[*peerConn]struct{}),
		knownAddrs:        make(map[string]struct{}),
		persistentPeers:   make(map[string]struct{}),
		incompatiblePeers: make(map[string]struct{}),
		dialingAddrs:      make(map[string]bool),
		seen:            seen,
		seenTx:          make(map[ncrypto.Hash]bool),
		examBundles:     make(map[uint64]*miner.RealityBundle),
		examCandidates:  make(map[ncrypto.Hash]*miner.RealityBundle),
		bft:             newBFTState(),
		closed:          make(chan struct{}),
	}
}

// KnownPeers returns a sorted snapshot of validated peer addresses learned via
// static config, DNS seeds, or decentralized Peer Exchange (PEX).
func (p *PeerNode) KnownPeers() []string {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	out := make([]string, 0, len(p.knownAddrs))
	for a := range p.knownAddrs {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// RequestPeers broadcasts a MsgGetPeers PEX query to all currently connected peers.
func (p *PeerNode) RequestPeers() {
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		targets = append(targets, pc)
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.send(MsgGetPeers, GetPeersMsg{MaxCount: MaxPEXShare})
	}
}

// SetProtocolIdentity overrides the network isolation ID and protocol/client
// version advertised in P2P Hello handshakes.
func (p *PeerNode) SetProtocolIdentity(networkID string, protoVer, minPeerVer uint32, clientVer string) {
	p.peersMu.Lock()
	defer p.peersMu.Unlock()
	if networkID != "" {
		p.NetworkID = networkID
	}
	if protoVer > 0 {
		p.ProtocolVersion = protoVer
	}
	if minPeerVer > 0 {
		p.MinPeerVersion = minPeerVer
	}
	if clientVer != "" {
		p.ClientVersion = clientVer
	}
}

// RejectedPeers returns the count of peers disconnected for incompatible
// NetworkID, GenesisHash, or protocol version requirements.
func (p *PeerNode) RejectedPeers() int {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return p.rejectedPeers
}

// UpgradeStatus inspects all handshaked peers and computes whether decentralized
// peer version signals recommend or require a node software upgrade.
func (p *PeerNode) UpgradeStatus() UpgradeStatus {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return p.computeUpgradeStatusLocked()
}

func (p *PeerNode) computeUpgradeStatusLocked() UpgradeStatus {
	st := UpgradeStatus{
		NetworkID:     p.NetworkID,
		LocalProtocol: p.ProtocolVersion,
		LocalClient:   p.ClientVersion,
	}
	for pc := range p.peers {
		if !pc.helloSeen {
			continue
		}
		st.ConnectedPeers++
		if pc.remoteProto > st.HighestPeerProtocol {
			st.HighestPeerProtocol = pc.remoteProto
			st.HighestPeerClient = pc.remoteClient
		}
		if pc.remoteProto > p.ProtocolVersion {
			st.HigherVersionPeers++
		}
		if pc.remoteMin > p.ProtocolVersion {
			st.UpgradeRequired = true
		}
	}
	if st.ConnectedPeers > 0 && st.HigherVersionPeers > 0 && st.HigherVersionPeers*100 >= st.ConnectedPeers*30 {
		st.UpgradeRecommended = true
	}
	switch {
	case st.UpgradeRequired:
		st.Notice = fmt.Sprintf(
			"UPGRADE ADVISORY (non-security peer signal, Sybil-spoofable): peer(s) require protocol >= v%d (%s); local is v%d (%s). Do NOT trust peer count alone—verify official releases with `noegesis-node check-update -manifest <url> -trusted-signer <pinned_noe1_addr> -verify-file <binary>`.",
			st.HighestPeerProtocol, st.HighestPeerClient, st.LocalProtocol, st.LocalClient,
		)
	case st.UpgradeRecommended:
		st.Notice = fmt.Sprintf(
			"UPGRADE ADVISORY (non-security peer signal, Sybil-spoofable): %d/%d peers advertise protocol v%d (%s); local is v%d (%s). Verify official releases with `noegesis-node check-update -manifest <url> -trusted-signer <pinned_noe1_addr> -verify-file <binary>`.",
			st.HigherVersionPeers, st.ConnectedPeers, st.HighestPeerProtocol, st.HighestPeerClient, st.LocalProtocol, st.LocalClient,
		)
	}
	return st
}

// Start binds a TCP listener on listenAddr (e.g. "127.0.0.1:0") and accepts peers.
func (p *PeerNode) Start(listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("p2p: listen %s: %w", listenAddr, err)
	}
	p.ln = ln
	p.wg.Add(1)
	go p.acceptLoop()
	return nil
}

// Addr returns the bound TCP address (host:port).
func (p *PeerNode) Addr() string {
	if p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// advertiseAddr returns the dialable address advertised to remote peers for PEX.
func (p *PeerNode) advertiseAddr() string {
	if p.AdvertiseAddr != "" {
		return p.AdvertiseAddr
	}
	return p.Addr()
}

// Height returns the node's current chain height safely under read lock.
func (p *PeerNode) Height() uint64 {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	return p.Chain.Height()
}

// RejectedBlocks returns the count of invalid/Byzantine blocks rejected over P2P.
func (p *PeerNode) RejectedBlocks() int {
	p.chainMu.RLock()
	defer p.chainMu.RUnlock()
	return p.rejected
}

// PeerCount returns the number of active TCP peer connections.
func (p *PeerNode) PeerCount() int {
	p.peersMu.RLock()
	defer p.peersMu.RUnlock()
	return len(p.peers)
}

// MarkSeen records a locally produced block hash so gossip echoes are ignored.
func (p *PeerNode) MarkSeen(h ncrypto.Hash) {
	p.markSeen(h)
}

// BroadcastTx gossips a signed Fast/Slow Layer transaction across all connected
// peers (excluding exclude) so whichever rotating BFT validator proposes the next
// block includes it in consensus.
func (p *PeerNode) BroadcastTx(tx *ledger.Tx, exclude *peerConn) {
	if tx == nil {
		return
	}
	wt, err := toWireTx(tx)
	if err != nil {
		return
	}
	txID := tx.ID()
	p.seenTxMu.Lock()
	p.seenTx[txID] = true
	p.seenTxMu.Unlock()

	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.send(MsgTx, TxMsg{Tx: wt})
	}
}

// PutExamBundle verifies and caches a canonical Layer 1 RealityBundle for P2P
// serving and gossip. Returns (true, nil) if newly stored, (false, nil) if an
// identical ExamRoot is already cached, or an error on verification/equivocation failure.
func (p *PeerNode) PutExamBundle(b *miner.RealityBundle) (bool, error) {
	if err := miner.VerifyRealityBundleIntegrity(b); err != nil {
		p.examMu.Lock()
		p.rejectedExams++
		p.examMu.Unlock()
		return false, err
	}
	p.examMu.Lock()
	defer p.examMu.Unlock()
	if p.examCandidates == nil {
		p.examCandidates = make(map[ncrypto.Hash]*miner.RealityBundle)
	}
	p.examCandidates[b.ExamRoot] = b
	if existing, ok := p.examBundles[b.Epoch]; ok {
		if existing.ExamRoot == b.ExamRoot && existing.FutureBlockHash == b.FutureBlockHash {
			return false, nil
		}
		if existing.FutureBlockHash == b.FutureBlockHash {
			// Refuse silent overwrite of the primary cached bundle for the same (epoch, futureBH);
			// the verified bundle remains available in examCandidates strictly for H_exam+1 BFT consensus adoption.
			p.rejectedExams++
			return false, miner.ErrRealityBundleMismatch
		}
	}
	p.examBundles[b.Epoch] = b
	return true, nil
}

// GetExamBundleByRoot returns a verified Layer 1 RealityBundle matching
// (epoch, expectedFutureBH, expectedExamRoot) from either the primary or
// pre-finality candidate cache.
func (p *PeerNode) GetExamBundleByRoot(epoch uint64, expectedFutureBH, expectedExamRoot ncrypto.Hash) (*miner.RealityBundle, bool) {
	if expectedExamRoot.IsZero() {
		return nil, false
	}
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	if b, ok := p.examBundles[epoch]; ok && b != nil && b.ExamRoot == expectedExamRoot {
		if expectedFutureBH.IsZero() || b.FutureBlockHash == expectedFutureBH {
			return b, true
		}
	}
	if b, ok := p.examCandidates[expectedExamRoot]; ok && b != nil && b.Epoch == epoch {
		if expectedFutureBH.IsZero() || b.FutureBlockHash == expectedFutureBH {
			return b, true
		}
	}
	return nil, false
}

// LockCanonicalExamBundle promotes a cryptographically verified RealityBundle
// to the canonical primary cache for its epoch once H_exam+1 finalizes with QC.
func (p *PeerNode) LockCanonicalExamBundle(b *miner.RealityBundle) {
	if b == nil || miner.VerifyRealityBundleIntegrity(b) != nil {
		return
	}
	p.examMu.Lock()
	if p.examCandidates == nil {
		p.examCandidates = make(map[ncrypto.Hash]*miner.RealityBundle)
	}
	p.examCandidates[b.ExamRoot] = b
	p.examBundles[b.Epoch] = b
	p.examMu.Unlock()
}

// FetchExamBundleByRootFromPeers queries known dialable peers for a verified
// RealityBundle matching (epoch, expectedFutureBH, expectedExamRoot).
func (p *PeerNode) FetchExamBundleByRootFromPeers(epoch uint64, expectedFutureBH, expectedExamRoot ncrypto.Hash) (*miner.RealityBundle, bool) {
	if b, ok := p.GetExamBundleByRoot(epoch, expectedFutureBH, expectedExamRoot); ok {
		return b, true
	}
	selfAddr := p.advertiseAddr()
	p.peersMu.RLock()
	seenAddr := make(map[string]bool)
	var addrs []string
	for pc := range p.peers {
		if pc.remoteListen != "" && pc.remoteListen != selfAddr && !seenAddr[pc.remoteListen] {
			seenAddr[pc.remoteListen] = true
			addrs = append(addrs, pc.remoteListen)
		}
	}
	for a := range p.knownAddrs {
		if a != "" && a != selfAddr && !seenAddr[a] {
			seenAddr[a] = true
			addrs = append(addrs, a)
		}
	}
	p.peersMu.RUnlock()
	sort.Strings(addrs)

	for _, addr := range addrs {
		b, err := FetchExamBundle(addr, epoch, expectedFutureBH)
		if err != nil || b == nil {
			continue
		}
		if b.ExamRoot == expectedExamRoot {
			p.examMu.Lock()
			if p.examCandidates == nil {
				p.examCandidates = make(map[ncrypto.Hash]*miner.RealityBundle)
			}
			p.examCandidates[b.ExamRoot] = b
			p.examMu.Unlock()
			return b, true
		}
	}
	return nil, false
}

// GetExamBundle returns a cached, verified Layer 1 RealityBundle matching epoch
// and expectedFutureBH (or any futureBH if expectedFutureBH is the zero hash).
func (p *PeerNode) GetExamBundle(epoch uint64, expectedFutureBH ncrypto.Hash) (*miner.RealityBundle, bool) {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	b, ok := p.examBundles[epoch]
	if !ok || b == nil {
		return nil, false
	}
	var zero ncrypto.Hash
	if expectedFutureBH != zero && b.FutureBlockHash != expectedFutureBH {
		return nil, false
	}
	return b, true
}

// ExamBundleCount returns the number of verified Layer 1 exam bundles cached on this peer.
func (p *PeerNode) ExamBundleCount() int {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	return len(p.examBundles)
}

// RejectedExamBundles returns the count of tampered/invalid MsgExamBundle payloads rejected.
func (p *PeerNode) RejectedExamBundles() int {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	return p.rejectedExams
}

// BroadcastExamBundle gossips a verified Layer 1 RealityBundle to all connected peers except exclude.
func (p *PeerNode) BroadcastExamBundle(b *miner.RealityBundle, exclude *peerConn) {
	wb, err := toWireExamBundle(b)
	if err != nil {
		return
	}
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.send(MsgExamBundle, ExamBundleMsg{Bundle: wb})
	}
}

// RequestExamBundle sends MsgGetExamBundle(epoch) to all currently connected peers.
func (p *PeerNode) RequestExamBundle(epoch uint64) {
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		targets = append(targets, pc)
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.send(MsgGetExamBundle, GetExamBundleMsg{Epoch: epoch})
	}
}

func (p *PeerNode) snapshotExamBundles(maxCount int) []*miner.RealityBundle {
	p.examMu.RLock()
	defer p.examMu.RUnlock()
	epochs := make([]uint64, 0, len(p.examBundles))
	for ep := range p.examBundles {
		epochs = append(epochs, ep)
	}
	sort.Slice(epochs, func(i, j int) bool { return epochs[i] < epochs[j] })
	if maxCount > 0 && len(epochs) > maxCount {
		epochs = epochs[len(epochs)-maxCount:]
	}
	out := make([]*miner.RealityBundle, 0, len(epochs))
	for _, ep := range epochs {
		out = append(out, p.examBundles[ep])
	}
	return out
}

// FetchExamBundleFromPeers queries known dialable peers over short-lived TCP
// connections for a verified Layer 1 RealityBundle matching (epoch, expectedFutureBH).
// Using an ephemeral dial guarantees zero deadlock even if invoked while chainMu is held.
func (p *PeerNode) FetchExamBundleFromPeers(epoch uint64, expectedFutureBH ncrypto.Hash) (*miner.RealityBundle, bool) {
	if b, ok := p.GetExamBundle(epoch, expectedFutureBH); ok {
		return b, true
	}
	selfAddr := p.advertiseAddr()
	p.peersMu.RLock()
	seenAddr := make(map[string]bool)
	var addrs []string
	for pc := range p.peers {
		if pc.remoteListen != "" && pc.remoteListen != selfAddr && !seenAddr[pc.remoteListen] {
			seenAddr[pc.remoteListen] = true
			addrs = append(addrs, pc.remoteListen)
		}
	}
	for a := range p.knownAddrs {
		if a != selfAddr && !seenAddr[a] {
			seenAddr[a] = true
			addrs = append(addrs, a)
		}
	}
	p.peersMu.RUnlock()
	sort.Strings(addrs)

	for _, addr := range addrs {
		b, err := FetchExamBundle(addr, epoch, expectedFutureBH)
		if err != nil || b == nil {
			continue
		}
		if _, err := p.PutExamBundle(b); err != nil {
			continue
		}
		return b, true
	}
	return nil, false
}

// FetchExamBundle connects to remoteAddr over a short-lived TCP connection,
// sends MsgGetExamBundle(epoch), verifies the returned Layer 1 RealityBundle
// against expectedFutureBH and canonical ExamRoot, and returns it.
func FetchExamBundle(remoteAddr string, epoch uint64, expectedFutureBH ncrypto.Hash) (*miner.RealityBundle, error) {
	conn, err := net.DialTimeout("tcp", remoteAddr, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("p2p: fetch exam bundle dial %s: %w", remoteAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := writeFrame(conn, MsgGetExamBundle, GetExamBundleMsg{Epoch: epoch}); err != nil {
		return nil, err
	}
	for {
		msgType, payload, err := readFrame(conn)
		if err != nil {
			return nil, err
		}
		if msgType == MsgHello {
			continue
		}
		if msgType != MsgExamBundle {
			return nil, fmt.Errorf("%w: expected MsgExamBundle, got 0x%02x", ErrUnknownMsg, msgType)
		}
		var em ExamBundleMsg
		if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&em); err != nil {
			return nil, err
		}
		if em.Bundle == nil {
			return nil, nil
		}
		b, err := fromWireExamBundle(em.Bundle)
		if err != nil {
			return nil, err
		}
		if epoch > 0 && b.Epoch != epoch {
			return nil, miner.ErrRealityBundleMismatch
		}
		var zero ncrypto.Hash
		if expectedFutureBH != zero && b.FutureBlockHash != expectedFutureBH {
			return nil, miner.ErrRealityBundleMismatch
		}
		return b, nil
	}
}

// Close shuts down the listener and all active peer connections cleanly.
func (p *PeerNode) Close() error {
	select {
	case <-p.closed:
		return nil
	default:
		close(p.closed)
	}
	var err error
	if p.ln != nil {
		err = p.ln.Close()
	}
	p.peersMu.Lock()
	for pc := range p.peers {
		_ = pc.conn.Close()
	}
	p.peersMu.Unlock()
	p.wg.Wait()
	return err
}

// Connect dials a remote peer, registers the connection, and exchanges Hello.
func (p *PeerNode) Connect(remoteAddr string) error {
	conn, err := net.DialTimeout("tcp", remoteAddr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("p2p: dial %s: %w", remoteAddr, err)
	}
	p.attachConn(conn, remoteAddr)
	return nil
}

// ProduceAndBroadcast seals a new block on this node and gossips it to all peers.
func (p *PeerNode) ProduceAndBroadcast(proposer *ncrypto.KeyPair, timestampUnix int64) (*ledger.Block, error) {
	p.chainMu.RLock()
	nextH := p.Chain.Height() + 1
	curEp := p.Chain.ActiveEpoch.Epoch
	_, hCommit, hExam, _, _ := p.Chain.Schedule.Bounds(curEp)
	tipHash := p.Chain.Tip().Hash()
	var hCommitTs int64
	if int(hCommit) < len(p.Chain.Blocks) {
		hCommitTs = p.Chain.Blocks[hCommit].Header.TimestampUnix
	}
	builder := p.BuildExamPayload
	p.chainMu.RUnlock()

	var examPayload *ledger.BlockExamPayload
	if nextH == hExam+1 {
		if builder == nil {
			return nil, ledger.ErrExamPayloadInvalid
		}
		var err error
		examPayload, err = builder(curEp, hCommitTs, tipHash)
		if err != nil {
			return nil, err
		}
	}

	p.chainMu.Lock()
	blk, err := p.Chain.ProduceBlockWithExam(proposer, timestampUnix, examPayload)
	p.chainMu.Unlock()
	if err != nil {
		return nil, err
	}
	p.markSeen(blk.Hash())
	p.BroadcastBlock(blk, nil)
	return blk, nil
}

// BroadcastBlock sends a block (including canonical .noe reveal brains) to all
// connected peers except exclude.
func (p *PeerNode) BroadcastBlock(blk *ledger.Block, exclude *peerConn) {
	wb, err := toWireBlock(blk)
	if err != nil {
		return
	}
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()

	for _, pc := range targets {
		_ = pc.send(MsgBlock, wb)
	}
}

func (p *PeerNode) acceptLoop() {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		p.attachConn(conn, "")
	}
}

func (p *PeerNode) attachConn(conn net.Conn, dialedAddr string) {
	pc := &peerConn{conn: conn}
	if norm, ok := ValidatePeerAddr(dialedAddr); ok {
		pc.remoteListen = norm
	}
	p.peersMu.Lock()
	p.peers[pc] = struct{}{}
	if pc.remoteListen != "" && len(p.knownAddrs) < MaxKnownPeers {
		p.knownAddrs[pc.remoteListen] = struct{}{}
	}
	netID := p.NetworkID
	protoVer := p.ProtocolVersion
	minVer := p.MinPeerVersion
	clientVer := p.ClientVersion
	selfAddr := p.advertiseAddr()
	p.peersMu.Unlock()

	// Send Hello immediately
	p.chainMu.RLock()
	hello := HelloMsg{
		PeerID:          p.ID,
		NetworkID:       netID,
		ProtocolVersion: protoVer,
		MinPeerVersion:  minVer,
		ClientVersion:   clientVer,
		ListenAddr:      selfAddr,
		GenesisHash:     p.Chain.Blocks[0].Hash(),
		Height:          p.Chain.Height(),
	}
	p.chainMu.RUnlock()
	_ = pc.send(MsgHello, hello)

	p.wg.Add(1)
	go p.readLoop(pc)
}

func (p *PeerNode) readLoop(pc *peerConn) {
	defer p.wg.Done()
	defer func() {
		p.peersMu.Lock()
		delete(p.peers, pc)
		p.peersMu.Unlock()
		_ = pc.conn.Close()
	}()

	for {
		msgType, payload, err := readFrame(pc.conn)
		if err != nil {
			return
		}
		switch msgType {
		case MsgHello:
			var h HelloMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&h); err != nil {
				continue
			}
			p.peersMu.RLock()
			myNetID := p.NetworkID
			myMinVer := p.MinPeerVersion
			p.peersMu.RUnlock()

			p.chainMu.RLock()
			myGenesis := p.Chain.Blocks[0].Hash()
			myHeight := p.Chain.Height()
			p.chainMu.RUnlock()

			// Enforce strict NetworkID isolation (prevents mainnet <-> testnet cross-talk)
			if h.NetworkID != "" && myNetID != "" && h.NetworkID != myNetID {
				p.peersMu.Lock()
				p.rejectedPeers++
				if pc.remoteListen != "" {
					p.incompatiblePeers[pc.remoteListen] = struct{}{}
				}
				p.peersMu.Unlock()
				return
			}
			// Enforce local MinPeerVersion if peer explicitly advertises an older version
			if h.ProtocolVersion > 0 && h.ProtocolVersion < myMinVer {
				p.peersMu.Lock()
				p.rejectedPeers++
				if pc.remoteListen != "" {
					p.incompatiblePeers[pc.remoteListen] = struct{}{}
				}
				p.peersMu.Unlock()
				return
			}
			if h.GenesisHash != myGenesis {
				p.peersMu.Lock()
				p.rejectedPeers++
				if pc.remoteListen != "" {
					p.incompatiblePeers[pc.remoteListen] = struct{}{}
				}
				p.peersMu.Unlock()
				return // incompatible chain
			}

			// Record peer version metadata & evaluate decentralized upgrade signaling
			var trigger *UpgradeStatus
			selfAddr := p.advertiseAddr()
			p.peersMu.Lock()
			pc.helloSeen = true
			pc.remoteID = h.PeerID
			pc.remoteNetID = h.NetworkID
			pc.remoteProto = h.ProtocolVersion
			pc.remoteMin = h.MinPeerVersion
			pc.remoteClient = h.ClientVersion
			if norm, ok := ValidatePeerAddr(h.ListenAddr); ok && norm != selfAddr {
				pc.remoteListen = norm
				if len(p.knownAddrs) < MaxKnownPeers {
					p.knownAddrs[norm] = struct{}{}
				}
			}
			st := p.computeUpgradeStatusLocked()
			if (st.UpgradeRecommended || st.UpgradeRequired) && st.HighestPeerProtocol > p.lastAlertProto {
				p.lastAlertProto = st.HighestPeerProtocol
				cp := st
				trigger = &cp
			}
			p.peersMu.Unlock()
			if trigger != nil && p.OnUpgradeSignal != nil {
				p.OnUpgradeSignal(*trigger)
			}

			// Ask newly authenticated peer for its known peer table (PEX)
			_ = pc.send(MsgGetPeers, GetPeersMsg{MaxCount: MaxPEXShare})

			if h.Height > myHeight {
				_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: myHeight + 1})
			} else {
				// Proactively sync any cached Layer 1 exam bundles from equal-height peers
				_ = pc.send(MsgGetExamBundle, GetExamBundleMsg{Epoch: 0})
			}

		case MsgGetBlocks:
			var req GetBlocksMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				continue
			}
			// Prefetch cached Layer 1 RealityBundles on the same FIFO TCP stream BEFORE
			// sending blocks so catching-up peers hold the exact canonical ExamRoot
			// before ApplyBlock reaches H_exam.
			for _, b := range p.snapshotExamBundles(MaxExamBundlesPerSync) {
				if wb, err := toWireExamBundle(b); err == nil {
					_ = pc.send(MsgExamBundle, ExamBundleMsg{Bundle: wb})
				}
			}
			p.chainMu.RLock()
			var toSend []*ledger.Block
			if req.FromHeight > 0 && req.FromHeight <= p.Chain.Height() {
				for h := req.FromHeight; h <= p.Chain.Height(); h++ {
					toSend = append(toSend, p.Chain.Blocks[h])
				}
			}
			p.chainMu.RUnlock()
			for _, blk := range toSend {
				if wb, err := toWireBlock(blk); err == nil {
					_ = pc.send(MsgBlock, wb)
				}
			}

		case MsgBlock:
			var wb WireBlock
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&wb); err != nil {
				continue
			}
			blk, err := fromWireBlock(&wb)
			if err != nil {
				p.chainMu.Lock()
				p.rejected++
				p.chainMu.Unlock()
				continue
			}
			bHash := blk.Hash()
			if p.hasSeen(bHash) {
				continue
			}

			p.chainMu.Lock()
			curH := p.Chain.Height()
			if blk.Header.Height > curH+1 {
				// We are missing intermediate blocks -> request catch-up from peer
				p.chainMu.Unlock()
				_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: curH + 1})
				continue
			}
			if blk.Header.Height <= curH {
				p.chainMu.Unlock()
				continue
			}
			applyErr := p.Chain.ApplyBlock(blk)
			if applyErr != nil {
				p.rejected++
				p.chainMu.Unlock()
				continue
			}
			p.chainMu.Unlock()

			p.markSeen(bHash)
			if cb := p.OnBlockApplied; cb != nil {
				cb(blk)
			}
			// Gossip valid block onward to other peers
			p.BroadcastBlock(blk, pc)

		case MsgGetManifest:
			p.chainMu.RLock()
			manifest := p.Chain.ActiveEpoch.BaselineManifest
			p.chainMu.RUnlock()
			_ = pc.send(MsgManifest, ManifestMsg{Manifest: manifest})

		case MsgGetChunks:
			var req GetChunksMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				continue
			}
			p.chainMu.RLock()
			store := p.Chain.DAStore
			p.chainMu.RUnlock()
			var chunks []storage.StoredChunk
			if store != nil {
				for _, h := range req.Hashes {
					if idx, t, ok := store.GetChunkWithIndex(h); ok {
						chunks = append(chunks, storage.StoredChunk{Hash: h, TensorIndex: idx, Tensor: t})
					}
				}
			}
			_ = pc.send(MsgChunks, ChunksMsg{Chunks: chunks})

		case MsgGetPeers:
			var req GetPeersMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				continue
			}
			limit := req.MaxCount
			if limit <= 0 || limit > MaxPEXShare {
				limit = MaxPEXShare
			}
			selfAddr := p.advertiseAddr()
			p.peersMu.RLock()
			requesterAddr := pc.remoteListen
			addrs := make([]string, 0, len(p.knownAddrs))
			for a := range p.knownAddrs {
				if a != selfAddr && a != requesterAddr {
					addrs = append(addrs, a)
				}
			}
			p.peersMu.RUnlock()
			sort.Strings(addrs)
			if len(addrs) > limit {
				addrs = addrs[:limit]
			}
			_ = pc.send(MsgPeers, PeersMsg{Addrs: addrs})

		case MsgPeers:
			var pm PeersMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&pm); err != nil {
				continue
			}
			selfAddr := p.advertiseAddr()
			var toDial []string
			p.peersMu.Lock()
			// Build set of already-connected remote listen addresses
			connected := make(map[string]bool, len(p.peers))
			for existing := range p.peers {
				if existing.remoteListen != "" {
					connected[existing.remoteListen] = true
				}
			}
			for i, raw := range pm.Addrs {
				if i >= MaxPEXShare {
					break // bound per-message processing against PEX flooding
				}
				norm, ok := ValidatePeerAddr(raw)
				if !ok || norm == selfAddr {
					continue
				}
				if _, known := p.knownAddrs[norm]; !known {
					if len(p.knownAddrs) >= MaxKnownPeers {
						continue
					}
					p.knownAddrs[norm] = struct{}{}
				}
				if !connected[norm] && !p.dialingAddrs[norm] && len(p.peers)+len(p.dialingAddrs) < MaxAutoDialPeers {
					p.dialingAddrs[norm] = true
					toDial = append(toDial, norm)
				}
			}
			p.peersMu.Unlock()

			for _, addr := range toDial {
				p.wg.Add(1)
				go func(target string) {
					defer p.wg.Done()
					defer func() {
						p.peersMu.Lock()
						delete(p.dialingAddrs, target)
						p.peersMu.Unlock()
					}()
					select {
					case <-p.closed:
						return
					default:
					}
					_ = p.Connect(target)
				}(addr)
			}

		case MsgGetExamBundle:
			var req GetExamBundleMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				continue
			}
			if req.Epoch == 0 {
				for _, b := range p.snapshotExamBundles(MaxExamBundlesPerSync) {
					if wb, err := toWireExamBundle(b); err == nil {
						_ = pc.send(MsgExamBundle, ExamBundleMsg{Bundle: wb})
					}
				}
				continue
			}
			var zero ncrypto.Hash
			if b, ok := p.GetExamBundle(req.Epoch, zero); ok {
				if wb, err := toWireExamBundle(b); err == nil {
					_ = pc.send(MsgExamBundle, ExamBundleMsg{Bundle: wb})
					continue
				}
			}
			_ = pc.send(MsgExamBundle, ExamBundleMsg{Bundle: nil})

		case MsgExamBundle:
			var em ExamBundleMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&em); err != nil {
				continue
			}
			if em.Bundle == nil {
				continue
			}
			b, err := fromWireExamBundle(em.Bundle)
			if err != nil {
				p.examMu.Lock()
				p.rejectedExams++
				p.examMu.Unlock()
				continue
			}
			added, err := p.PutExamBundle(b)
			if err != nil || !added {
				continue
			}
			if cb := p.OnExamBundle; cb != nil {
				cb(b)
			}
			p.BroadcastExamBundle(b, pc)

		case MsgProposal:
			p.handleProposal(pc, payload)

		case MsgVote:
			p.handleVote(pc, payload)

		case MsgViewChange:
			p.handleViewChange(pc, payload)

		case MsgTx:
			var tm TxMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&tm); err != nil || tm.Tx == nil {
				continue
			}
			tx, err := fromWireTx(tm.Tx)
			if err != nil {
				continue
			}
			txID := tx.ID()
			p.seenTxMu.Lock()
			already := p.seenTx[txID]
			if !already {
				p.seenTx[txID] = true
			}
			p.seenTxMu.Unlock()
			if already {
				continue
			}
			p.chainMu.Lock()
			err = p.Chain.SubmitTx(tx)
			curH := p.Chain.Height()
			curEp := p.Chain.ActiveEpoch.Epoch
			p.chainMu.Unlock()
			if err != nil {
				if cb := p.OnTxDropped; cb != nil {
					cb([]ledger.TxRejection{{
						TxID:   txID,
						Type:   tx.Type,
						Sender: tx.Sender,
						Nonce:  tx.Nonce,
						Height: curH + 1,
						Epoch:  curEp,
						Reason: err.Error(),
					}})
				}
				continue
			}
			p.BroadcastTx(tx, pc)
		}
	}
}

// DeltaSyncStats reports exact bandwidth savings from cross-generation delta
// chunk synchronization over TCP.
type DeltaSyncStats struct {
	TotalChunks            int
	ReusedLocalChunks      int
	FetchedChunks          int
	TotalWeightBytes       uint64
	TransferredWeightBytes uint64
	SavedBytes             uint64
}

// SyncBaselineDelta performs a zero-trust, content-addressed delta sync of the
// remote peer's active winning brain into localStore:
//  1. Fetches the compact BrainManifest and verifies ArchHash + WeightRoot against
//     the trusted 32-byte on-chain roots.
//  2. Diffs ChunkHashes against localStore, requesting ONLY missing delta chunks
//     over TCP (skipping unchanged weight layers from prior generations).
//  3. Verifies every downloaded chunk's SHA-256 hash bit-for-bit before storing,
//     then reconstructs and verifies the full executable evalvm.Brain.
func SyncBaselineDelta(
	remoteAddr string,
	localStore *storage.CASStore,
	expectedArchHash ncrypto.Hash,
	expectedWeightRoot ncrypto.Hash,
) (*evalvm.Brain, DeltaSyncStats, error) {
	if localStore == nil {
		return nil, DeltaSyncStats{}, errors.New("p2p: nil local CASStore")
	}
	conn, err := net.DialTimeout("tcp", remoteAddr, 5*time.Second)
	if err != nil {
		return nil, DeltaSyncStats{}, fmt.Errorf("p2p: delta sync dial %s: %w", remoteAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if err := writeFrame(conn, MsgGetManifest, GetManifestMsg{}); err != nil {
		return nil, DeltaSyncStats{}, err
	}

	var manifest *storage.BrainManifest
	for {
		msgType, payload, err := readFrame(conn)
		if err != nil {
			return nil, DeltaSyncStats{}, err
		}
		if msgType == MsgHello {
			continue
		}
		if msgType != MsgManifest {
			return nil, DeltaSyncStats{}, fmt.Errorf("%w: expected MsgManifest, got 0x%02x", ErrUnknownMsg, msgType)
		}
		var mm ManifestMsg
		if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&mm); err != nil {
			return nil, DeltaSyncStats{}, err
		}
		manifest = mm.Manifest
		break
	}

	if manifest == nil {
		return nil, DeltaSyncStats{}, errors.New("p2p: peer has no active BrainManifest (DAS not enabled)")
	}
	if manifest.ArchHash != expectedArchHash || manifest.WeightRoot != expectedWeightRoot {
		return nil, DeltaSyncStats{}, storage.ErrManifestMismatch
	}

	stats := DeltaSyncStats{TotalChunks: len(manifest.ChunkHashes)}
	var missing []ncrypto.Hash
	seenMissing := make(map[ncrypto.Hash]bool)
	for _, h := range manifest.ChunkHashes {
		if localStore.HasChunk(h) {
			stats.ReusedLocalChunks++
		} else if !seenMissing[h] {
			seenMissing[h] = true
			missing = append(missing, h)
		}
	}

	if len(missing) > 0 {
		if err := writeFrame(conn, MsgGetChunks, GetChunksMsg{Hashes: missing}); err != nil {
			return nil, DeltaSyncStats{}, err
		}
		for {
			msgType, payload, err := readFrame(conn)
			if err != nil {
				return nil, DeltaSyncStats{}, err
			}
			if msgType == MsgHello {
				continue
			}
			if msgType != MsgChunks {
				return nil, DeltaSyncStats{}, fmt.Errorf("%w: expected MsgChunks, got 0x%02x", ErrUnknownMsg, msgType)
			}
			var cm ChunksMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&cm); err != nil {
				return nil, DeltaSyncStats{}, err
			}
			for _, ch := range cm.Chunks {
				if err := localStore.PutChunk(ch.TensorIndex, ch.Hash, ch.Tensor); err != nil {
					return nil, DeltaSyncStats{}, err
				}
				stats.FetchedChunks++
				stats.TransferredWeightBytes += ch.Tensor.ByteSize()
			}
			break
		}
	}

	brain, err := localStore.GetBrain(manifest)
	if err != nil {
		return nil, DeltaSyncStats{}, err
	}
	stats.TotalWeightBytes = brain.Weights.TotalBytes()
	if stats.TotalWeightBytes > stats.TransferredWeightBytes {
		stats.SavedBytes = stats.TotalWeightBytes - stats.TransferredWeightBytes
	}
	return brain, stats, nil
}

func (p *PeerNode) hasSeen(h ncrypto.Hash) bool {
	p.seenMu.Lock()
	defer p.seenMu.Unlock()
	return p.seen[h]
}

func (p *PeerNode) markSeen(h ncrypto.Hash) {
	p.seenMu.Lock()
	defer p.seenMu.Unlock()
	p.seen[h] = true
}
