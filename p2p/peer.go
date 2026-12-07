package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"net"
	"sync"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

type peerConn struct {
	conn net.Conn
	wmu  sync.Mutex
}

func (pc *peerConn) send(msgType byte, payload any) error {
	pc.wmu.Lock()
	defer pc.wmu.Unlock()
	return writeFrame(pc.conn, msgType, payload)
}

// PeerNode wraps a local ledger.Chain with a zero-dependency TCP gossip and
// block/brain synchronization server.
type PeerNode struct {
	ID       string
	Chain    *ledger.Chain
	chainMu  sync.RWMutex
	ln       net.Listener
	peersMu  sync.RWMutex
	peers    map[*peerConn]struct{}
	seenMu   sync.Mutex
	seen     map[ncrypto.Hash]bool
	rejected int
	closed   chan struct{}
	wg       sync.WaitGroup
}

// NewPeerNode initializes a P2P node around an existing ledger.Chain.
func NewPeerNode(id string, chain *ledger.Chain) *PeerNode {
	seen := make(map[ncrypto.Hash]bool, len(chain.Blocks))
	for _, b := range chain.Blocks {
		seen[b.Hash()] = true
	}
	return &PeerNode{
		ID:     id,
		Chain:  chain,
		peers:  make(map[*peerConn]struct{}),
		seen:   seen,
		closed: make(chan struct{}),
	}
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
	conn, err := net.Dial("tcp", remoteAddr)
	if err != nil {
		return fmt.Errorf("p2p: dial %s: %w", remoteAddr, err)
	}
	p.attachConn(conn)
	return nil
}

// ProduceAndBroadcast seals a new block on this node and gossips it to all peers.
func (p *PeerNode) ProduceAndBroadcast(proposer *ncrypto.KeyPair, timestampUnix int64) (*ledger.Block, error) {
	p.chainMu.Lock()
	blk, err := p.Chain.ProduceBlock(proposer, timestampUnix)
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
		p.attachConn(conn)
	}
}

func (p *PeerNode) attachConn(conn net.Conn) {
	pc := &peerConn{conn: conn}
	p.peersMu.Lock()
	p.peers[pc] = struct{}{}
	p.peersMu.Unlock()

	// Send Hello immediately
	p.chainMu.RLock()
	hello := HelloMsg{
		PeerID:      p.ID,
		GenesisHash: p.Chain.Blocks[0].Hash(),
		Height:      p.Chain.Height(),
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
			p.chainMu.RLock()
			myGenesis := p.Chain.Blocks[0].Hash()
			myHeight := p.Chain.Height()
			p.chainMu.RUnlock()
			if h.GenesisHash != myGenesis {
				return // incompatible chain
			}
			if h.Height > myHeight {
				_ = pc.send(MsgGetBlocks, GetBlocksMsg{FromHeight: myHeight + 1})
			}

		case MsgGetBlocks:
			var req GetBlocksMsg
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&req); err != nil {
				continue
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
			// Gossip valid block onward to other peers
			p.BroadcastBlock(blk, pc)
		}
	}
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
