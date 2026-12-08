// Package p2p implements a zero-dependency TCP peer-to-peer block and .noe
// open-source brain synchronization layer for Noegesis nodes.
package p2p

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

const (
	MaxFrameBytes = 16 * 1024 * 1024 // 16 MiB max wire message frame

	// CurrentProtocolVersion is monotonically incremented on wire/consensus upgrades.
	CurrentProtocolVersion uint32 = 4
	// DefaultMinPeerVersion is the minimum compatible peer protocol version.
	DefaultMinPeerVersion uint32 = 1
	// CurrentClientVersion identifies this node software release on the P2P wire.
	CurrentClientVersion = "noegesis-node/0.5.0"
	// DefaultNetworkID isolates devnet traffic from testnet and mainnet peers.
	DefaultNetworkID = "noegesis-devnet-1"

	MsgHello       byte = 0x01
	MsgGetBlocks   byte = 0x02
	MsgBlock       byte = 0x03
	MsgGetManifest byte = 0x04
	MsgManifest    byte = 0x05
	MsgGetChunks   byte = 0x06
	MsgChunks      byte = 0x07
	MsgGetPeers    byte = 0x08
	MsgPeers       byte = 0x09
)

var (
	ErrFrameTooLarge = errors.New("p2p: frame exceeds MaxFrameBytes")
	ErrUnknownMsg    = errors.New("p2p: unknown wire message type")
)

// HelloMsg is exchanged upon TCP connection to isolate networks (NetworkID),
// verify GenesisHash, advertise tip height, and broadcast decentralized protocol
// upgrade signals without any central auto-update killswitch.
type HelloMsg struct {
	PeerID          string
	NetworkID       string
	ProtocolVersion uint32
	MinPeerVersion  uint32
	ClientVersion   string
	ListenAddr      string // Advertised dialable host:port for Peer Exchange (PEX)
	GenesisHash     ncrypto.Hash
	Height          uint64
}

// GetPeersMsg requests up to MaxCount known peer addresses from a connected peer.
type GetPeersMsg struct {
	MaxCount int
}

// PeersMsg carries validated peer host:port addresses for decentralized PEX discovery.
type PeersMsg struct {
	Addrs []string
}

// GetBlocksMsg requests consecutive blocks starting at FromHeight.
type GetBlocksMsg struct {
	FromHeight uint64
}

// GetManifestMsg asks a peer for the compact BrainManifest of its active baseline.
type GetManifestMsg struct{}

// ManifestMsg carries a compact BrainManifest (architecture + chunk hashes, no weights).
type ManifestMsg struct {
	Manifest *storage.BrainManifest
}

// GetChunksMsg requests only the missing content-addressed tensor chunk hashes.
type GetChunksMsg struct {
	Hashes []ncrypto.Hash
}

// ChunksMsg carries the requested content-addressed tensor chunks.
type ChunksMsg struct {
	Chunks []storage.StoredChunk
}

// WireTx carries a ledger.Tx on the wire, serializing any revealed SPEC-001
// Brain via the canonical .noe binary codec (miner.EncodeBrain/DecodeBrain).
type WireTx struct {
	Type           ledger.TxType
	Sender         ncrypto.Address
	SenderPubKey   []byte
	Nonce          uint64
	Fee            uint64
	To             ncrypto.Address
	Amount         uint64
	Commitment     *ncrypto.SignedCommitment
	GenesisTicket  *protocol.GenesisTicket
	RevealMeta     *WireReveal
	ChallengeEpoch uint64
	ChallengeTier  uint32
	Signature      []byte
}

// WireReveal carries RevealSubmission with its Brain encoded as canonical .noe bytes.
type WireReveal struct {
	MinerAddr         ncrypto.Address
	MinerPubKey       []byte
	Tier              uint32
	Epoch             uint64
	BrainNOE          []byte
	Nonce             [ncrypto.NonceSize]byte
	ClaimedCanaryLoss int64
	ClaimedFullLoss   int64
	ClaimedTraceRoot  ncrypto.Hash
	ClaimedSteps      []ncrypto.Hash
	Signature         []byte
}

// WireBlock is the wire representation of a sealed Fast Layer block.
type WireBlock struct {
	Header         ledger.BlockHeader
	Txs            []WireTx
	ProposerPubKey []byte
	ProposerSig    []byte
	QC             *ledger.QuorumCertificate
}

func toWireBlock(b *ledger.Block) (*WireBlock, error) {
	wb := &WireBlock{
		Header:         b.Header,
		Txs:            make([]WireTx, len(b.Txs)),
		ProposerPubKey: b.ProposerPubKey,
		ProposerSig:    b.ProposerSig,
		QC:             b.QC,
	}
	for i, tx := range b.Txs {
		wtx := WireTx{
			Type:           tx.Type,
			Sender:         tx.Sender,
			SenderPubKey:   tx.SenderPubKey,
			Nonce:          tx.Nonce,
			Fee:            tx.Fee,
			To:             tx.To,
			Amount:         tx.Amount,
			Commitment:     tx.Commitment,
			GenesisTicket:  tx.GenesisTicket,
			ChallengeEpoch: tx.ChallengeEpoch,
			ChallengeTier:  tx.ChallengeTier,
			Signature:      tx.Signature,
		}
		if tx.Reveal != nil {
			noeBytes, err := miner.EncodeBrain(tx.Reveal.Brain)
			if err != nil {
				return nil, fmt.Errorf("p2p: encode reveal brain: %w", err)
			}
			wtx.RevealMeta = &WireReveal{
				MinerAddr:         tx.Reveal.MinerAddr,
				MinerPubKey:       tx.Reveal.MinerPubKey,
				Tier:              tx.Reveal.Tier,
				Epoch:             tx.Reveal.Epoch,
				BrainNOE:          noeBytes,
				Nonce:             tx.Reveal.Nonce,
				ClaimedCanaryLoss: tx.Reveal.ClaimedCanaryLoss,
				ClaimedFullLoss:   tx.Reveal.ClaimedFullLoss,
				ClaimedTraceRoot:  tx.Reveal.ClaimedTraceRoot,
				ClaimedSteps:      tx.Reveal.ClaimedSteps,
				Signature:         tx.Reveal.Signature,
			}
		}
		wb.Txs[i] = wtx
	}
	return wb, nil
}

func fromWireBlock(wb *WireBlock) (*ledger.Block, error) {
	txs := make([]*ledger.Tx, len(wb.Txs))
	for i, wtx := range wb.Txs {
		tx := &ledger.Tx{
			Type:           wtx.Type,
			Sender:         wtx.Sender,
			SenderPubKey:   wtx.SenderPubKey,
			Nonce:          wtx.Nonce,
			Fee:            wtx.Fee,
			To:             wtx.To,
			Amount:         wtx.Amount,
			Commitment:     wtx.Commitment,
			GenesisTicket:  wtx.GenesisTicket,
			ChallengeEpoch: wtx.ChallengeEpoch,
			ChallengeTier:  wtx.ChallengeTier,
			Signature:      wtx.Signature,
		}
		if wtx.RevealMeta != nil {
			brain, err := miner.DecodeBrain(wtx.RevealMeta.BrainNOE)
			if err != nil {
				return nil, fmt.Errorf("p2p: decode reveal .noe brain: %w", err)
			}
			tx.Reveal = &protocol.RevealSubmission{
				MinerAddr:         wtx.RevealMeta.MinerAddr,
				MinerPubKey:       wtx.RevealMeta.MinerPubKey,
				Tier:              wtx.RevealMeta.Tier,
				Epoch:             wtx.RevealMeta.Epoch,
				Brain:             brain,
				Nonce:             wtx.RevealMeta.Nonce,
				ClaimedCanaryLoss: wtx.RevealMeta.ClaimedCanaryLoss,
				ClaimedFullLoss:   wtx.RevealMeta.ClaimedFullLoss,
				ClaimedTraceRoot:  wtx.RevealMeta.ClaimedTraceRoot,
				ClaimedSteps:      wtx.RevealMeta.ClaimedSteps,
				Signature:         wtx.RevealMeta.Signature,
			}
		}
		txs[i] = tx
	}
	return &ledger.Block{
		Header:         wb.Header,
		Txs:            txs,
		ProposerPubKey: wb.ProposerPubKey,
		ProposerSig:    wb.ProposerSig,
		QC:             wb.QC,
	}, nil
}

// EncodeBlock serializes a sealed Fast Layer block (including canonical .noe
// reveal binaries and BFT QuorumCertificates) for wire transport or disk WAL.
func EncodeBlock(b *ledger.Block) ([]byte, error) {
	wb, err := toWireBlock(b)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(wb); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeBlock deserializes a block encoded by EncodeBlock.
func DecodeBlock(raw []byte) (*ledger.Block, error) {
	var wb WireBlock
	if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&wb); err != nil {
		return nil, err
	}
	return fromWireBlock(&wb)
}

func writeFrame(w io.Writer, msgType byte, payload any) error {
	var body bytes.Buffer
	if err := gob.NewEncoder(&body).Encode(payload); err != nil {
		return err
	}
	if body.Len()+1 > MaxFrameBytes {
		return ErrFrameTooLarge
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(body.Len()+1))
	hdr[4] = msgType
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(body.Bytes())
	return err
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > MaxFrameBytes {
		return 0, nil, ErrFrameTooLarge
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}
