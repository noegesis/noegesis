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
	"net"
	"runtime/debug"
	"strings"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

const (
	MaxFrameBytes = 16 * 1024 * 1024 // 16 MiB max wire message frame
	// MsgBlock has a one-byte tag inside its length-delimited frame.
	MaxEncodedBlockBytes  = MaxFrameBytes - 1
	MaxExamBundleBytes    = 256 * 1024 // 256 KiB max raw exam payload per Layer 1 RealityBundle
	MaxExamBundlesPerSync = 64         // Bound bundles prefetched during block catch-up
	MaxBlocksPerResponse  = 128        // Max blocks served per MsgGetBlocks request (anti-amplification)

	// CurrentProtocolVersion is monotonically incremented on wire/consensus upgrades.
	// Wire v10 adopts PolicyHash v2 (u64 serialization + bounded int fields,
	// bootstrap difficulty/threshold/step committed in NichePolicy, and
	// ExamOracleParams sub-window cross-validation; SPEC-003 §3.8).
	CurrentProtocolVersion uint32 = 10
	// DefaultMinPeerVersion enforces a hard pre-genesis Wire v10 cutover (v9 and
	// earlier peers are unconditionally rejected at handshake with no coexistence window).
	DefaultMinPeerVersion uint32 = 10
	// DefaultNetworkID isolates devnet traffic from testnet and mainnet peers.
	DefaultNetworkID = "noegesis-devnet-1"

	MsgHello         byte = 0x01
	MsgGetBlocks     byte = 0x02
	MsgBlock         byte = 0x03
	MsgGetManifest   byte = 0x04
	MsgManifest      byte = 0x05
	MsgGetChunks     byte = 0x06
	MsgChunks        byte = 0x07
	MsgGetPeers      byte = 0x08
	MsgPeers         byte = 0x09
	MsgGetExamBundle byte = 0x0A
	MsgExamBundle    byte = 0x0B
	MsgProposal      byte = 0x0C
	// 0x0D (v7 MsgVote) and 0x0E (v7 MsgViewChange) were removed in Wire v8.
	MsgTx           byte = 0x0F
	MsgPrevote      byte = 0x10
	MsgPrecommit    byte = 0x11
	MsgEvidence     byte = 0x12 // Wire v9: independent CometBFT equivocation evidence gossip (no sender/nonce/fee)
	MsgNewRoundStep byte = 0x13 // CometBFT PeerRoundState (height, round, step) advertisement for height-filtered vote gossip
)

var (
	// BuildVersion is injected at link time via:
	//   -ldflags "-X github.com/noegesis/noegesis/p2p.BuildVersion=0.9.1 -X github.com/noegesis/noegesis/p2p.BuildCommit=<sha>"
	// Unstamped source builds default to "0.9.1-dev" so main builds are never
	// confused with the archived v0.9.0 release binary.
	BuildVersion = "0.9.1-dev"
	// BuildCommit is the git commit SHA injected via -ldflags -X or populated
	// automatically from Go's embedded VCS build info (debug.ReadBuildInfo).
	BuildCommit = "unknown"
	// CurrentClientVersion identifies this exact node build on the P2P wire
	// (MsgHello), /api/status, and startup logs: "noegesis-node/<version>+<shortcommit>".
	CurrentClientVersion = FormatClientVersion(BuildVersion, BuildCommit)

	ErrFrameTooLarge        = errors.New("p2p: frame exceeds MaxFrameBytes")
	ErrBlockEncodedTooLarge = errors.New("p2p: locally re-encoded block exceeds local frame budget")
	ErrUnknownMsg           = errors.New("p2p: unknown wire message type")
)

func init() {
	// Prime gob type IDs deterministically before any process-dependent
	// message or disk-reload sequence runs so EncodeBlock produces an
	// identical byte length on every honest node for the same block.
	_ = gob.NewEncoder(io.Discard).Encode(ProposalMsg{Block: &WireBlock{}})
	if isUnknownCommit(BuildCommit) {
		if info, ok := debug.ReadBuildInfo(); ok {
			var rev string
			var dirty bool
			for _, s := range info.Settings {
				switch s.Key {
				case "vcs.revision":
					rev = strings.TrimSpace(s.Value)
				case "vcs.modified":
					dirty = s.Value == "true"
				}
			}
			if rev != "" {
				if dirty {
					rev += "-dirty"
				}
				BuildCommit = rev
			}
		}
	}
	CurrentClientVersion = FormatClientVersion(BuildVersion, BuildCommit)
}

func isUnknownCommit(c string) bool {
	c = strings.TrimSpace(c)
	return c == "" || strings.EqualFold(c, "unknown")
}

// ShortCommit returns a canonical compact commit identifier (12 hex chars plus
// optional "-dirty" suffix, or "unknown" when VCS metadata is unavailable).
func ShortCommit() string {
	return shortCommitString(BuildCommit)
}

func shortCommitString(commit string) string {
	c := strings.TrimSpace(commit)
	if isUnknownCommit(c) {
		return "unknown"
	}
	dirty := strings.HasSuffix(c, "-dirty")
	base := strings.TrimSuffix(c, "-dirty")
	if len(base) > 12 {
		base = base[:12]
	}
	if dirty {
		return base + "-dirty"
	}
	return base
}

// FormatClientVersion formats the wire/status client version string with
// traceable commit metadata when available (e.g. "noegesis-node/0.9.1-dev+7ce0abe").
func FormatClientVersion(version, commit string) string {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if v == "" {
		v = "0.9.1-dev"
	}
	sc := shortCommitString(commit)
	if sc == "unknown" {
		return "noegesis-node/" + v
	}
	return "noegesis-node/" + v + "+" + sc
}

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
	PolicyHash      ncrypto.Hash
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

// GetExamBundleMsg requests a canonical Layer 1 RealityBundle for Epoch
// (Epoch == 0 requests all cached epoch bundles up to MaxExamBundlesPerSync).
type GetExamBundleMsg struct {
	Epoch uint64
}

// WireExamBundle is the compact, self-verifying P2P wire representation of a
// Layer 1 RealityBundle. CanaryExam and FullExam are deterministically re-derived
// from (RawBytes, FutureBlockHash, CanaryLen) and checked against ExamRoot on receipt.
type WireExamBundle struct {
	Epoch           uint64
	CutoffUnix      int64
	FutureBlockHash ncrypto.Hash
	ExamRoot        ncrypto.Hash
	CanaryRoot      ncrypto.Hash
	SourceBytes     map[string]int
	Selected        []miner.SelectedArtifact
	RawBytes        []byte
	CanaryLen       int
}

// ExamBundleMsg carries an optional WireExamBundle (Bundle == nil indicates not found).
type ExamBundleMsg struct {
	Bundle *WireExamBundle
}

// ProposalMsg broadcasts a Wire v8 Tendermint Algorithm 1 proposal for
// (Height, Round). When ValidRound == -1, Block is a fresh candidate built for
// Round and POLPrevotes must be empty. When ValidRound >= 0 (< Round), Block is
// a locked/POL block re-proposed from ValidRound with POLPrevotes carrying
// >= QuorumPower valid prevotes at (Height, ValidRound, Block.Hash()).
type ProposalMsg struct {
	Height         uint64
	Round          uint32
	ValidRound     int64
	Block          *WireBlock
	POLPrevotes    []ledger.CommitVote
	Proposer       ncrypto.Address
	ProposerPubKey []byte
	ProposerSig    []byte
}

// BFTVoteMsg broadcasts a single validator's FIPS 204 ML-DSA-65 Tendermint
// prevote (MsgPrevote / VoteTypePrevote) or precommit (MsgPrecommit / VoteTypeCommit).
// A zero BlockHash ([32]byte{}) encodes a nil vote.
type BFTVoteMsg struct {
	Height    uint64
	Round     uint32
	VoteType  ledger.VoteType
	BlockHash ncrypto.Hash
	Vote      ledger.CommitVote
}

// NewRoundStepMsg advertises a peer's current CometBFT consensus (Height, Round, Step)
// so remote peers filter vote gossip by height and only mark votes as sent when the
// target peer is actually deciding that height (SPEC-003 §4.5.6).
type NewRoundStepMsg struct {
	Height uint64
	Round  uint32
	Step   uint8
}

func toWireExamBundle(b *miner.RealityBundle) (*WireExamBundle, error) {
	if err := miner.VerifyRealityBundleIntegrity(b); err != nil {
		return nil, err
	}
	if len(b.RawBytes) > MaxExamBundleBytes {
		return nil, fmt.Errorf("p2p: exam bundle raw bytes %d > max %d", len(b.RawBytes), MaxExamBundleBytes)
	}
	srcCopy := make(map[string]int, len(b.SourceBytes))
	for _, k := range ncrypto.SortedKeys(b.SourceBytes) {
		srcCopy[k] = b.SourceBytes[k]
	}
	selCopy := make([]miner.SelectedArtifact, len(b.Selected))
	copy(selCopy, b.Selected)
	rawCopy := make([]byte, len(b.RawBytes))
	copy(rawCopy, b.RawBytes)
	return &WireExamBundle{
		Epoch:           b.Epoch,
		CutoffUnix:      b.CutoffUnix,
		FutureBlockHash: b.FutureBlockHash,
		ExamRoot:        b.ExamRoot,
		CanaryRoot:      b.CanaryRoot,
		SourceBytes:     srcCopy,
		Selected:        selCopy,
		RawBytes:        rawCopy,
		CanaryLen:       len(b.CanaryExam.Tokens),
	}, nil
}

func fromWireExamBundle(wb *WireExamBundle) (*miner.RealityBundle, error) {
	if wb == nil {
		return nil, miner.ErrRealityBundleMismatch
	}
	if len(wb.RawBytes) < 2 || len(wb.RawBytes) > MaxExamBundleBytes {
		return nil, fmt.Errorf("%w: wire raw bytes %d out of range", miner.ErrRealityBundleMismatch, len(wb.RawBytes))
	}
	if wb.CanaryLen < 2 || wb.CanaryLen > len(wb.RawBytes) {
		return nil, fmt.Errorf("%w: wire canary len %d out of range", miner.ErrRealityBundleMismatch, wb.CanaryLen)
	}
	canary, full, err := miner.BuildPostCutoffExam(
		fmt.Sprintf("ep%d-layer1-reality", wb.Epoch),
		wb.FutureBlockHash,
		wb.RawBytes,
		wb.CanaryLen,
		len(wb.RawBytes),
	)
	if err != nil {
		return nil, err
	}
	srcCopy := make(map[string]int, len(wb.SourceBytes))
	for k, v := range wb.SourceBytes {
		srcCopy[k] = v
	}
	selCopy := make([]miner.SelectedArtifact, len(wb.Selected))
	copy(selCopy, wb.Selected)
	rawCopy := make([]byte, len(wb.RawBytes))
	copy(rawCopy, wb.RawBytes)
	b := &miner.RealityBundle{
		Epoch:           wb.Epoch,
		CutoffUnix:      wb.CutoffUnix,
		FutureBlockHash: wb.FutureBlockHash,
		ExamRoot:        wb.ExamRoot,
		CanaryRoot:      wb.CanaryRoot,
		SourceBytes:     srcCopy,
		Selected:        selCopy,
		RawBytes:        rawCopy,
		CanaryExam:      canary,
		FullExam:        full,
	}
	if err := miner.VerifyRealityBundleIntegrity(b); err != nil {
		return nil, err
	}
	return b, nil
}

// EvidenceMsg gossips verified BFT double-sign evidence directly between
// independent CometBFT EvidencePools (no sender, nonce, or fee; SPEC-003 §3.6).
type EvidenceMsg struct {
	Evidence *ledger.EquivocationEvidence
}

// TxMsg gossips a signed Fast/Slow Layer transaction (Transfer, Commit,
// BootstrapCommit, Reveal, ValidatorStake/Unstake) across all P2P peers so
// whichever rotating BFT validator proposes the next block includes it.
type TxMsg struct {
	Tx *WireTx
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
	Evidence       []*ledger.EquivocationEvidence
	ExamPayload    *ledger.BlockExamPayload
	ProposerPubKey []byte
	ProposerSig    []byte
	QC             *ledger.QuorumCertificate
}

// EncodeTx serializes a signed ledger.Tx canonically for P2P gossip and
// client-signed HTTP submission (POST /api/tx/submit).
func EncodeTx(tx *ledger.Tx) ([]byte, error) {
	wtx, err := toWireTx(tx)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(wtx); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeTx decodes a signed ledger.Tx serialized by EncodeTx.
func DecodeTx(raw []byte) (*ledger.Tx, error) {
	if len(raw) == 0 || len(raw) > MaxFrameBytes {
		return nil, fmt.Errorf("p2p: invalid tx payload size %d", len(raw))
	}
	var wtx WireTx
	if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&wtx); err != nil {
		return nil, err
	}
	return fromWireTx(&wtx)
}

func toWireTx(tx *ledger.Tx) (*WireTx, error) {
	if tx == nil {
		return nil, errors.New("p2p: nil tx")
	}
	wtx := &WireTx{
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
	return wtx, nil
}

func fromWireTx(wtx *WireTx) (*ledger.Tx, error) {
	if wtx == nil {
		return nil, errors.New("p2p: nil wire tx")
	}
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
	return tx, nil
}

func toWireBlock(b *ledger.Block) (*WireBlock, error) {
	wb := &WireBlock{
		Header:         b.Header,
		Txs:            make([]WireTx, len(b.Txs)),
		Evidence:       make([]*ledger.EquivocationEvidence, len(b.Evidence)),
		ExamPayload:    b.ExamPayload.Clone(),
		ProposerPubKey: append([]byte(nil), b.ProposerPubKey...),
		ProposerSig:    append([]byte(nil), b.ProposerSig...),
		QC:             b.QC.Clone(),
	}
	for i, tx := range b.Txs {
		wtx, err := toWireTx(tx)
		if err != nil {
			return nil, err
		}
		wb.Txs[i] = *wtx
	}
	for i, ev := range b.Evidence {
		wb.Evidence[i] = ev.Clone()
	}
	return wb, nil
}

func fromWireBlock(wb *WireBlock) (*ledger.Block, error) {
	txs := make([]*ledger.Tx, len(wb.Txs))
	for i := range wb.Txs {
		tx, err := fromWireTx(&wb.Txs[i])
		if err != nil {
			return nil, err
		}
		txs[i] = tx
	}
	var evs []*ledger.EquivocationEvidence
	if len(wb.Evidence) > 0 {
		evs = make([]*ledger.EquivocationEvidence, len(wb.Evidence))
		for i, ev := range wb.Evidence {
			evs[i] = ev.Clone()
		}
	}
	return &ledger.Block{
		Header:         wb.Header,
		Txs:            txs,
		Evidence:       evs,
		ExamPayload:    wb.ExamPayload.Clone(),
		ProposerPubKey: append([]byte(nil), wb.ProposerPubKey...),
		ProposerSig:    append([]byte(nil), wb.ProposerSig...),
		QC:             wb.QC.Clone(),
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

// CheckEncodedBlockSize includes the entire QC for sync and missing-block fetch.
func CheckEncodedBlockSize(blk *ledger.Block) (int, error) {
	return checkBlockLimit(blk, MaxEncodedBlockBytes)
}

func checkBlockLimit(blk *ledger.Block, limit int) (int, error) {
	if blk == nil {
		return 0, errors.New("p2p: nil block")
	}
	raw, err := EncodeBlock(blk)
	if err != nil {
		return 0, err
	}
	if len(raw) > limit {
		return len(raw), fmt.Errorf("%w: %d > %d bytes", ErrBlockEncodedTooLarge, len(raw), limit)
	}
	return len(raw), nil
}

// ErrTrailingBlockBytes is returned by DecodeBlockStrict when extra unread
// bytes remain in the record after decoding a single WireBlock.
var ErrTrailingBlockBytes = errors.New("p2p: trailing bytes after encoded block")

// DecodeBlock deserializes a block encoded by EncodeBlock.
func DecodeBlock(raw []byte) (*ledger.Block, error) {
	var wb WireBlock
	if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&wb); err != nil {
		return nil, err
	}
	return fromWireBlock(&wb)
}

// DecodeBlockStrict deserializes a block encoded by EncodeBlock and rejects
// any trailing unread bytes after the gob stream (used by persisted blocks.log
// readers to detect corrupted frame lengths and appended garbage).
func DecodeBlockStrict(raw []byte) (*ledger.Block, error) {
	r := bytes.NewReader(raw)
	var wb WireBlock
	if err := gob.NewDecoder(r).Decode(&wb); err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("%w: %d extra byte(s)", ErrTrailingBlockBytes, r.Len())
	}
	return fromWireBlock(&wb)
}

func encodeWireFrame(msgType byte, payload any) ([]byte, error) {
	var body bytes.Buffer
	if err := gob.NewEncoder(&body).Encode(payload); err != nil {
		return nil, err
	}
	if body.Len()+1 > MaxFrameBytes {
		return nil, ErrFrameTooLarge
	}
	raw := make([]byte, 5+body.Len())
	binary.BigEndian.PutUint32(raw[0:4], uint32(body.Len()+1))
	raw[4] = msgType
	copy(raw[5:], body.Bytes())
	return raw, nil
}

const writeProgressChunkBytes = 64 * 1024

func writeFull(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

// writeFullChunked writes buf onto conn in bounded chunks, refreshing the write
// deadline before each chunk so a continuously reading slow peer makes steady
// progress while a stalled/non-reading peer times out after idleTimeout of zero
// write progress. Any error (including partial-chunk timeout) returns
// immediately so the caller closes conn without corrupting framing.
func writeFullChunked(conn net.Conn, buf []byte, idleTimeout time.Duration) error {
	if idleTimeout <= 0 {
		idleTimeout = DefaultWriteTimeout
	}
	for len(buf) > 0 {
		chunk := buf
		if len(chunk) > writeProgressChunkBytes {
			chunk = buf[:writeProgressChunkBytes]
		}
		_ = conn.SetWriteDeadline(time.Now().Add(idleTimeout))
		n, err := conn.Write(chunk)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		buf = buf[n:]
	}
	return nil
}

func writeFrame(w io.Writer, msgType byte, payload any) error {
	raw, err := encodeWireFrame(msgType, payload)
	if err != nil {
		return err
	}
	return writeFull(w, raw)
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
	return readBoundedFrameBody(r, int(n))
}

// readFrameWithTimeout enforces separate read deadlines for waiting on the
// 4-byte frame length header vs streaming the declared payload body, stopping
// slowloris attacks where an attacker sends a 16 MiB header and stalls.
func readFrameWithTimeout(conn net.Conn, headerTimeout, payloadTimeout time.Duration) (byte, []byte, error) {
	n, err := readFrameHeader(conn, headerTimeout)
	if err != nil {
		return 0, nil, err
	}
	return readFramePayload(conn, n, payloadTimeout)
}

func readFrameHeader(conn net.Conn, headerTimeout time.Duration) (int, error) {
	if headerTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(headerTimeout))
	} else {
		_ = conn.SetReadDeadline(time.Time{})
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return 0, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > MaxFrameBytes {
		return 0, ErrFrameTooLarge
	}
	return int(n), nil
}

func readFramePayload(conn net.Conn, n int, payloadTimeout time.Duration) (byte, []byte, error) {
	if payloadTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(payloadTimeout))
	}
	return readBoundedFrameBody(conn, n)
}

// readBoundedFrameBody streams exactly n bytes without upfront MaxFrameBytes
// allocation so truncated/malicious frames declaring huge lengths cannot
// trigger OOM spikes.
func readBoundedFrameBody(r io.Reader, n int) (byte, []byte, error) {
	initCap := n
	if initCap > 64*1024 {
		initCap = 64 * 1024
	}
	buf := make([]byte, 0, initCap)
	var chunk [32 * 1024]byte
	for len(buf) < n {
		want := n - len(buf)
		if want > len(chunk) {
			want = len(chunk)
		}
		k, err := r.Read(chunk[:want])
		if k > 0 {
			buf = append(buf, chunk[:k]...)
		}
		if err != nil {
			if err == io.EOF && len(buf) == n {
				break
			}
			if err == io.EOF {
				return 0, nil, io.ErrUnexpectedEOF
			}
			return 0, nil, err
		}
	}
	return buf[0], buf[1:], nil
}
