package p2p

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
)

const (
	MsgHelloAuthV11        byte = 0x14
	MaxHandshakeFrameBytes      = 16 * 1024
	handshakeContextV11         = "noegesis/v1/sig/p2p-handshake"
	authDomainRV11              = "noegesis/v1/p2p-sts-auth-r"
	authDomainIV11              = "noegesis/v1/p2p-sts-auth-i"
)

var (
	ErrHandshakeV11         = errors.New("p2p: v11 handshake failed")
	ErrHandshakeRejected    = fmt.Errorf("%w: p2p: hello rejected", ErrHandshakeV11)
	ErrPeerIdentityMismatch = errors.New("p2p: unexpected peer identity")
	ErrHandshakeAuth        = errors.New("p2p: handshake authentication failed")
	ErrHandshakeProtocol    = errors.New("p2p: invalid handshake frame")
	ErrHandshakeTimeout     = errors.New("p2p: handshake timeout")
	ErrHandshakeClosed      = fmt.Errorf("%w: peer closed during handshake", ErrHandshakeV11)

	// Each field error retains the common Hello rejection category.
	ErrRejectNetworkID       = fmt.Errorf("%w: NetworkID", ErrHandshakeRejected)
	ErrRejectProtocolVersion = fmt.Errorf("%w: ProtocolVersion", ErrHandshakeRejected)
	ErrRejectPolicyHash      = fmt.Errorf("%w: PolicyHash", ErrHandshakeRejected)
	ErrRejectGenesisHash     = fmt.Errorf("%w: GenesisHash", ErrHandshakeRejected)
	ErrRejectNodePubKey      = fmt.Errorf("%w: NodePubKey", ErrHandshakeRejected)
	ErrRejectEphKEMPub       = fmt.Errorf("%w: EphKEMPub", ErrHandshakeRejected)
	ErrRejectEphXPub         = fmt.Errorf("%w: EphXPub", ErrHandshakeRejected)
)

// HelloMsgV11 carries both the negotiation parameters and ephemeral keys.
// Its public key identifies the peer only after authentication (SPEC-003 §4.2).
type HelloMsgV11 struct {
	NetworkID       string
	ProtocolVersion uint32
	MinPeerVersion  uint32
	ClientVersion   string
	ListenAddr      string
	PolicyHash      ncrypto.Hash
	GenesisHash     ncrypto.Hash
	Height          uint64
	NodePubKey      []byte
	Nonce           [32]byte
	EphXPub         [32]byte
	EphKEMPub       []byte
}

// HelloAuthMsgV11 carries a role-bound signature and, only from R, the KEM ciphertext.
type HelloAuthMsgV11 struct {
	KEMCiphertext []byte
	Signature     []byte
}

// HandshakeConfigV11 supplies one connection's local identity and advertised state.
type HandshakeConfigV11 struct {
	Identity        *ncrypto.KeyPair
	NetworkID       string
	ProtocolVersion uint32
	MinPeerVersion  uint32
	ClientVersion   string
	ListenAddr      string
	PolicyHash      ncrypto.Hash
	GenesisHash     ncrypto.Hash
	Height          uint64
	ExpectedPeerID  *ncrypto.Address // Initiator only.
	Timeout         time.Duration    // Zero selects DefaultHandshakeTimeout.
}

// canonicalHelloBytesV11 encodes the signed fields independently of gob (§4.2 #3).
func canonicalHelloBytesV11(h HelloMsgV11) []byte {
	var b []byte
	field := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	field([]byte(h.NetworkID))
	b = binary.BigEndian.AppendUint32(b, h.ProtocolVersion)
	b = binary.BigEndian.AppendUint32(b, h.MinPeerVersion)
	field([]byte(h.ClientVersion))
	field([]byte(h.ListenAddr))
	b = append(b, h.PolicyHash[:]...)
	b = append(b, h.GenesisHash[:]...)
	b = binary.BigEndian.AppendUint64(b, h.Height)
	field(h.NodePubKey)
	b = append(b, h.Nonce[:]...)
	b = append(b, h.EphXPub[:]...)
	field(h.EphKEMPub)
	return b
}

func transcriptHashV11(i, r HelloMsgV11, ct []byte) ncrypto.Hash {
	return ncrypto.DomainHashFields("noegesis/v1/p2p-sts-transcript", canonicalHelloBytesV11(i), canonicalHelloBytesV11(r), ct)
}

func deriveKeysV11(x, kem []byte, transcript ncrypto.Hash) (i2r, r2i []byte, err error) {
	ikm := make([]byte, 0, 64)
	ikm = append(ikm, x...)
	ikm = append(ikm, kem...)
	i2r, err = hkdf.Key(sha256.New, ikm, transcript[:], "noegesis/v1/p2p-aead-i2r", 32)
	if err != nil {
		return nil, nil, err
	}
	r2i, err = hkdf.Key(sha256.New, ikm, transcript[:], "noegesis/v1/p2p-aead-r2i", 32)
	return i2r, r2i, err
}

func authMessageV11(domain string, transcript ncrypto.Hash) ncrypto.Hash {
	return ncrypto.DomainHash(domain, transcript[:])
}

func writeHandshakeV11(w io.Writer, typ byte, msg any) error {
	raw, err := encodeWireFrame(typ, msg)
	if err != nil {
		return err
	}
	if len(raw)-4 > MaxHandshakeFrameBytes {
		return ErrFrameTooLarge
	}
	return writeFull(w, raw)
}

// The length includes the type byte. Reject an unexpected type before
// waiting for any of its gob payload.
func readHandshakeV11(r io.Reader, want byte, msg any) error {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 || n > MaxHandshakeFrameBytes {
		return fmt.Errorf("%w: handshake length %d", ErrFrameTooLarge, n)
	}
	var typ [1]byte
	if _, err := io.ReadFull(r, typ[:]); err != nil {
		return err
	}
	if typ[0] != want {
		return fmt.Errorf("expected frame %#x, received %#x", want, typ[0])
	}
	raw := make([]byte, n-1)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	b := bytes.NewReader(raw)
	if err := gob.NewDecoder(b).Decode(msg); err != nil {
		// The declared frame is complete. EOF here is from gob, not the socket.
		return fmt.Errorf("%w: decode: %w", ErrHandshakeProtocol, err)
	}
	if b.Len() != 0 {
		return errors.New("trailing handshake bytes")
	}
	return nil
}

func validateHelloV11(cfg HandshakeConfigV11, h HelloMsgV11, initiator bool) (*ecdh.PublicKey, *mlkem.EncapsulationKey768, error) {
	switch {
	case h.NetworkID != cfg.NetworkID:
		return nil, nil, ErrRejectNetworkID
	case h.ProtocolVersion < cfg.MinPeerVersion:
		return nil, nil, ErrRejectProtocolVersion
	case h.PolicyHash != cfg.PolicyHash:
		return nil, nil, ErrRejectPolicyHash
	case h.GenesisHash != cfg.GenesisHash:
		return nil, nil, ErrRejectGenesisHash
	case len(h.NodePubKey) != ncrypto.PublicKeySize:
		return nil, nil, ErrRejectNodePubKey
	}
	var ek *mlkem.EncapsulationKey768
	if initiator {
		if len(h.EphKEMPub) != 0 {
			return nil, nil, fmt.Errorf("%w: unexpected responder key", ErrRejectEphKEMPub)
		}
	} else {
		if len(h.EphKEMPub) != mlkem.EncapsulationKeySize768 {
			return nil, nil, fmt.Errorf("%w length: %d", ErrRejectEphKEMPub, len(h.EphKEMPub))
		}
		var err error
		ek, err = mlkem.NewEncapsulationKey768(h.EphKEMPub)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrRejectEphKEMPub, err)
		}
	}
	pub, err := ecdh.X25519().NewPublicKey(h.EphXPub[:])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrRejectEphXPub, err)
	}
	if initiator && cfg.ExpectedPeerID != nil && ncrypto.AddressFromPublicKey(h.NodePubKey) != *cfg.ExpectedPeerID {
		return nil, nil, ErrPeerIdentityMismatch
	}
	return pub, ek, nil
}

// HandshakeInitiatorV11 establishes an outbound session. Test-only until item 22.
func HandshakeInitiatorV11(conn net.Conn, cfg HandshakeConfigV11) (*SessionV11, error) {
	return handshakeV11(conn, cfg, true)
}

// HandshakeResponderV11 establishes an inbound session. Test-only until item 22.
func HandshakeResponderV11(conn net.Conn, cfg HandshakeConfigV11) (*SessionV11, error) {
	return handshakeV11(conn, cfg, false)
}

// handshakeV11 owns the deadline, failure classification and connection lifetime.
// A transport close is distinct from a violation in an already received frame.
func handshakeV11(conn net.Conn, cfg HandshakeConfigV11, initiator bool) (session *SessionV11, err error) {
	defer func() {
		if err == nil {
			return
		}
		if conn != nil {
			_ = conn.Close()
		}
		var ne net.Error
		switch {
		case errors.As(err, &ne) && ne.Timeout():
			err = fmt.Errorf("%w: %w", ErrHandshakeTimeout, err)
		case errors.Is(err, ErrHandshakeRejected), errors.Is(err, ErrPeerIdentityMismatch), errors.Is(err, ErrHandshakeAuth), errors.Is(err, ErrHandshakeProtocol):
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), isHandshakeReset(err):
			err = fmt.Errorf("%w: %w", ErrHandshakeClosed, err)
		default:
			err = fmt.Errorf("%w: %w", ErrHandshakeProtocol, err)
		}
		if !errors.Is(err, ErrHandshakeV11) {
			err = fmt.Errorf("%w: %w", ErrHandshakeV11, err)
		}
	}()
	if conn == nil || cfg.Identity == nil || cfg.Identity.PrivateKey == nil || cfg.Identity.PublicKey == nil || (!initiator && cfg.ExpectedPeerID != nil) {
		return nil, fmt.Errorf("%w: invalid configuration", ErrHandshakeRejected)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultHandshakeTimeout
	}
	if err = conn.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		return nil, err
	}
	local := HelloMsgV11{
		NetworkID: cfg.NetworkID, ProtocolVersion: cfg.ProtocolVersion, MinPeerVersion: cfg.MinPeerVersion,
		ClientVersion: cfg.ClientVersion, ListenAddr: cfg.ListenAddr, PolicyHash: cfg.PolicyHash,
		GenesisHash: cfg.GenesisHash, Height: cfg.Height, NodePubKey: cfg.Identity.PublicKeyBytes(),
	}
	if _, err = rand.Read(local.Nonce[:]); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	copy(local.EphXPub[:], x.PublicKey().Bytes())
	var dk *mlkem.DecapsulationKey768
	if initiator {
		dk, err = mlkem.GenerateKey768()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
		}
		local.EphKEMPub = dk.EncapsulationKey().Bytes()
	}

	// Both peers send first, including on unbuffered connections. On error
	// unblock the other half of the exchange and join its goroutine.
	sent := make(chan error, 1)
	go func() {
		e := writeHandshakeV11(conn, MsgHello, local)
		sent <- e
		if e != nil {
			_ = conn.Close()
		}
	}()
	var remote HelloMsgV11
	var pub *ecdh.PublicKey
	var ek *mlkem.EncapsulationKey768
	readErr := readHandshakeV11(conn, MsgHello, &remote)
	if readErr == nil {
		// Reject invalid peers even if they never consume our own Hello.
		pub, ek, readErr = validateHelloV11(cfg, remote, initiator)
	}
	if readErr != nil {
		_ = conn.Close()
	}
	writeErr := <-sent
	if readErr != nil {
		var ne net.Error
		// A failed writer closes the socket to wake the reader. Keep the
		// original write error when that local close is all the reader saw.
		if (errors.As(writeErr, &ne) && ne.Timeout()) || (writeErr != nil && errors.Is(readErr, net.ErrClosed)) {
			return nil, writeErr
		}
		return nil, readErr
	}
	if writeErr != nil {
		return nil, writeErr
	}
	var i2r, r2i []byte
	if initiator {
		i2r, r2i, err = finishInitiatorV11(conn, cfg.Identity, local, remote, x, pub, dk)
	} else {
		i2r, r2i, err = finishResponderV11(conn, cfg.Identity, remote, local, x, pub, ek)
	}
	if err != nil {
		return nil, err
	}
	session, err = newSessionV11(conn, remote, initiator, i2r, r2i)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return session, nil
}

func finishResponderV11(conn net.Conn, id *ncrypto.KeyPair, i, r HelloMsgV11, x *ecdh.PrivateKey, pub *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
	ss, err := x.ECDH(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	kem, ct := ek.Encapsulate()
	th := transcriptHashV11(i, r, ct)
	i2r, r2i, err := deriveKeysV11(ss, kem, th)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	msg := authMessageV11(authDomainRV11, th)
	sig, err := id.SignDeterministic(handshakeContextV11, msg[:])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	if err := writeHandshakeV11(conn, MsgHelloAuthV11, HelloAuthMsgV11{KEMCiphertext: ct, Signature: sig}); err != nil {
		return nil, nil, err
	}
	var reply HelloAuthMsgV11
	if err := readHandshakeV11(conn, MsgHelloAuthV11, &reply); err != nil {
		return nil, nil, err
	}
	if len(reply.KEMCiphertext) != 0 {
		return nil, nil, fmt.Errorf("%w: unexpected initiator ciphertext", ErrHandshakeAuth)
	}
	msg = authMessageV11(authDomainIV11, th)
	if err := ncrypto.Verify(i.NodePubKey, handshakeContextV11, msg[:], reply.Signature); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	return i2r, r2i, nil
}

func finishInitiatorV11(conn net.Conn, id *ncrypto.KeyPair, i, r HelloMsgV11, x *ecdh.PrivateKey, pub *ecdh.PublicKey, dk *mlkem.DecapsulationKey768) ([]byte, []byte, error) {
	var auth HelloAuthMsgV11
	if err := readHandshakeV11(conn, MsgHelloAuthV11, &auth); err != nil {
		return nil, nil, err
	}
	if len(auth.KEMCiphertext) != mlkem.CiphertextSize768 {
		return nil, nil, fmt.Errorf("%w: invalid responder ciphertext length", ErrHandshakeAuth)
	}
	ss, err := x.ECDH(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	kem, err := dk.Decapsulate(auth.KEMCiphertext)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	th := transcriptHashV11(i, r, auth.KEMCiphertext)
	msg := authMessageV11(authDomainRV11, th)
	if err := ncrypto.Verify(r.NodePubKey, handshakeContextV11, msg[:], auth.Signature); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	i2r, r2i, err := deriveKeysV11(ss, kem, th)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	msg = authMessageV11(authDomainIV11, th)
	sig, err := id.SignDeterministic(handshakeContextV11, msg[:])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHandshakeAuth, err)
	}
	if err := writeHandshakeV11(conn, MsgHelloAuthV11, HelloAuthMsgV11{Signature: sig}); err != nil {
		return nil, nil, err
	}
	return i2r, r2i, nil
}
