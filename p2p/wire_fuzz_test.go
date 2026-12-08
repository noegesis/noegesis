package p2p

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"testing"
)

// FuzzReadFrame verifies readFrame never panics and never performs an
// unbounded upfront allocation on arbitrary untrusted wire inputs.
func FuzzReadFrame(f *testing.F) {
	var okHdr [6]byte
	binary.BigEndian.PutUint32(okHdr[0:4], 2)
	okHdr[4] = MsgHello
	okHdr[5] = 0x42
	f.Add(okHdr[:])

	var hugeHdr [5]byte
	binary.BigEndian.PutUint32(hugeHdr[0:4], MaxFrameBytes)
	hugeHdr[4] = MsgBlock
	f.Add(hugeHdr[:])

	var overHdr [5]byte
	binary.BigEndian.PutUint32(overHdr[0:4], MaxFrameBytes+1)
	overHdr[4] = MsgTx
	f.Add(overHdr[:])

	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = readFrame(bytes.NewReader(data))
	})
}

// FuzzDecodeWirePayloads exercises gob deserialization and structural
// validation across all untrusted P2P wire message decoders to ensure malformed
// inputs never panic.
func FuzzDecodeWirePayloads(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xff, 0x81, 0x03, 0x01, 0x01, 0x08, 0x48, 0x65, 0x6c, 0x6c, 0x6f})
	f.Add(bytes.Repeat([]byte{0x7f}, 128))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256*1024 {
			return
		}
		_, _ = DecodeTx(data)
		_, _ = DecodeBlock(data)

		var h HelloMsg
		_ = gob.NewDecoder(bytes.NewReader(data)).Decode(&h)

		var gb GetBlocksMsg
		_ = gob.NewDecoder(bytes.NewReader(data)).Decode(&gb)

		var pm PeersMsg
		if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&pm); err == nil {
			for i, a := range pm.Addrs {
				if i >= MaxPEXShare {
					break
				}
				_, _ = ValidatePeerAddr(a)
			}
		}

		var em ExamBundleMsg
		if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&em); err == nil && em.Bundle != nil {
			_, _ = fromWireExamBundle(em.Bundle)
		}

		var prop ProposalMsg
		_ = gob.NewDecoder(bytes.NewReader(data)).Decode(&prop)

		var vm VoteMsg
		_ = gob.NewDecoder(bytes.NewReader(data)).Decode(&vm)

		var vc ViewChangeMsg
		_ = gob.NewDecoder(bytes.NewReader(data)).Decode(&vc)
	})
}
