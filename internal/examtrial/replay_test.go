// Package examtrial is a test-only replay of SPEC-003 §3.7 and SPEC-004
// §§2–5. Nothing here is a wire type, a transaction handler or a block rule.
// Inputs are observations after envelope verification and phase timing checks.
// No balance, supply, vote or on-chain state is changed.
package examtrial

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/bits"
	"slices"

	nc "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/protocol"
)

type window struct {
	epoch, start, commit, data, exam uint64
	dataBlock                        nc.Hash
}

type observation struct {
	epoch, height uint64
	sender        nc.Address
}

type commitment struct {
	observation
	digest nc.Hash
}
type reveal struct {
	observation
	secret [32]byte
}

type beaconResult struct {
	seed     nc.Hash
	withheld []nc.Address // ordered penalty obligations, no ledger slashing
}

func be64(x uint64) []byte { return binary.BigEndian.AppendUint64(nil, x) }
func commitmentHash(epoch uint64, a nc.Address, s [32]byte) nc.Hash {
	return nc.DomainHash("noegesis/v1/beacon-commit", be64(epoch), a[:], s[:])
}

func (w window) beacon(committee []nc.Address, commits []commitment, reveals []reveal) (beaconResult, error) {
	active := make(map[nc.Address]bool)
	for _, a := range committee {
		active[a] = true
	}
	hashes := make(map[nc.Address]nc.Hash)
	for _, c := range commits {
		_, dup := hashes[c.sender]
		if c.epoch != w.epoch || c.height < w.start || c.height > w.commit || !active[c.sender] || dup {
			return beaconResult{}, errors.New("invalid beacon commitment")
		}
		hashes[c.sender] = c.digest
	}
	var xor [32]byte
	for _, r := range reveals {
		h, ok := hashes[r.sender]
		if !ok || r.epoch != w.epoch || r.height <= w.data || r.height > w.exam || h != commitmentHash(w.epoch, r.sender, r.secret) {
			return beaconResult{}, errors.New("invalid beacon reveal")
		}
		delete(hashes, r.sender)
		for i, b := range r.secret {
			xor[i] ^= b
		}
	}
	result := beaconResult{seed: nc.DomainHash("noegesis/v1/exam-seed", be64(w.epoch), xor[:], w.dataBlock[:])}
	for _, c := range commits {
		if _, ok := hashes[c.sender]; ok {
			result.withheld = append(result.withheld, c.sender)
		}
	}
	slices.SortFunc(result.withheld, func(a, b nc.Address) int { return bytes.Compare(a[:], b[:]) })
	return result, nil
}

type ticket struct {
	epoch  uint64
	sender nc.Address
	hash   nc.Hash
	nonce  uint64
}

type contribution struct {
	observation
	content, meta []byte
	hash          nc.Hash
	fee           uint64
	pow           *ticket
}

func documentHash(b []byte) nc.Hash { return nc.DomainHash("noegesis/v1/examdoc", b) }

func (d contribution) funded(p protocol.ExamOracleParams, supply uint64) bool {
	kib := (uint64(len(d.content)) + 1023) / 1024
	if d.pow == nil {
		hi, lo := bits.Mul64(kib, p.DataFeePerKiB)
		return hi == 0 && d.fee >= lo
	}
	t := d.pow
	if supply >= p.GenesisBootstrapThresholdNoets || d.fee != 0 || t.epoch != d.epoch || t.sender != d.sender || t.hash != d.hash {
		return false
	}
	digest := nc.DomainHash("noegesis/v1/examdata-pow", be64(t.epoch), t.sender[:], t.hash[:], be64(t.nonce))
	var zeros uint64
	for _, b := range digest {
		zeros += uint64(bits.LeadingZeros8(b))
		if b != 0 {
			break
		}
	}
	return zeros >= uint64(p.DataPowBitsPerKiB)*kib
}

type selection struct {
	docs       []contribution
	canary     int
	size, fees uint64
	senders    int
	sufficient bool
}

// history maps content hashes to their last accepted epoch. Supply is a
// fixture constant across these blocks. Reject the entire transcript on any
// invalid observation, even if that document would not have been sampled.
func (w window) selectL1(seed nc.Hash, history map[nc.Hash]uint64, pool []contribution, supply uint64) (selection, error) {
	p := protocol.DefaultExamOracleParams()
	byHash := make(map[nc.Hash]contribution)
	counts := make(map[nc.Address]uint32)
	blocks := make(map[uint64]uint64)
	candidates := make([]protocol.WeightedDocCandidate, 0, len(pool))
	var result selection
	for _, d := range pool {
		n := uint64(len(d.content))
		if d.epoch != w.epoch || d.height <= w.commit || d.height > w.data {
			return selection{}, errors.New("wrong data window")
		}
		if n < p.MinDocBytes || n > p.MaxDocBytes || len(d.meta) > 256 || d.hash != documentHash(d.content) {
			return selection{}, errors.New("bad document")
		}
		if _, dup := byHash[d.hash]; dup {
			return selection{}, errors.New("duplicate in pool")
		}
		if prev, ok := history[d.hash]; ok && (prev >= w.epoch || w.epoch-prev <= p.DedupEpochs) {
			return selection{}, errors.New("recent duplicate")
		}
		if counts[d.sender] >= p.MaxDocsPerSender || n > p.MaxExamDataBytesPerBlock-blocks[d.height] {
			return selection{}, errors.New("pool limit")
		}
		if !d.funded(p, supply) {
			return selection{}, errors.New("missing fee or invalid ticket")
		}
		sum, carry := bits.Add64(result.fees, d.fee, 0)
		if carry != 0 {
			return selection{}, errors.New("fee tally overflow")
		}
		result.fees = sum
		counts[d.sender]++
		blocks[d.height] += n
		byHash[d.hash] = d
		candidates = append(candidates, protocol.WeightedDocCandidate{ContentHash: d.hash, Weight: n})
	}
	slices.SortFunc(candidates, func(a, b protocol.WeightedDocCandidate) int { return bytes.Compare(a.ContentHash[:], b.ContentHash[:]) })
	ranked, err := protocol.RankWeightedDocs(seed, candidates)
	if err != nil {
		return selection{}, err
	}
	limit := p.TargetL1Bytes * p.MaxSenderShareBps / 10000
	used := make(map[nc.Address]uint64)
	for _, key := range ranked {
		d := byHash[key.ContentHash]
		if key.Weight > limit-used[d.sender] {
			continue
		}
		if result.size < p.TargetCanaryBytes {
			result.canary++
		}
		used[d.sender] += key.Weight
		result.size += key.Weight
		d.content = bytes.Clone(d.content)
		d.meta = nil // informational only
		result.docs = append(result.docs, d)
		if result.size >= p.TargetL1Bytes {
			break
		}
	}
	result.senders = len(used)
	result.sufficient = result.size >= p.MinL1Bytes && result.senders >= int(p.MinDistinctSenders)
	return result, nil
}
