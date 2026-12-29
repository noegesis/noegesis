package p2p

import (
	"bytes"
	"encoding/gob"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// SPEC-003 §4.5.4 and §4.5.6. Only authenticated v11 sessions use these
// messages. Keep the v10 NewRoundStep gob schema intact.
const (
	MsgVoteSetMaj23        byte = 0x15
	MsgVoteSetBits         byte = 0x16
	MaxVoteSetDedupPerPeer      = 4096
)

type VoteSetMaj23Msg struct {
	Height    uint64
	Round     uint32
	VoteType  ledger.VoteType
	BlockHash ncrypto.Hash
}

type VoteSetBitsMsg struct {
	Height    uint64
	Round     uint32
	VoteType  ledger.VoteType
	BlockHash ncrypto.Hash
	BitArray  []byte
	BitCount  uint32
}

type roundStepV11 struct {
	Height          uint64
	Round           uint32
	Step            uint8
	LastCommitRound int64
}

// Each direction has one bucket shared by both repair message types.
const repairInterval = 250 * time.Millisecond

type repairBucket struct {
	lastRefill time.Time
	tokens     int64
}

// The read loop owns the inbound bucket. The reply and announcement sets are
// shared with the gossip loop and protected by peerConn.voteMu.
type voteRepairState struct {
	repairBucket
	height    uint64
	entries   map[VoteSetMaj23Msg]uint8
	announced map[VoteSetMaj23Msg]struct{}
}

const (
	repliedMaj23 uint8 = 1 << iota
	repliedBits
	announcedMaj23
)

func (r *repairBucket) allow(now time.Time) bool {
	const burst = 16
	const interval = repairInterval
	if r.lastRefill.IsZero() {
		r.lastRefill = now
		r.tokens = burst
	}
	if elapsed := now.Sub(r.lastRefill); elapsed >= interval {
		refill := int64(elapsed / interval)
		r.tokens = min(burst, r.tokens+refill)
		r.lastRefill = r.lastRefill.Add(time.Duration(refill) * interval)
	}
	if r.tokens == 0 {
		return false
	}
	r.tokens--
	return true
}

func (pc *peerConn) claimRepair(height uint64, key VoteSetMaj23Msg, flag uint8) bool {
	pc.voteMu.Lock()
	defer pc.voteMu.Unlock()
	r := &pc.repair
	if height < r.height || (flag == announcedMaj23 && pc.prsHeight != key.Height) {
		return false
	}
	if height > r.height {
		r.height = height
		r.entries = nil
		r.announced = nil
	}
	if flag == announcedMaj23 {
		if _, ok := r.announced[key]; ok || len(r.announced) >= MaxVoteSetDedupPerPeer {
			return false
		}
		if r.announced == nil {
			r.announced = make(map[VoteSetMaj23Msg]struct{})
		}
		r.announced[key] = struct{}{}
		return true
	}
	flags, exists := r.entries[key]
	if flags&flag != 0 || (!exists && len(r.entries) >= MaxVoteSetDedupPerPeer) {
		return false
	}
	if r.entries == nil {
		r.entries = make(map[VoteSetMaj23Msg]uint8)
	}
	r.entries[key] = flags | flag
	return true
}

// The bitmap follows the governing validator order, not the order of arrival.
// A vote for another hash or round contributes neither a bit nor voting power.
func (p *PeerNode) repairVotes(key VoteSetMaj23Msg, vs *ledger.ValidatorSet) ([]byte, []BFTVoteMsg) {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.halted {
		return nil, nil
	}
	bits := make([]byte, (len(vs.Validators)+7)/8)
	var held []BFTVoteMsg
	if key.Height == p.bft.lastCommitHeight {
		// The wider archive is for equivocation detection only.
		if key.VoteType == ledger.VoteTypeCommit && key.Round == p.bft.lastCommitCommitRound && key.BlockHash == p.bft.lastCommitBlockHash {
			for i, vote := range p.bft.lastCommitVotes {
				if vote != nil && i < len(vs.Validators) {
					bits[i/8] |= 1 << (i % 8)
					held = append(held, *vote)
				}
			}
		}
		return bits, held
	}
	hr := hrKey{Height: key.Height, Round: key.Round}
	votes := p.bft.prevotes[hr]
	if key.VoteType == ledger.VoteTypeCommit {
		votes = p.bft.precommits[hr]
	}
	for i, v := range vs.Validators {
		if vote, ok := votes[v.Address]; ok && vote.BlockHash == key.BlockHash {
			bits[i/8] |= 1 << (i % 8)
			held = append(held, vote)
		}
	}
	return bits, held
}

// Handle both reply directions with one shared rate limit. A malformed reply
// cannot reserve a tuple and suppress a subsequent well-formed bitmap.
func (p *PeerNode) handleVoteRepair(pc *peerConn, typ byte, payload []byte, now time.Time) bool {
	if !pc.repair.allow(now) {
		return true
	}
	// Decode only the fixed tuple before checking the window and reply cap.
	// A gob decoder skips fields absent from its destination, including BitArray.
	var key VoteSetMaj23Msg
	// The v11 committee is capped at 256. A 32-byte bitmap, the tuple
	// and their gob descriptors fit within this bound even at maximum values.
	if len(payload) > 512 || gob.NewDecoder(bytes.NewReader(payload)).Decode(&key) != nil {
		return true
	}
	if key.Round > ledger.MaxBFTRound || (key.VoteType != ledger.VoteTypePrevote && key.VoteType != ledger.VoteTypeCommit) {
		return true
	}
	p.chainMu.RLock()
	current := p.heightLocked() + 1
	p.chainMu.RUnlock()
	if key.Height == 0 || key.Height < current-1 || key.Height > current+1 {
		return false
	}
	pc.voteMu.Lock()
	_, known := pc.repair.entries[key]
	full := current == pc.repair.height && !known && len(pc.repair.entries) >= MaxVoteSetDedupPerPeer
	pc.voteMu.Unlock()
	if full {
		return false
	}
	var vs *ledger.ValidatorSet
	if key.Height == current {
		var tip uint64
		vs, tip, _, _ = p.activeConsensusContext()
		if tip+1 != current {
			return false
		}
	} else {
		p.chainMu.RLock()
		if rt := p.syncRuntimeV11(); rt != nil && p.heightLocked()+1 == current {
			if key.Height == current+1 {
				vs = rt.state.State.Committee.NextValidators
			} else {
				vs, _ = rt.state.State.Committee.ValidatorSetAtHeight(key.Height)
			}
		} else if rt == nil && p.heightLocked()+1 == current {
			if key.Height == current+1 {
				vs = p.Chain.NextValidators()
			} else {
				vs = p.Chain.ValidatorSetAtHeight(key.Height)
			}
		}
		p.chainMu.RUnlock()
	}
	if vs == nil {
		return false
	}
	msg := VoteSetBitsMsg{Height: key.Height, Round: key.Round, VoteType: key.VoteType, BlockHash: key.BlockHash}
	count := len(vs.Validators)
	flag := repliedMaj23
	if typ == MsgVoteSetBits {
		if gob.NewDecoder(bytes.NewReader(payload)).Decode(&msg) != nil || msg.BitCount != uint32(count) || len(msg.BitArray) != (count+7)/8 {
			return true
		}
		flag = repliedBits
	}
	if !pc.claimRepair(current, key, flag) {
		return false
	}
	bits, held := p.repairVotes(key, vs)
	if bits == nil {
		return false
	}
	if typ == MsgVoteSetMaj23 {
		msg.BitArray, msg.BitCount = bits, uint32(count)
		_ = pc.send(MsgVoteSetBits, msg)
		return false
	}
	voteType := MsgPrevote
	if key.VoteType == ledger.VoteTypeCommit {
		voteType = MsgPrecommit
	}
	next := 0
	for i := range vs.Validators {
		mask := byte(1 << (i % 8))
		if bits[i/8]&mask == 0 {
			continue
		}
		vote := held[next]
		next++
		if msg.BitArray[i/8]&mask == 0 {
			// A repair request supersedes an earlier optimistic send claim.
			_ = pc.send(voteType, vote)
		}
	}
	return false
}

func (p *PeerNode) announceVoteMajority(key VoteSetMaj23Msg) {
	vs, tip, _, _ := p.activeConsensusContext()
	if vs == nil || key.Height != tip+1 {
		return
	}
	p.bftMu.Lock()
	logs := p.bft.prevotes
	if key.VoteType == ledger.VoteTypeCommit {
		logs = p.bft.precommits
	}
	power := p.votePowerForHashLocked(vs, logs, key.Height, key.Round, key.BlockHash)
	p.bftMu.Unlock()
	if power < vs.QuorumPower() {
		return
	}
	for _, pc := range p.connectedPeers(nil) {
		if pc.session == nil || !pc.claimRepair(tip+1, key, announcedMaj23) {
			continue
		}
		onDrop := func() {
			pc.voteMu.Lock()
			defer pc.voteMu.Unlock()
			if pc.repair.height == key.Height {
				delete(pc.repair.announced, key)
			}
		}
		if err := pc.sendWithOnDrop(MsgVoteSetMaj23, key, onDrop); err != nil {
			onDrop()
		}
	}
}

func (p *PeerNode) roundStepForV11(nrs NewRoundStepMsg) roundStepV11 {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	lastRound := int64(-1)
	if nrs.Height > 1 && p.bft.lastCommitHeight == nrs.Height-1 {
		lastRound = int64(p.bft.lastCommitCommitRound)
	}
	return roundStepV11{nrs.Height, nrs.Round, nrs.Step, lastRound}
}

func (p *PeerNode) pushLastCommitV11(pc *peerConn, h uint64) {
	p.bftMu.Lock()
	if p.bft.halted || p.bft.lastCommitHeight != h {
		p.bftMu.Unlock()
		return
	}
	votes := append([]*BFTVoteMsg(nil), p.bft.lastCommitVotes...)
	p.bftMu.Unlock()
	for i, vote := range votes {
		if vote == nil || !pc.tryClaimLastCommitVoteSend(h, i, len(votes)) {
			continue
		}
		onDrop := func() { pc.unclaimLastCommitVoteSend(h, i) }
		if err := pc.sendWithOnDrop(MsgPrecommit, *vote, onDrop); err != nil {
			onDrop()
		}
	}
}

// Start with the peer's own round. A later round needs enough distinct
// senders to justify a Tendermint skip. Bound the scan by the highest observed round.
func (p *PeerNode) collectPeerVotesV11(pc *peerConn, vs *ledger.ValidatorSet, height uint64) []outboundBFTMsg {
	peer := pc.peerRoundState()
	if peer.Height != height {
		return nil
	}
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.halted || p.bft.height != height || peer.Round > ledger.MaxBFTRound {
		return nil
	}
	rounds := []uint32{peer.Round}
	for r := peer.Round + 1; r <= p.bft.maxRoundSeen; r++ {
		if p.senderPowerForRoundLocked(vs, height, r) >= vs.SkipPower() {
			rounds = append(rounds, r)
		}
	}
	var result []outboundBFTMsg
	for _, round := range rounds {
		hr := hrKey{Height: height, Round: round}
		for _, v := range vs.Validators {
			if vm, ok := p.bft.prevotes[hr][v.Address]; ok {
				result = append(result, outboundBFTMsg{msgType: MsgPrevote, vote: vm})
			}
			if vm, ok := p.bft.precommits[hr][v.Address]; ok {
				result = append(result, outboundBFTMsg{msgType: MsgPrecommit, vote: vm})
			}
		}
	}
	return result
}
