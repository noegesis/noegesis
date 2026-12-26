package p2p

import (
	"bytes"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/protocol"
)

// CometBFT Proposer-Based Timestamps (PBTS) validator-side timeliness bounds.
// Enforced strictly in p2p/ prevote decisions on fresh proposals (ValidRound == -1),
// NEVER inside ledger.applyBlock (SPEC-003 §3.5 & §4.5).
const (
	DefaultPBTSPrecision = 5 * time.Second
	DefaultPBTSMsgDelay  = 10 * time.Second

	// Tendermint Algorithm 1 round liveness timeouts (SPEC-003 §4.5.5).
	DefaultTimeoutPropose   = 3 * time.Second
	DefaultTimeoutPrevote   = 1 * time.Second
	DefaultTimeoutPrecommit = 1 * time.Second
	DefaultTimeoutDelta     = 500 * time.Millisecond
)

// ErrFatalConsensusCommit is raised when a block that already obtained +2/3
// BFT precommits fails local ApplyBlock (CometBFT unrecoverable halt, Round-8 P0 #1).
// Matches errors.Is(err, ErrFatalConsensusStop) via fatalSentinelError (Round-13 P0 #1).
var ErrFatalConsensusCommit error = fatalSentinelError{msg: "p2p: fatal unrecoverable error applying +2/3 committed BFT block"}

// IsProposalTimestampTimely evaluates the CometBFT PBTS timeliness predicate
// (https://github.com/cometbft/cometbft/blob/main/spec/consensus/proposer-based-timestamp/README.md):
//
//	localNowUnix - precisionSec - msgDelaySec <= proposalTs <= localNowUnix + precisionSec
//
// Applied ONLY to fresh proposals (ValidRound == -1). POL re-proposals
// (ValidRound >= 0) bypass timeliness so a locked value with an older timestamp
// can still finalize after a proposer crash or network stall.
func IsProposalTimestampTimely(proposalTs, localNowUnix, precisionSec, msgDelaySec int64) bool {
	return proposalTs >= localNowUnix-precisionSec-msgDelaySec && proposalTs <= localNowUnix+precisionSec
}

func (p *PeerNode) pbtsPrecisionSec() int64 {
	d := p.PBTSPrecision
	if d <= 0 {
		d = DefaultPBTSPrecision
	}
	return int64(d / time.Second)
}

func (p *PeerNode) pbtsMsgDelaySec() int64 {
	d := p.PBTSMsgDelay
	if d <= 0 {
		d = DefaultPBTSMsgDelay
	}
	return int64(d / time.Second)
}

func (p *PeerNode) isProposalTimestampTimely(proposalTs int64) bool {
	if p.DisablePBTSClock {
		return true
	}
	nowFn := p.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	return IsProposalTimestampTimely(proposalTs, nowFn().Unix(), p.pbtsPrecisionSec(), p.pbtsMsgDelaySec())
}

func (p *PeerNode) timeoutProposeDuration(round uint32) time.Duration {
	base := p.TimeoutPropose
	if base <= 0 {
		base = DefaultTimeoutPropose
	}
	delta := p.TimeoutDelta
	if delta <= 0 {
		delta = DefaultTimeoutDelta
	}
	return base + time.Duration(round)*delta
}

func (p *PeerNode) timeoutPrevoteDuration(round uint32) time.Duration {
	base := p.TimeoutPrevote
	if base <= 0 {
		base = DefaultTimeoutPrevote
	}
	delta := p.TimeoutDelta
	if delta <= 0 {
		delta = DefaultTimeoutDelta
	}
	return base + time.Duration(round)*delta
}

func (p *PeerNode) timeoutPrecommitDuration(round uint32) time.Duration {
	base := p.TimeoutPrecommit
	if base <= 0 {
		base = DefaultTimeoutPrecommit
	}
	delta := p.TimeoutDelta
	if delta <= 0 {
		delta = DefaultTimeoutDelta
	}
	return base + time.Duration(round)*delta
}

var (
	ErrNoValidatorKey = errors.New("p2p: node has no local BFT validator key configured")
	ErrQuorumTimeout  = errors.New("p2p: timed out waiting for 2/3+ BFT precommit quorum over P2P")
)

type bftStep uint8

const (
	StepPropose   bftStep = 0
	StepPrevote   bftStep = 1
	StepPrecommit bftStep = 2
)

type hrKey struct {
	Height uint64
	Round  uint32
}

type storedProposal struct {
	v11           *proposalMsgV11
	Msg           *ProposalMsg
	Block         *ledger.Block
	BlockHash     ncrypto.Hash
	Valid         bool
	Timely        bool
	POLVerified   bool
	POLValSetHash ncrypto.Hash
}

type outboundBFTMsg struct {
	msgType byte
	vote    BFTVoteMsg
}

type bftState struct {
	blocksV11    map[ncrypto.Hash]*wireBlockV11
	validHashV11 ncrypto.Hash
	validatorKey *ncrypto.KeyPair
	signState    *SignStateStore
	halted       bool

	// Per-height Tendermint Algorithm 1 state (arXiv:1807.04938v3, lines 1-9)
	height          uint64
	round           uint32
	step            bftStep
	maxRoundSeen    uint32
	lockedValue     *ledger.Block
	lockedRound     int64
	lockedBlockHash ncrypto.Hash
	validValue      *ledger.Block
	validRound      int64
	validPOL        []ledger.CommitVote

	// Per-round "first time" trigger guards
	lockedInRound             map[uint32]bool
	prevoteTimeoutScheduled   map[uint32]bool
	precommitTimeoutScheduled map[uint32]bool
	proposeTimeoutScheduled   map[uint32]bool

	// Active liveness timers (strictly in p2p/, never on ledger applyBlock)
	proposeTimer   *time.Timer
	prevoteTimer   *time.Timer
	precommitTimer *time.Timer

	// Timer callback shutdown tracking (guarded strictly by p.bftMu):
	// PeerNode.Close sets timersClosed=true, stops pending timers, and if
	// activeTimerCallbacks > 0 waits (without holding bftMu/chainMu) on
	// timerCallbacksDone until all already-running timer callbacks return.
	timersClosed         bool
	activeTimerCallbacks int
	timerCallbacksDone   chan struct{}

	// Per-height message logs
	proposalsByHR         map[hrKey]*storedProposal
	blocksByHash          map[ncrypto.Hash]*ledger.Block
	prevotes              map[hrKey]map[ncrypto.Address]BFTVoteMsg
	precommits            map[hrKey]map[ncrypto.Address]BFTVoteMsg
	roundSenders          map[hrKey]map[ncrypto.Address]bool
	commitWaiters         map[uint64][]chan *ledger.Block
	reportedEquivocations map[equivocationReportKey]struct{}

	rejectedProposals     int
	rejectedVotes         int
	dedupedVotes          int
	gossipVotesSent       int
	detectedEquivocations int
	valSetFetches         int
	voteGossipStarted     bool

	// Per-height immutable validator-set cache (avoids deep-copying ValidatorSet
	// on every incoming vote or periodic gossip tick, Round-7 P1 #3).
	cachedValSetHeight uint64
	cachedValSetTip    ncrypto.Hash
	cachedValSetHash   ncrypto.Hash
	cachedValSet       *ledger.ValidatorSet

	// Last broadcast CometBFT PeerRoundState (Height, Round, Step).
	lastBroadcastNRS NewRoundStepMsg

	// Round-10/11/13/14 P0 #1/#2: Pending +2/3 precommit quorum awaiting missing block body
	// (strictly single-in-flight bound to a locally assigned connID, IP/subnet-keyed
	// timeout & bad-peer accounting that survives reconnects, node-local secret keyed
	// round-robin ranking independent of PeerID, and bounded LRU cross-height demotion).
	pendingQuorumHeight         uint64
	pendingQuorumHash           ncrypto.Hash
	pendingQuorumQC             *ledger.QuorumCertificate
	pendingFetchHash            ncrypto.Hash
	pendingFetchInFlight        bool
	pendingFetchTick            uint64
	pendingFetchAskSeq          uint64
	pendingFetchNextSlotOld     bool
	pendingFetchLastAskedGroup  string
	pendingFetchTargetConnID    uint64
	pendingFetchTargetGroup     string
	pendingFetchWaitTicks       uint32
	pendingFetchBackoffTicks    uint32
	pendingFetchLastRank        ncrypto.Hash
	pendingFetchHasLastRank     bool
	pendingFetchBadPeers        map[string]uint64 // badKey -> expiresTick (pruned once pendingFetchTick >= expiresTick)
	pendingFetchBadStrikes      *fetchTimeoutLRU  // Per-height strike history, bounded independently of active cooldowns.
	pendingFetchGroupLastAsk    map[string]uint64 // groupKey -> last ask sequence number at this height
	pendingFetchGroupTimeouts   map[string]int
	pendingFetchConnTimeouts    map[uint64]int
	pendingFetchMaxConnByGroup  map[string]int
	pendingFetchDemotionSkipped map[string]bool
	pendingFetchGlobalTimeouts  *fetchTimeoutLRU

	// Round-10/14 P0 #1: CometBFT LastCommit archive for the just-finalized height (curH).
	// lastCommitVotes holds ONLY verified precommits at lastCommitCommitRound voting for
	// lastCommitBlockHash (indexed 0..len(Validators)-1, strictly <= N entries, gossiped
	// using per-peer validator-index bit arrays). lastCommitSeenPrevotes/Precommits retain
	// rounds <= lastCommitCommitRound strictly for local equivocation detection (never gossiped).
	lastCommitHeight         uint64
	lastCommitArchivedHeight uint64
	lastCommitBlockHash      ncrypto.Hash
	lastCommitCommitRound    uint32
	lastCommitValSet         *ledger.ValidatorSet
	lastCommitValIdx         map[ncrypto.Address]int
	lastCommitVotes          []*BFTVoteMsg
	lastCommitSeenPrevotes   map[hrKey]map[ncrypto.Address]BFTVoteMsg
	lastCommitSeenPrecommits map[hrKey]map[ncrypto.Address]BFTVoteMsg

	// Pending unarchived vote tables from a single height h when resetHeightLocked(h+1)
	// runs before onBFTHeightCommitted(blk_h) (e.g. GossipCurrentBFTVotes observing
	// Chain.Height()==h in the window after chainMu.Unlock()). Consumed and cleared by
	// onBFTHeightCommitted or superseded when height advances past h+1 (at most 1 height).
	pendingArchiveHeight       uint64
	pendingArchiveMaxRoundSeen uint32
	pendingArchivePrevotes     map[hrKey]map[ncrypto.Address]BFTVoteMsg
	pendingArchivePrecommits   map[hrKey]map[ncrypto.Address]BFTVoteMsg

	// Read-only T3 status observability (never enters consensus, never persisted):
	// highest committed block height at which this node verified a precommit
	// voting for the committed block (including late precommits archived in
	// LastCommit that missed the block's QC). Monotonically non-decreasing across
	// heights; resets on process restart until new signatures arrive.
	observedCommitSigned map[ncrypto.Address]uint64
}

func (p *PeerNode) recordObservedCommitSignatureLocked(addr ncrypto.Address, height uint64) {
	if height == 0 {
		return
	}
	if p.bft.observedCommitSigned == nil {
		p.bft.observedCommitSigned = make(map[ncrypto.Address]uint64)
	}
	if height > p.bft.observedCommitSigned[addr] {
		p.bft.observedCommitSigned[addr] = height
	}
}

type equivocationReportKey struct {
	Height   uint64
	Round    uint32
	VoteType ledger.VoteType
	Offender ncrypto.Address
}

func newBFTState() bftState {
	return bftState{
		lockedRound:                -1,
		validRound:                 -1,
		lockedInRound:              make(map[uint32]bool),
		prevoteTimeoutScheduled:    make(map[uint32]bool),
		precommitTimeoutScheduled:  make(map[uint32]bool),
		proposeTimeoutScheduled:    make(map[uint32]bool),
		proposalsByHR:              make(map[hrKey]*storedProposal),
		blocksByHash:               make(map[ncrypto.Hash]*ledger.Block),
		prevotes:                   make(map[hrKey]map[ncrypto.Address]BFTVoteMsg),
		precommits:                 make(map[hrKey]map[ncrypto.Address]BFTVoteMsg),
		roundSenders:               make(map[hrKey]map[ncrypto.Address]bool),
		commitWaiters:              make(map[uint64][]chan *ledger.Block),
		reportedEquivocations:      make(map[equivocationReportKey]struct{}),
		pendingFetchGlobalTimeouts: newFetchTimeoutLRU(1024),
		lastCommitSeenPrevotes:     make(map[hrKey]map[ncrypto.Address]BFTVoteMsg),
		lastCommitSeenPrecommits:   make(map[hrKey]map[ncrypto.Address]BFTVoteMsg),
	}
}

// IsBFTHalted reports whether the local BFT engine has entered fatal halt mode.
func (p *PeerNode) IsBFTHalted() bool {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.halted
}

// LastCommitPrecommits returns a deterministic snapshot of the verified
// commit-round precommits voting for the committed block in CometBFT LastCommit
// for the just-committed height (strictly <= len(Validators) entries, Round-14 P0 #1).
func (p *PeerNode) LastCommitPrecommits(height uint64) []BFTVoteMsg {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if height == 0 || p.bft.lastCommitHeight != height || len(p.bft.lastCommitVotes) == 0 {
		return nil
	}
	out := make([]BFTVoteMsg, 0, len(p.bft.lastCommitVotes))
	for _, vm := range p.bft.lastCommitVotes {
		if vm != nil {
			out = append(out, *vm)
		}
	}
	return out
}

func (p *PeerNode) pendingQuorumQCFor(height uint64, blkHash ncrypto.Hash) *ledger.QuorumCertificate {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.halted || p.bft.pendingQuorumQC == nil {
		return nil
	}
	if p.bft.pendingQuorumHeight == height && p.bft.pendingQuorumHash == blkHash {
		return p.bft.pendingQuorumQC.Clone()
	}
	return nil
}

func (p *PeerNode) cachedProposalsForHeight(height uint64) []*ProposalMsg {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.halted || p.bft.height != height || height == 0 {
		return nil
	}
	var out []*ProposalMsg
	for r := uint32(0); r <= p.bft.maxRoundSeen; r++ {
		if sp := p.bft.proposalsByHR[hrKey{Height: height, Round: r}]; sp != nil && sp.Msg != nil {
			out = append(out, sp.Msg)
		}
	}
	return out
}

// haltedFatalErrLocked returns the single latched fatal error from p.fatalLatch
// (always matching errors.Is(err, ErrFatalConsensusStop)) whenever p.bft.halted is set.
func (p *PeerNode) haltedFatalErrLocked() error {
	if p.fatalLatch != nil {
		if ferr := p.fatalLatch.Err(); ferr != nil {
			return ferr
		}
	}
	return ErrFatalConsensusCommit
}

func (p *PeerNode) clearPendingQuorumLocked() {
	p.bft.pendingQuorumHeight = 0
	p.bft.pendingQuorumHash = ncrypto.Hash{}
	p.bft.pendingQuorumQC = nil
	p.bft.pendingFetchHash = ncrypto.Hash{}
	p.bft.pendingFetchInFlight = false
	p.bft.pendingFetchTick = 0
	p.bft.pendingFetchAskSeq = 0
	p.bft.pendingFetchNextSlotOld = false
	p.bft.pendingFetchLastAskedGroup = ""
	p.bft.pendingFetchTargetConnID = 0
	p.bft.pendingFetchTargetGroup = ""
	p.bft.pendingFetchWaitTicks = 0
	p.bft.pendingFetchBackoffTicks = 0
	p.bft.pendingFetchLastRank = ncrypto.Hash{}
	p.bft.pendingFetchHasLastRank = false
	p.bft.pendingFetchBadPeers = nil
	p.bft.pendingFetchBadStrikes = nil
	p.bft.pendingFetchGroupLastAsk = nil
	p.bft.pendingFetchGroupTimeouts = nil
	p.bft.pendingFetchConnTimeouts = nil
	p.bft.pendingFetchMaxConnByGroup = nil
	p.bft.pendingFetchDemotionSkipped = nil
}

// clearFetchGlobalTimeout resets cross-height global fetch demotion for pc's
// remote group once pc delivers a valid block (Round-15 P0 #3).
func (p *PeerNode) clearFetchGlobalTimeout(pc *peerConn) {
	grp := fetchRemoteGroupKey(pc)
	if grp == "" {
		return
	}
	p.bftMu.Lock()
	if p.bft.pendingFetchGlobalTimeouts != nil {
		p.bft.pendingFetchGlobalTimeouts.Clear(grp)
	}
	p.bftMu.Unlock()
}

// markPendingFetchPeerBad records that pc served a commitment-failing body for
// blkHash so subsequent pending-quorum fetches cool down pc's reconnect-invariant
// IP/subnet key (fetchBadPeerKey: IPv4 exact or IPv6 /64) ONLY when pc IS the
// current in-flight request target (Round-18 Section 5.1). Unsolicited tampered
// bodies still penalize the sending connection at the caller without cooling
// down a shared NAT IP or resetting an expiring cooldown window. Each bad key
// expires independently on its own per-key timer with exponential doubling per
// strike at this height (25 -> 50 -> 100 -> 200 ticks = 5s -> 10s -> 20s -> 40s),
// avoiding both indefinite starvation behind fresh peers and rapid re-marking
// amplification (Round-16 #72). Per Round-13 P0 #1 (B1-1), the active in-flight
// fetch slot is cleared ONLY if pc IS the current in-flight request target.
func (p *PeerNode) markPendingFetchPeerBad(pc *peerConn, blkHash ncrypto.Hash) bool {
	badKey := fetchBadPeerKey(pc)
	var connID uint64
	if pc != nil {
		connID = pc.connID
	}
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.pendingQuorumQC == nil || p.bft.pendingQuorumHash != blkHash {
		return false
	}
	// Shared addresses must get a chance to recover. Only a solicited bad reply
	// from the current fetch target triggers cooldown; an unsolicited push
	// (or a repeat during cooldown) cannot increase strikes or extend expiry.
	if solicited := p.bft.pendingFetchInFlight && connID != 0 && p.bft.pendingFetchTargetConnID == connID; solicited && badKey != "" && p.bft.pendingFetchBadPeers[badKey] <= p.bft.pendingFetchTick {
		if p.bft.pendingFetchBadPeers == nil {
			p.bft.pendingFetchBadPeers = make(map[string]uint64)
		}
		if p.bft.pendingFetchBadStrikes == nil {
			p.bft.pendingFetchBadStrikes = newFetchTimeoutLRU(pendingFetchMaxGlobalTrack)
		}
		strikes := p.bft.pendingFetchBadStrikes.Record(badKey)
		cd := pendingFetchBadBaseCooldownTicks
		for s := 1; s < strikes; s++ {
			cd *= 2
			if cd >= pendingFetchBadMaxCooldownTicks {
				cd = pendingFetchBadMaxCooldownTicks
				break
			}
		}
		p.bft.pendingFetchBadPeers[badKey] = p.bft.pendingFetchTick + cd
	}
	if p.bft.pendingFetchInFlight && connID != 0 && p.bft.pendingFetchTargetConnID == connID {
		p.bft.pendingFetchInFlight = false
		p.bft.pendingFetchTargetConnID = 0
		p.bft.pendingFetchTargetGroup = ""
		p.bft.pendingFetchWaitTicks = 0
		return true
	}
	return false
}

// requestPendingQuorumBlockIfNeeded enforces Round-11/13/14/15/16 fetch discipline:
//   - Strictly ONE in-flight MsgGetBlocks per missing block hash, bound to a
//     locally assigned target connection ID (pendingFetchTargetConnID).
//   - Prior to Wire v11 STS authentication, timeout grouping keys on remote IPv4
//     or IPv6 /32, while bad-peer cooldown keys on remote IPv4 or IPv6 /64
//     (loopback isolated by dialedAddr/connID), never self-reported PeerID or
//     ephemeral ports.
//   - Alternating slot allocation (Round-16 #72): odd/even slots alternate
//     between (a) the least-timeouts layer on the node-local secret-keyed ring
//     (with one-pass cross-height global demotion yield) and (b) the online
//     already-asked group asked least recently (ignoring timeout count), so a
//     continuous stream of fresh subnets cannot starve an online once-timed-out
//     group past ~2*(groups asked at this height) asks. Returning groups keep their
//     prior queue position. Same-IP reconnects remain
//     collapsed to a single group slot.
//   - Per-key expiring bad-peer cooldown with exponential backoff per strike
//     (25 -> 50 -> 100 -> 200 ticks = 5s..40s), expiring independently of other
//     candidates' timeout state.
//   - Exponential tick backoff per connection pass (5 -> 10 -> 20 -> 25 ticks
//     at 200ms gossip cadence = 1s -> 2s -> 4s -> 5s, well below honest peer
//     GetBlocks refill of 4/s).
const (
	pendingFetchInitialBackoffTicks  uint32 = 5   // 1.0s at 200ms gossip tick
	pendingFetchMaxBackoffTicks      uint32 = 25  // 5.0s cap (~0.2 req/s << 4 req/s server refill)
	pendingFetchBadBaseCooldownTicks uint64 = 25  // 5.0s base per-key cooldown after 1 bad body
	pendingFetchBadMaxCooldownTicks  uint64 = 200 // 40.0s cap on exponential per-key bad-body cooldown
	pendingFetchMaxGlobalTrack              = 1024
)

func (p *PeerNode) requestPendingQuorumBlockIfNeeded(fromGossipTick bool, forceRotate bool) {
	p.requestPendingQuorumBlockExcept(fromGossipTick, forceRotate, nil)
}

func (p *PeerNode) requestPendingQuorumBlockExcept(fromGossipTick, forceRotate bool, exclude *peerConn) {
	const (
		initialBackoffTicks   = pendingFetchInitialBackoffTicks
		maxBackoffTicks       = pendingFetchMaxBackoffTicks
		maxGlobalTimeoutTrack = pendingFetchMaxGlobalTrack
	)
	peers := p.connectedPeers(exclude)
	if len(peers) == 0 {
		return
	}

	p.bftMu.Lock()
	if p.bft.halted || p.bft.pendingQuorumQC == nil || p.bft.pendingQuorumHeight == 0 {
		p.bftMu.Unlock()
		return
	}
	targetH := p.bft.pendingQuorumHeight
	targetHash := p.bft.pendingQuorumHash

	// New missing hash: initialize single-in-flight fetch state.
	if p.bft.pendingFetchHash != targetHash {
		p.bft.pendingFetchHash = targetHash
		p.bft.pendingFetchInFlight = false
		p.bft.pendingFetchTick = 0
		p.bft.pendingFetchAskSeq = 0
		p.bft.pendingFetchNextSlotOld = false
		p.bft.pendingFetchLastAskedGroup = ""
		p.bft.pendingFetchTargetConnID = 0
		p.bft.pendingFetchTargetGroup = ""
		p.bft.pendingFetchWaitTicks = 0
		p.bft.pendingFetchBackoffTicks = initialBackoffTicks
		p.bft.pendingFetchLastRank = ncrypto.Hash{}
		p.bft.pendingFetchHasLastRank = false
		p.bft.pendingFetchBadPeers = nil
		p.bft.pendingFetchBadStrikes = nil
		p.bft.pendingFetchGroupLastAsk = nil
		p.bft.pendingFetchGroupTimeouts = nil
		p.bft.pendingFetchConnTimeouts = nil
		p.bft.pendingFetchMaxConnByGroup = nil
		p.bft.pendingFetchDemotionSkipped = nil
	}

	if fromGossipTick {
		p.bft.pendingFetchTick++
	}
	// Expire any bad-peer keys whose individual cooldown timer has elapsed,
	// completely independent of other peers' timeout state (Round-16 #72).
	if len(p.bft.pendingFetchBadPeers) > 0 {
		for _, k := range ncrypto.SortedKeys(p.bft.pendingFetchBadPeers) {
			if p.bft.pendingFetchTick >= p.bft.pendingFetchBadPeers[k] {
				delete(p.bft.pendingFetchBadPeers, k)
			}
		}
	}

	if p.bft.pendingFetchInFlight {
		if !fromGossipTick {
			// Vote/proposal burst while a fetch is already in flight: do not spam.
			p.bftMu.Unlock()
			return
		}
		if p.bft.pendingFetchTargetConnID == 0 {
			// Sleeping solely because all connected peers were in bad-peer cooldown:
			// wake immediately on the exact tick any connected peer exits cooldown
			// (avoiding a 1-tick window where badPeers is empty while no peer is chosen).
			hasNonBad := false
			for _, pc := range peers {
				badKey := fetchBadPeerKey(pc)
				if badKey == "" || p.bft.pendingFetchBadPeers == nil {
					hasNonBad = true
					break
				}
				if _, isBad := p.bft.pendingFetchBadPeers[badKey]; !isBad {
					hasNonBad = true
					break
				}
			}
			if !hasNonBad && p.bft.pendingFetchWaitTicks > 0 {
				p.bft.pendingFetchWaitTicks--
				p.bftMu.Unlock()
				return
			}
			p.bft.pendingFetchInFlight = false
			p.bft.pendingFetchWaitTicks = 0
		} else {
			if p.bft.pendingFetchWaitTicks > 0 {
				p.bft.pendingFetchWaitTicks--
				p.bftMu.Unlock()
				return
			}
			// In-flight request timed out: record per-height IP/group + conn timeout
			// and cross-height LRU demotion (survives reconnects, never wipes table).
			var nextConnHT int
			if cid := p.bft.pendingFetchTargetConnID; cid != 0 {
				if p.bft.pendingFetchConnTimeouts == nil {
					p.bft.pendingFetchConnTimeouts = make(map[uint64]int)
				}
				p.bft.pendingFetchConnTimeouts[cid]++
				nextConnHT = p.bft.pendingFetchConnTimeouts[cid]
			}
			if grp := p.bft.pendingFetchTargetGroup; grp != "" {
				if p.bft.pendingFetchGroupTimeouts == nil {
					p.bft.pendingFetchGroupTimeouts = make(map[string]int)
				}
				p.bft.pendingFetchGroupTimeouts[grp]++
				if p.bft.pendingFetchMaxConnByGroup == nil {
					p.bft.pendingFetchMaxConnByGroup = make(map[string]int)
				}
				if nextConnHT > p.bft.pendingFetchMaxConnByGroup[grp] {
					p.bft.pendingFetchMaxConnByGroup[grp] = nextConnHT
				}
				if p.bft.pendingFetchGlobalTimeouts == nil {
					p.bft.pendingFetchGlobalTimeouts = newFetchTimeoutLRU(maxGlobalTimeoutTrack)
				}
				p.bft.pendingFetchGlobalTimeouts.Record(grp)
			}
			p.bft.pendingFetchInFlight = false
			p.bft.pendingFetchTargetConnID = 0
			p.bft.pendingFetchTargetGroup = ""
		}
	} else if !forceRotate && p.bft.pendingFetchWaitTicks > 0 {
		if fromGossipTick {
			p.bft.pendingFetchWaitTicks--
		}
		p.bftMu.Unlock()
		return
	}

	type fetchCandidate struct {
		pc             *peerConn
		connID         uint64
		groupKey       string
		rank           ncrypto.Hash
		groupTimeouts  int
		connTimeouts   int
		globalTimeouts int
		lastAsk        uint64
	}
	if p.bft.pendingFetchConnTimeouts == nil {
		p.bft.pendingFetchConnTimeouts = make(map[uint64]int, len(peers))
	} else if len(p.bft.pendingFetchConnTimeouts) > len(peers)*2+64 {
		// Prune disconnected connIDs to keep per-height state bounded under churn;
		// pendingFetchMaxConnByGroup preserves each group's timeout tier across reconnects.
		live := make(map[uint64]struct{}, len(peers))
		for _, pc := range peers {
			live[pc.connID] = struct{}{}
		}
		for _, cid := range ncrypto.SortedKeys(p.bft.pendingFetchConnTimeouts) {
			if _, ok := live[cid]; !ok {
				delete(p.bft.pendingFetchConnTimeouts, cid)
			}
		}
	}

	cands := make([]fetchCandidate, 0, len(peers))
	minGroupTimeouts := -1
	var minBadRemaining uint64
	for _, pc := range peers {
		badKey := fetchBadPeerKey(pc)
		if badKey != "" && p.bft.pendingFetchBadPeers != nil {
			if exp, isBad := p.bft.pendingFetchBadPeers[badKey]; isBad {
				rem := uint64(1)
				if exp > p.bft.pendingFetchTick {
					rem = exp - p.bft.pendingFetchTick
				}
				if minBadRemaining == 0 || rem < minBadRemaining {
					minBadRemaining = rem
				}
				continue
			}
		}
		grp := fetchRemoteGroupKey(pc)
		gt := p.bft.pendingFetchGroupTimeouts[grp]
		ct, seenConn := p.bft.pendingFetchConnTimeouts[pc.connID]
		if !seenConn {
			// New connection arriving from an IP/subnet group that has already
			// timed out at this height inherits the group's highest connection
			// timeout tier so rapid reconnects on a shared IP/loopback can NEVER
			// reset their pass count below already-connected honest peers.
			ct = p.bft.pendingFetchMaxConnByGroup[grp]
			p.bft.pendingFetchConnTimeouts[pc.connID] = ct
		}
		glob := p.bft.pendingFetchGlobalTimeouts.Get(grp)
		lastAsk := p.bft.pendingFetchGroupLastAsk[grp]
		if minGroupTimeouts < 0 || gt < minGroupTimeouts {
			minGroupTimeouts = gt
		}
		cands = append(cands, fetchCandidate{
			pc:             pc,
			connID:         pc.connID,
			groupKey:       grp,
			rank:           fetchPeerRank(p.fetchSecretKey, grp, pc.connID),
			groupTimeouts:  gt,
			connTimeouts:   ct,
			globalTimeouts: glob,
			lastAsk:        lastAsk,
		})
	}
	if len(cands) == 0 {
		// All currently connected peers are in per-key bad-peer cooldown;
		// wait until the earliest connected peer's cooldown expires.
		wait := uint32(minBadRemaining)
		if wait == 0 {
			wait = 1
		}
		if wait > maxBackoffTicks {
			wait = maxBackoffTicks
		}
		p.bft.pendingFetchInFlight = true
		p.bft.pendingFetchTargetConnID = 0
		p.bft.pendingFetchTargetGroup = ""
		p.bft.pendingFetchWaitTicks = wait
		p.bftMu.Unlock()
		return
	}

	// Alternating slot allocation (Round-16 #72):
	//   - Even/fresh slot: pick from the lowest per-height groupTimeouts layer
	//     (then lowest connTimeouts, clockwise on secret-keyed ring, with one-pass
	//     cross-height globalTimeouts demotion yield).
	//   - Odd/revisit slot: pick from the online already-asked group with the
	//     smallest lastAsk (ignoring groupTimeouts), skipping immediate back-to-back
	//     re-ask of the exact same group when other candidates exist. Within that
	//     group, pick the lowest connTimeouts clockwise on the ring.
	var chosen fetchCandidate
	pickedOld := false
	if p.bft.pendingFetchNextSlotOld {
		var oldestAsk uint64
		var oldestGroup string
		for _, c := range cands {
			if c.lastAsk == 0 {
				continue
			}
			if c.groupKey == p.bft.pendingFetchLastAskedGroup {
				continue
			}
			if oldestAsk == 0 || c.lastAsk < oldestAsk {
				oldestAsk = c.lastAsk
				oldestGroup = c.groupKey
			}
		}
		if oldestAsk > 0 {
			minConnT := -1
			for _, c := range cands {
				if c.groupKey != oldestGroup {
					continue
				}
				if minConnT < 0 || c.connTimeouts < minConnT {
					minConnT = c.connTimeouts
				}
			}
			oldTier := make([]fetchCandidate, 0, 4)
			for _, c := range cands {
				if c.groupKey == oldestGroup && c.connTimeouts == minConnT {
					oldTier = append(oldTier, c)
				}
			}
			sort.Slice(oldTier, func(i, j int) bool {
				return bytes.Compare(oldTier[i].rank[:], oldTier[j].rank[:]) < 0
			})
			startIdx := 0
			if p.bft.pendingFetchHasLastRank {
				for i, c := range oldTier {
					if bytes.Compare(c.rank[:], p.bft.pendingFetchLastRank[:]) > 0 {
						startIdx = i
						break
					}
				}
			}
			chosen = oldTier[startIdx]
			pickedOld = true
		}
	}

	if pickedOld {
		p.bft.pendingFetchNextSlotOld = false
	} else {
		// Fresh / least-timeouts layer slot: collapse to ONE representative per
		// group (lowest connTimeouts, then clockwise rank inside the group) so
		// m connections sharing a single attacker IP compete as 1 group on the
		// ring instead of receiving m× weight.
		cw := func(a, b ncrypto.Hash) bool {
			if p.bft.pendingFetchHasLastRank {
				aa := bytes.Compare(a[:], p.bft.pendingFetchLastRank[:]) > 0
				bb := bytes.Compare(b[:], p.bft.pendingFetchLastRank[:]) > 0
				if aa != bb {
					return aa
				}
			}
			return bytes.Compare(a[:], b[:]) < 0
		}
		byGroup := make(map[string]fetchCandidate, len(cands))
		for _, c := range cands {
			if c.groupTimeouts != minGroupTimeouts {
				continue
			}
			cur, ok := byGroup[c.groupKey]
			if !ok || c.connTimeouts < cur.connTimeouts ||
				(c.connTimeouts == cur.connTimeouts && cw(c.rank, cur.rank)) {
				byGroup[c.groupKey] = c
			}
		}
		tier := make([]fetchCandidate, 0, len(byGroup))
		for _, grp := range ncrypto.SortedKeys(byGroup) {
			tier = append(tier, byGroup[grp])
		}
		sort.Slice(tier, func(i, j int) bool {
			return bytes.Compare(tier[i].rank[:], tier[j].rank[:]) < 0
		})

		startIdx := 0
		if p.bft.pendingFetchHasLastRank {
			for i, c := range tier {
				if bytes.Compare(c.rank[:], p.bft.pendingFetchLastRank[:]) > 0 {
					startIdx = i
					break
				}
			}
		}

		// Cross-height global demotion affects strictly ONE pass at this height:
		// if a peer's group has prior globalTimeouts and has not yet paid its
		// one-time yield at this height, AND at least one non-demoted candidate
		// exists in tier, yield once (recording pendingFetchDemotionSkipped[grp])
		// and pick the next non-demoted peer clockwise.
		isDemoted := func(c fetchCandidate) bool {
			return c.globalTimeouts > 0 && !p.bft.pendingFetchDemotionSkipped[c.groupKey]
		}
		hasUndemoted := false
		for _, c := range tier {
			if !isDemoted(c) {
				hasUndemoted = true
				break
			}
		}
		chosen = tier[startIdx]
		if hasUndemoted && isDemoted(chosen) {
			for off := 0; off < len(tier); off++ {
				cand := tier[(startIdx+off)%len(tier)]
				if isDemoted(cand) {
					if p.bft.pendingFetchDemotionSkipped == nil {
						p.bft.pendingFetchDemotionSkipped = make(map[string]bool)
					}
					p.bft.pendingFetchDemotionSkipped[cand.groupKey] = true
					continue
				}
				chosen = cand
				break
			}
		}
		p.bft.pendingFetchNextSlotOld = true
	}

	// Backoff scales exponentially by chosen connection's pass count:
	// Pass 0 (fresh peers): 5 ticks (1s); Pass 1: 10 ticks (2s); Pass 2: 20 ticks (4s); Pass 3+: 25 ticks (5s).
	// While untried fresh peers still exist (minGroupTimeouts == 0), cap old-slot
	// revisit wait at 5 ticks (1s, matching initialBackoffTicks) so a single
	// repeatedly-silent peer cannot stretch fresh-peer sweeps to 6s/peer.
	waitTicks := initialBackoffTicks
	for pass := 0; pass < chosen.connTimeouts; pass++ {
		waitTicks *= 2
		if waitTicks >= maxBackoffTicks {
			waitTicks = maxBackoffTicks
			break
		}
	}
	if pickedOld && minGroupTimeouts == 0 && waitTicks > initialBackoffTicks {
		waitTicks = initialBackoffTicks
	}
	p.bft.pendingFetchAskSeq++
	if p.bft.pendingFetchGroupLastAsk == nil {
		p.bft.pendingFetchGroupLastAsk = make(map[string]uint64)
	}
	p.bft.pendingFetchGroupLastAsk[chosen.groupKey] = p.bft.pendingFetchAskSeq
	p.bft.pendingFetchLastAskedGroup = chosen.groupKey
	p.bft.pendingFetchBackoffTicks = waitTicks
	p.bft.pendingFetchInFlight = true
	p.bft.pendingFetchTargetConnID = chosen.connID
	p.bft.pendingFetchTargetGroup = chosen.groupKey
	// Advance the fresh-ring clockwise cursor ONLY on fresh-slot selections so an
	// old-slot revisit cannot reset the fresh ring back behind an untried peer.
	if !pickedOld {
		p.bft.pendingFetchLastRank = chosen.rank
		p.bft.pendingFetchHasLastRank = true
	}
	p.bft.pendingFetchWaitTicks = waitTicks
	p.bftMu.Unlock()

	clearPending := func() {
		// Send failed or dropped before transmission on chosen peer: clear
		// in-flight only if it is still this target.
		p.bftMu.Lock()
		if p.bft.pendingFetchHash == targetHash && p.bft.pendingFetchTargetConnID == chosen.connID {
			p.bft.pendingFetchInFlight = false
			p.bft.pendingFetchTargetConnID = 0
			p.bft.pendingFetchTargetGroup = ""
			p.bft.pendingFetchWaitTicks = 1
		}
		p.bftMu.Unlock()
	}
	if err := chosen.pc.sendWithOnDrop(MsgGetBlocks, GetBlocksMsg{FromHeight: targetH}, clearPending); err != nil {
		clearPending()
	}
}

// broadcastLastCommitVote gossips a verified commit-round LastCommit precommit
// (voting for the committed block at height H) to peers whose PeerRoundState
// is at H (lagging) or (H+1, StepPropose) (entering next height), tracked via a
// per-peer validator-index bit array with zero cap overflow (CometBFT LastCommit
// semantics, Round-14 P0 #1).
func (p *PeerNode) broadcastLastCommitVote(msgType byte, msg BFTVoteMsg, valIdx int, numVals int, exclude *peerConn) {
	p.bftMu.Lock()
	halted := p.bft.halted
	p.bftMu.Unlock()
	if halted || valIdx < 0 || valIdx >= numVals {
		return
	}
	raw, err := encodeWireFrame(msgType, msg)
	if err != nil {
		return
	}
	for _, pc := range p.connectedPeers(exclude) {
		if !pc.tryClaimLastCommitVoteSend(msg.Height, valIdx, numVals) {
			continue
		}
		target := pc
		onDrop := func() {
			target.unclaimLastCommitVoteSend(msg.Height, valIdx)
		}
		if err := target.sendEncoded(msgType, raw, onDrop); err != nil {
			onDrop()
		}
	}
}

// DetectedEquivocations returns the number of distinct BFT vote equivocations
// observed by this node's consensus engine.
func (p *PeerNode) DetectedEquivocations() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.detectedEquivocations
}

func validatorPubKeyFromSet(vs *ledger.ValidatorSet, addr ncrypto.Address) []byte {
	if vs == nil {
		return nil
	}
	for _, v := range vs.Validators {
		if v.Address == addr {
			return append([]byte(nil), v.PubKey...)
		}
	}
	return nil
}

func (p *PeerNode) recordEquivocationLocked(vs *ledger.ValidatorSet, genesisHash ncrypto.Hash, existing, incoming BFTVoteMsg) *ledger.EquivocationEvidence {
	if existing.BlockHash == incoming.BlockHash {
		return nil
	}
	if existing.Height != incoming.Height || existing.Round != incoming.Round || existing.VoteType != incoming.VoteType {
		return nil
	}
	offender := incoming.Vote.ValidatorAddr
	if existing.Vote.ValidatorAddr != offender {
		return nil
	}
	rk := equivocationReportKey{
		Height:   incoming.Height,
		Round:    incoming.Round,
		VoteType: incoming.VoteType,
		Offender: offender,
	}
	if p.bft.reportedEquivocations == nil {
		p.bft.reportedEquivocations = make(map[equivocationReportKey]struct{})
	}
	if _, dup := p.bft.reportedEquivocations[rk]; dup {
		return nil
	}
	pub := validatorPubKeyFromSet(vs, offender)
	if len(pub) == 0 {
		return nil
	}
	p.bft.reportedEquivocations[rk] = struct{}{}
	p.bft.detectedEquivocations++
	return &ledger.EquivocationEvidence{
		GenesisHash:    genesisHash,
		Height:         incoming.Height,
		Round:          incoming.Round,
		VoteType:       incoming.VoteType,
		OffenderPubKey: pub,
		BlockHashA:     existing.BlockHash,
		VoteA:          existing.Vote,
		BlockHashB:     incoming.BlockHash,
		VoteB:          incoming.Vote,
	}
}

func (p *PeerNode) submitAndBroadcastEquivocation(ev *ledger.EquivocationEvidence) {
	if ev == nil {
		return
	}
	if rt := p.syncRuntimeV11(); rt != nil {
		rt.receiveEvidence(p, nil, ev)
		return
	}
	// Round-6 P0 #2 (CometBFT independent EvidencePool): admit directly into the
	// chain's verified evidence pool with NO sender, NO nonce, and NO fee so
	// evidence persists across blocks/rounds until included or expired, and
	// zero-balance Sybil accounts cannot block or front-run inclusion.
	p.chainMu.Lock()
	err := p.Chain.SubmitEvidence(ev)
	p.chainMu.Unlock()
	if err != nil {
		return
	}
	p.BroadcastEvidence(ev, nil)
}

func (p *PeerNode) stopBFTTimersLocked() {
	if p.bft.proposeTimer != nil {
		p.bft.proposeTimer.Stop()
		p.bft.proposeTimer = nil
	}
	if p.bft.prevoteTimer != nil {
		p.bft.prevoteTimer.Stop()
		p.bft.prevoteTimer = nil
	}
	if p.bft.precommitTimer != nil {
		p.bft.precommitTimer.Stop()
		p.bft.precommitTimer = nil
	}
}

func encodeBlockForWAL(blk *ledger.Block) ([]byte, error) {
	if blk == nil {
		return nil, nil
	}
	wb, err := toWireBlock(blk)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(wb); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeBlockFromWAL(raw []byte) (*ledger.Block, error) {
	if len(raw) == 0 {
		return nil, errors.New("p2p: empty WAL block payload")
	}
	r := bytes.NewReader(raw)
	var wb WireBlock
	if err := gob.NewDecoder(r).Decode(&wb); err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("p2p: WAL block payload has %d trailing bytes", r.Len())
	}
	return fromWireBlock(&wb)
}

func (p *PeerNode) clearPendingArchiveLocked() {
	p.bft.pendingArchiveHeight = 0
	p.bft.pendingArchiveMaxRoundSeen = 0
	p.bft.pendingArchivePrevotes = nil
	p.bft.pendingArchivePrecommits = nil
}

func (p *PeerNode) resetHeightLocked(nextH uint64) error {
	if p.bft.height == nextH {
		return nil
	}
	oldH := p.bft.height
	if oldH > 0 && nextH == oldH+1 && p.bft.lastCommitArchivedHeight < oldH {
		// Retain at most one unarchived height's vote maps so a concurrent
		// resetHeightLocked(h+1) between chainMu.Unlock() and
		// onBFTHeightCommitted(blk_h) does not drop votes or equivocation state.
		p.bft.pendingArchiveHeight = oldH
		p.bft.pendingArchiveMaxRoundSeen = p.bft.maxRoundSeen
		p.bft.pendingArchivePrevotes = p.bft.prevotes
		p.bft.pendingArchivePrecommits = p.bft.precommits
	} else if p.bft.pendingArchiveHeight != 0 && (nextH == 0 || p.bft.pendingArchiveHeight < nextH-1 || p.bft.lastCommitArchivedHeight >= p.bft.pendingArchiveHeight) {
		p.clearPendingArchiveLocked()
	}
	p.stopBFTTimersLocked()
	p.bft.height = nextH
	p.bft.round = 0
	p.bft.step = StepPropose
	p.bft.maxRoundSeen = 0
	p.bft.lockedValue = nil
	p.bft.lockedRound = -1
	p.bft.lockedBlockHash = ncrypto.Hash{}
	p.bft.validValue = nil
	p.bft.validHashV11 = ncrypto.Hash{}
	p.bft.blocksV11 = make(map[ncrypto.Hash]*wireBlockV11)
	p.bft.validRound = -1
	p.bft.validPOL = nil
	p.bft.lockedInRound = make(map[uint32]bool)
	p.bft.prevoteTimeoutScheduled = make(map[uint32]bool)
	p.bft.precommitTimeoutScheduled = make(map[uint32]bool)
	p.bft.proposeTimeoutScheduled = make(map[uint32]bool)
	p.bft.proposalsByHR = make(map[hrKey]*storedProposal)
	p.bft.blocksByHash = make(map[ncrypto.Hash]*ledger.Block)
	p.bft.prevotes = make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
	p.bft.precommits = make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
	p.bft.roundSenders = make(map[hrKey]map[ncrypto.Address]bool)
	p.clearPendingQuorumLocked()

	// Restore any crash-persisted Tendermint lock, validValue/POL, and
	// (height, round, step, votes) for nextH from priv_validator_state WAL
	// (CometBFT WAL block persistence & replay, SPEC-003 §4.5.3).
	if p.bft.signState != nil {
		st := p.bft.signState.State()
		if p.bft.signState.wireV11 {
			if err := p.restoreBlocksV11(st, nextH); err != nil {
				p.bft.halted = true
				p.bft.signState.LockOutFatal(err)
				return err
			}
		} else {
			if st.LockedHeight == nextH && st.LockedRound >= 0 && len(st.LockedBlockHash) == 64 {
				if raw, err := hex.DecodeString(st.LockedBlockHash); err == nil && len(raw) == 32 {
					p.bft.lockedRound = st.LockedRound
					copy(p.bft.lockedBlockHash[:], raw)
					lockedHex := st.LockedBlockHex
					if lockedHex == "" && st.ValidHeight == nextH && st.ValidBlockHash == st.LockedBlockHash {
						lockedHex = st.ValidBlockHex
					}
					if lockedHex != "" {
						if blkBytes, derr := hex.DecodeString(lockedHex); derr == nil {
							if blk, berr := decodeBlockFromWAL(blkBytes); berr == nil && blk.Hash() == p.bft.lockedBlockHash {
								p.bft.lockedValue = blk
								p.bft.blocksByHash[p.bft.lockedBlockHash] = blk
							}
						}
					}
				}
			}
			if st.ValidHeight == nextH && st.ValidRound >= 0 && len(st.ValidBlockHash) == 64 {
				if raw, err := hex.DecodeString(st.ValidBlockHash); err == nil && len(raw) == 32 {
					var vh ncrypto.Hash
					copy(vh[:], raw)
					var validBlk *ledger.Block
					if st.ValidBlockHex != "" {
						if blkBytes, derr := hex.DecodeString(st.ValidBlockHex); derr == nil {
							if blk, berr := decodeBlockFromWAL(blkBytes); berr == nil && blk.Hash() == vh {
								validBlk = blk
							}
						}
					} else if st.LockedHeight == nextH && st.LockedBlockHash == st.ValidBlockHash && p.bft.lockedValue != nil && p.bft.lockedValue.Hash() == vh {
						// Single-copy deduplicated WAL: lockedValue and validValue share one persisted block body.
						validBlk = p.bft.lockedValue
					}
					if validBlk != nil {
						p.bft.validValue = validBlk
						p.bft.validRound = st.ValidRound
						p.bft.blocksByHash[vh] = validBlk

					}
				}
			}
		}
		if p.bft.validRound >= 0 && len(st.ValidPOLPrevotes) > 0 {
			vh := p.bft.validHashV11
			if p.bft.validValue != nil {
				vh = p.bft.validValue.Hash()
			}
			p.bft.validPOL = append([]ledger.CommitVote(nil), st.ValidPOLPrevotes...)
			polHR := hrKey{Height: nextH, Round: uint32(st.ValidRound)}
			p.bft.prevotes[polHR] = make(map[ncrypto.Address]BFTVoteMsg, len(p.bft.validPOL))
			for _, cv := range p.bft.validPOL {
				p.bft.prevotes[polHR][cv.ValidatorAddr] = BFTVoteMsg{Height: nextH, Round: polHR.Round, VoteType: ledger.VoteTypePrevote, BlockHash: vh, Vote: cv}
				p.recordRoundSenderLocked(nextH, polHR.Round, cv.ValidatorAddr)
			}
		}
		if !st.SkippedHeight && st.LastHeight == nextH && st.LastRound <= ledger.MaxBFTRound {
			p.bft.round = st.LastRound
			p.bft.maxRoundSeen = st.LastRound
			hr := hrKey{Height: nextH, Round: st.LastRound}
			genHash := p.bft.signState.GenesisHash()
			kp := p.bft.validatorKey

			switch st.LastStep {
			case ledger.VoteTypePrevote:
				p.bft.step = StepPrevote
				if kp != nil && len(st.LastBlockHash) == 64 {
					if raw, err := hex.DecodeString(st.LastBlockHash); err == nil && len(raw) == 32 {
						var bh ncrypto.Hash
						copy(bh[:], raw)
						cv, err := p.bft.signState.RecoverVoteFromWAL(kp, genHash, nextH, st.LastRound, ledger.VoteTypePrevote, bh)
						if err != nil {
							recErr := fmt.Errorf("%w: recover prevote from WAL at h=%d r=%d: %w", ErrSignStateCorrupt, nextH, st.LastRound, err)
							p.bft.signState.LockOutFatal(recErr)
							p.bft.halted = true
							p.stopBFTTimersLocked()
							return recErr
						}
						if p.bft.prevotes[hr] == nil {
							p.bft.prevotes[hr] = make(map[ncrypto.Address]BFTVoteMsg)
						}
						p.bft.prevotes[hr][kp.Address] = BFTVoteMsg{
							Height: nextH, Round: st.LastRound, VoteType: ledger.VoteTypePrevote, BlockHash: bh, Vote: cv,
						}
						p.recordRoundSenderLocked(nextH, st.LastRound, kp.Address)
					}
				}
			case ledger.VoteTypeCommit:
				p.bft.step = StepPrecommit
				if kp != nil && st.LastPrevoteRound == st.LastRound && len(st.LastPrevoteBlockHash) == 64 {
					if raw, err := hex.DecodeString(st.LastPrevoteBlockHash); err == nil && len(raw) == 32 {
						var pbh ncrypto.Hash
						copy(pbh[:], raw)
						cv, err := p.bft.signState.RecoverVoteFromWAL(kp, genHash, nextH, st.LastRound, ledger.VoteTypePrevote, pbh)
						if err != nil {
							recErr := fmt.Errorf("%w: recover prevote (commit step) from WAL at h=%d r=%d: %w", ErrSignStateCorrupt, nextH, st.LastRound, err)
							p.bft.signState.LockOutFatal(recErr)
							p.bft.halted = true
							p.stopBFTTimersLocked()
							return recErr
						}
						if p.bft.prevotes[hr] == nil {
							p.bft.prevotes[hr] = make(map[ncrypto.Address]BFTVoteMsg)
						}
						p.bft.prevotes[hr][kp.Address] = BFTVoteMsg{
							Height: nextH, Round: st.LastRound, VoteType: ledger.VoteTypePrevote, BlockHash: pbh, Vote: cv,
						}
					}
				}
				if kp != nil && len(st.LastBlockHash) == 64 {
					if raw, err := hex.DecodeString(st.LastBlockHash); err == nil && len(raw) == 32 {
						var bh ncrypto.Hash
						copy(bh[:], raw)
						cv, err := p.bft.signState.RecoverVoteFromWAL(kp, genHash, nextH, st.LastRound, ledger.VoteTypeCommit, bh)
						if err != nil {
							recErr := fmt.Errorf("%w: recover precommit from WAL at h=%d r=%d: %w", ErrSignStateCorrupt, nextH, st.LastRound, err)
							p.bft.signState.LockOutFatal(recErr)
							p.bft.halted = true
							p.stopBFTTimersLocked()
							return recErr
						}
						if p.bft.precommits[hr] == nil {
							p.bft.precommits[hr] = make(map[ncrypto.Address]BFTVoteMsg)
						}
						p.bft.precommits[hr][kp.Address] = BFTVoteMsg{
							Height: nextH, Round: st.LastRound, VoteType: ledger.VoteTypeCommit, BlockHash: bh, Vote: cv,
						}
						p.recordRoundSenderLocked(nextH, st.LastRound, kp.Address)
					}
				}
			default:
				p.bft.step = StepPropose
			}
		}
	}
	return nil
}

func (p *PeerNode) scheduleProposeTimerLocked(height uint64, round uint32) {
	if p.bft.halted || p.bft.timersClosed || p.DisableAutoTimers || p.bft.validatorKey == nil || p.bft.signState == nil {
		return
	}
	if p.bft.proposeTimeoutScheduled[round] {
		return
	}
	p.bft.proposeTimeoutScheduled[round] = true
	if p.bft.proposeTimer != nil {
		p.bft.proposeTimer.Stop()
	}
	d := p.timeoutProposeDuration(round)
	p.bft.proposeTimer = time.AfterFunc(d, func() {
		p.bftMu.Lock()
		if p.bft.timersClosed {
			p.bftMu.Unlock()
			return
		}
		p.bft.activeTimerCallbacks++
		p.bftMu.Unlock()
		defer func() {
			p.bftMu.Lock()
			p.bft.activeTimerCallbacks--
			if p.bft.timersClosed && p.bft.activeTimerCallbacks == 0 && p.bft.timerCallbacksDone != nil {
				close(p.bft.timerCallbacksDone)
				p.bft.timerCallbacksDone = nil
			}
			p.bftMu.Unlock()
		}()
		select {
		case <-p.closed:
			return
		default:
		}
		p.OnTimeoutPropose(height, round)
	})
}

func (p *PeerNode) schedulePrevoteTimerLocked(height uint64, round uint32) {
	if p.bft.halted || p.bft.timersClosed || p.DisableAutoTimers || p.bft.validatorKey == nil || p.bft.signState == nil {
		return
	}
	if p.bft.prevoteTimer != nil {
		p.bft.prevoteTimer.Stop()
	}
	d := p.timeoutPrevoteDuration(round)
	p.bft.prevoteTimer = time.AfterFunc(d, func() {
		p.bftMu.Lock()
		if p.bft.timersClosed {
			p.bftMu.Unlock()
			return
		}
		p.bft.activeTimerCallbacks++
		p.bftMu.Unlock()
		defer func() {
			p.bftMu.Lock()
			p.bft.activeTimerCallbacks--
			if p.bft.timersClosed && p.bft.activeTimerCallbacks == 0 && p.bft.timerCallbacksDone != nil {
				close(p.bft.timerCallbacksDone)
				p.bft.timerCallbacksDone = nil
			}
			p.bftMu.Unlock()
		}()
		select {
		case <-p.closed:
			return
		default:
		}
		p.OnTimeoutPrevote(height, round)
	})
}

func (p *PeerNode) schedulePrecommitTimerLocked(height uint64, round uint32) {
	if p.bft.halted || p.bft.timersClosed || p.DisableAutoTimers || p.bft.validatorKey == nil || p.bft.signState == nil {
		return
	}
	if p.bft.precommitTimer != nil {
		p.bft.precommitTimer.Stop()
	}
	d := p.timeoutPrecommitDuration(round)
	p.bft.precommitTimer = time.AfterFunc(d, func() {
		p.bftMu.Lock()
		if p.bft.timersClosed {
			p.bftMu.Unlock()
			return
		}
		p.bft.activeTimerCallbacks++
		p.bftMu.Unlock()
		defer func() {
			p.bftMu.Lock()
			p.bft.activeTimerCallbacks--
			if p.bft.timersClosed && p.bft.activeTimerCallbacks == 0 && p.bft.timerCallbacksDone != nil {
				close(p.bft.timerCallbacksDone)
				p.bft.timerCallbacksDone = nil
			}
			p.bftMu.Unlock()
		}()
		select {
		case <-p.closed:
			return
		default:
		}
		p.OnTimeoutPrecommit(height, round)
	})
}

func (p *PeerNode) enterRoundLocked(height uint64, round uint32) {
	if p.bft.halted || round > ledger.MaxBFTRound {
		return
	}
	p.stopBFTTimersLocked()
	p.bft.height = height
	p.bft.round = round
	p.bft.step = StepPropose
	if round > p.bft.maxRoundSeen {
		p.bft.maxRoundSeen = round
	}
	p.scheduleProposeTimerLocked(height, round)
}

// SetValidatorKey equips this PeerNode with its local ML-DSA-65 BFT validator
// signing key. Private keys never leave the local process; peers exchange only
// MsgProposal, MsgPrevote, and MsgPrecommit frames over TCP.
func (p *PeerNode) SetValidatorKey(kp *ncrypto.KeyPair) {
	if p.syncRuntimeV11() != nil {
		return // v11 keys must be bound to a verified WAL by EnableValidatorV11.
	}
	p.chainMu.RLock()
	nextH := p.Chain.Height() + 1
	p.chainMu.RUnlock()

	p.bftMu.Lock()
	p.bft.validatorKey = kp
	var recErr error
	if p.bft.signState != nil {
		p.bft.height = 0 // re-replay persisted WAL votes with validatorKey now set
		recErr = p.resetHeightLocked(nextH)
	}
	p.bftMu.Unlock()
	if recErr != nil {
		p.triggerFatalConsensusStop(recErr)
	}
}

// SetSignStatePath strictly loads an existing crash-safe priv_validator_state.json
// WAL bound to this chain's genesis hash, verifies all persisted block bodies
// (proposer sig, TxRoot, EvidenceHash, ExamRoot, schedule bounds) and
// cryptographically verifies persisted ValidPOLPrevotes against the active
// validator set before attaching (Round-8 P1 #6). Returns ErrSignStateMissing if
// absent or ErrSignStateCorrupt on any integrity/signature violation.
func (p *PeerNode) SetSignStatePath(path string) error {
	if p.syncRuntimeV11() != nil {
		return ErrSignStateRequired
	}
	p.chainMu.RLock()
	if p.Chain.BlockCount() == 0 {
		p.chainMu.RUnlock()
		return errors.New("p2p: chain has no genesis block")
	}
	genesisHash := p.Chain.GenesisHash()
	nextH := p.Chain.Height() + 1
	sched := p.Chain.Schedule()
	activeVS := p.Chain.Validators()
	p.chainMu.RUnlock()

	store, err := OpenSignStateStore(path, genesisHash)
	if err != nil {
		return err
	}
	vsForHeight := func(h uint64) *ledger.ValidatorSet {
		if h == nextH {
			return activeVS
		}
		p.chainMu.RLock()
		defer p.chainMu.RUnlock()
		return p.Chain.ValidatorSetAtHeight(h)
	}
	if err := store.VerifyConsensusContext(nextH, &sched, vsForHeight); err != nil {
		return fmt.Errorf("p2p: sign state %s: %w", path, err)
	}
	p.bftMu.Lock()
	if p.fatalLatch == nil {
		p.fatalLatch = NewFatalLatch()
	}
	store.AttachFatalLatch(p.fatalLatch)
	p.bft.signState = store
	p.bft.height = 0 // force reload of persisted lock for nextH
	recErr := p.resetHeightLocked(nextH)
	p.bftMu.Unlock()
	if recErr != nil {
		p.triggerFatalConsensusStop(recErr)
		return recErr
	}
	return nil
}

// InitSignStatePath explicitly initializes a new priv_validator_state.json WAL
// bound to this chain's genesis hash and attaches it to this PeerNode. Passing
// skipThroughHeight > 0 skips that in-progress height before resuming signing.
func (p *PeerNode) InitSignStatePath(path string, skipThroughHeight uint64) error {
	if p.syncRuntimeV11() != nil {
		return ErrSignStateRequired
	}
	p.chainMu.RLock()
	if p.Chain.BlockCount() == 0 {
		p.chainMu.RUnlock()
		return errors.New("p2p: chain has no genesis block")
	}
	genesisHash := p.Chain.GenesisHash()
	nextH := p.Chain.Height() + 1
	p.chainMu.RUnlock()

	store, err := InitSignStateStore(path, genesisHash, skipThroughHeight)
	if err != nil {
		return err
	}
	p.bftMu.Lock()
	if p.fatalLatch == nil {
		p.fatalLatch = NewFatalLatch()
	}
	store.AttachFatalLatch(p.fatalLatch)
	p.bft.signState = store
	p.bft.height = 0
	recErr := p.resetHeightLocked(nextH)
	p.bftMu.Unlock()
	if recErr != nil {
		p.triggerFatalConsensusStop(recErr)
		return recErr
	}
	return nil
}

// RejectedProposals returns the count of invalid/Byzantine BFT proposals dropped.
func (p *PeerNode) RejectedProposals() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.rejectedProposals
}

// RejectedVotes returns the count of invalid/forged BFT prevote/precommit frames dropped.
func (p *PeerNode) RejectedVotes() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.rejectedVotes
}

// DedupedVotes returns the count of duplicate BFT votes skipped before
// ML-DSA-65 signature verification by (height, round, voteType, validator).
func (p *PeerNode) DedupedVotes() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.dedupedVotes
}

// GossipVotesSent returns the total number of BFT vote frames transmitted to
// peers missing those votes according to per-peer PeerRoundState tracking.
func (p *PeerNode) GossipVotesSent() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.gossipVotesSent
}

// ValidatorSetFetches returns how many times p2p cloned Chain.Validators() into
// its per-height immutable consensus cache (Round-7 P1 #3 observability).
func (p *PeerNode) ValidatorSetFetches() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.valSetFetches
}

// activeConsensusContext returns the active immutable ValidatorSet snapshot,
// committed chain height, tip hash, and genesis hash without deep-copying
// ValidatorSet on every incoming vote or periodic gossip tick (Round-7 P1 #3).
// Cache misses are serialized via single-flight (valSetFillMu) so concurrent
// vote arrivals and background gossip ticks never double-clone Chain.Validators()
// for the same height/tip (Round-8 P2 #12).
func (p *PeerNode) activeConsensusContext() (vs *ledger.ValidatorSet, curH uint64, tipHash ncrypto.Hash, genesisHash ncrypto.Hash) {
	if rt := p.syncRuntimeV11(); rt != nil {
		p.chainMu.RLock()
		state := rt.state
		p.chainMu.RUnlock()
		return state.State.Committee.Validators, state.Height(), state.TipHeader().Hash(), state.GenesisHash()
	}
	readChainMeta := func() (hasVals bool, h uint64, tip ncrypto.Hash, gen ncrypto.Hash, valHashAtZero ncrypto.Hash) {
		p.chainMu.RLock()
		hasVals = p.Chain.HasValidators()
		h = p.Chain.Height()
		if p.Chain.BlockCount() > 0 {
			tip = p.Chain.TipHash()
			gen = p.Chain.GenesisHash()
		}
		if hasVals && h == 0 {
			valHashAtZero = p.Chain.ValidatorsHash()
		}
		p.chainMu.RUnlock()
		return
	}

	hasVals, curH, tipHash, genesisHash, valHashAtZero := readChainMeta()
	if !hasVals {
		return nil, curH, tipHash, genesisHash
	}
	nextH := curH + 1

	p.bftMu.Lock()
	if p.bft.cachedValSet != nil &&
		p.bft.cachedValSetHeight == nextH &&
		p.bft.cachedValSetTip == tipHash &&
		(curH > 0 || p.bft.cachedValSetHash == valHashAtZero) {
		vs = p.bft.cachedValSet
		p.bftMu.Unlock()
		return vs, curH, tipHash, genesisHash
	}
	p.bftMu.Unlock()

	p.valSetFillMu.Lock()
	defer p.valSetFillMu.Unlock()

	hasVals, curH, tipHash, genesisHash, valHashAtZero = readChainMeta()
	if !hasVals {
		return nil, curH, tipHash, genesisHash
	}
	nextH = curH + 1

	p.bftMu.Lock()
	if p.bft.cachedValSet != nil &&
		p.bft.cachedValSetHeight == nextH &&
		p.bft.cachedValSetTip == tipHash &&
		(curH > 0 || p.bft.cachedValSetHash == valHashAtZero) {
		vs = p.bft.cachedValSet
		p.bftMu.Unlock()
		return vs, curH, tipHash, genesisHash
	}
	p.bftMu.Unlock()

	p.chainMu.RLock()
	vs = p.Chain.Validators()
	curH = p.Chain.Height()
	if p.Chain.BlockCount() > 0 {
		tipHash = p.Chain.TipHash()
		genesisHash = p.Chain.GenesisHash()
	}
	if vs != nil && curH == 0 {
		valHashAtZero = p.Chain.ValidatorsHash()
	}
	p.chainMu.RUnlock()
	if vs == nil {
		return nil, curH, tipHash, genesisHash
	}
	nextH = curH + 1

	p.bftMu.Lock()
	p.bft.cachedValSetHeight = nextH
	p.bft.cachedValSetTip = tipHash
	p.bft.cachedValSetHash = valHashAtZero
	p.bft.cachedValSet = vs
	p.bft.valSetFetches++
	p.bftMu.Unlock()
	return vs, curH, tipHash, genesisHash
}

// currentNewRoundStep returns this node's current CometBFT (Height, Round, Step).
func (p *PeerNode) currentNewRoundStep() NewRoundStepMsg {
	p.bftMu.Lock()
	h := p.bft.height
	r := p.bft.round
	s := uint8(p.bft.step)
	p.bftMu.Unlock()
	if h == 0 {
		p.chainMu.RLock()
		h = p.heightLocked() + 1
		p.chainMu.RUnlock()
	}
	return NewRoundStepMsg{Height: h, Round: r, Step: s}
}

func (p *PeerNode) popChangedNewRoundStepLocked() (NewRoundStepMsg, bool) {
	if p.bft.height == 0 {
		return NewRoundStepMsg{}, false
	}
	cur := NewRoundStepMsg{
		Height: p.bft.height,
		Round:  p.bft.round,
		Step:   uint8(p.bft.step),
	}
	if cur == p.bft.lastBroadcastNRS {
		return NewRoundStepMsg{}, false
	}
	p.bft.lastBroadcastNRS = cur
	return cur, true
}

// BroadcastNewRoundStep advertises this node's current CometBFT (Height, Round, Step)
// to all handshaked peers so they can filter vote gossip by target height.
func (p *PeerNode) BroadcastNewRoundStep(nrs NewRoundStepMsg) {
	if nrs.Height == 0 {
		return
	}
	raw, err := encodeWireFrame(MsgNewRoundStep, nrs)
	if err != nil {
		return
	}
	for _, pc := range p.connectedPeers(nil) {
		if pc.session != nil {
			_ = pc.send(MsgNewRoundStep, p.roundStepForV11(nrs))
		} else {
			_ = pc.sendEncoded(MsgNewRoundStep, raw, nil)
		}
	}
}

// handleNewRoundStep validates and applies an incoming CometBFT MsgNewRoundStep
// to pc's PeerRoundState, immediately pushing any missing votes if pc just
// advanced to our active consensus height. Returns true if the message was
// objectively malformed/out-of-range so readLoop can penalize pc.
func (p *PeerNode) handleNewRoundStep(pc *peerConn, payload []byte) bool {
	var nrs NewRoundStepMsg
	lastRound := int64(-1)
	decoder := gob.NewDecoder(bytes.NewReader(payload))
	if pc != nil && pc.session != nil {
		var msg roundStepV11
		if err := decoder.Decode(&msg); err != nil {
			return true
		}
		nrs = NewRoundStepMsg{Height: msg.Height, Round: msg.Round, Step: msg.Step}
		lastRound = msg.LastCommitRound
		if lastRound < -1 || lastRound > int64(ledger.MaxBFTRound) {
			return true
		}
	} else if err := decoder.Decode(&nrs); err != nil {
		return true
	}
	if nrs.Height == 0 || nrs.Round > ledger.MaxBFTRound || nrs.Step > uint8(StepPrecommit) {
		return true
	}
	if pc == nil {
		return false
	}
	before := pc.peerRoundState()
	if pc.updatePeerRoundStateWithCommit(nrs, lastRound) || (pc.session != nil && nrs.Height == before.Height && nrs.Round > before.Round) {
		p.gossipActiveVotesToPeer(pc, nrs.Height)
	}
	return false
}

// gossipActiveVotesToPeer pushes all locally known active-height votes missing
// from pc once pc's PeerRoundState matches targetHeight (Round-7 P1 #3).
func (p *PeerNode) gossipActiveVotesToPeer(pc *peerConn, targetHeight uint64) {
	if pc == nil || targetHeight == 0 {
		return
	}
	vs, curH, _, _ := p.activeConsensusContext()
	if pc.session != nil && curH == targetHeight {
		p.pushLastCommitV11(pc, targetHeight)
		return
	}
	if vs == nil || curH+1 != targetHeight {
		return
	}
	if pc.session != nil {
		p.sendActiveVotesToPeer(pc, p.collectPeerVotesV11(pc, vs, targetHeight))
		return
	}
	var toSend []outboundBFTMsg
	p.bftMu.Lock()
	if p.bft.halted {
		p.bftMu.Unlock()
		return
	}
	if p.bft.height == targetHeight {
		collectRound := func(r uint32) {
			hr := hrKey{Height: targetHeight, Round: r}
			for _, v := range vs.Validators {
				if vm, ok := p.bft.prevotes[hr][v.Address]; ok {
					toSend = append(toSend, outboundBFTMsg{msgType: MsgPrevote, vote: vm})
				}
				if vm, ok := p.bft.precommits[hr][v.Address]; ok {
					toSend = append(toSend, outboundBFTMsg{msgType: MsgPrecommit, vote: vm})
				}
			}
		}
		curR := p.bft.round
		collectRound(curR)
		if p.bft.maxRoundSeen > curR {
			collectRound(p.bft.maxRoundSeen)
		}
	}
	p.bftMu.Unlock()

	p.sendActiveVotesToPeer(pc, toSend)
}

func (p *PeerNode) sendActiveVotesToPeer(pc *peerConn, toSend []outboundBFTMsg) {
	for _, m := range toSend {
		if !pc.tryClaimVoteSend(m.vote) {
			continue
		}
		p.bftMu.Lock()
		p.bft.gossipVotesSent++
		p.bftMu.Unlock()
		vote := m.vote
		onDrop := func() {
			pc.unclaimVoteSend(vote)
			p.bftMu.Lock()
			if p.bft.gossipVotesSent > 0 {
				p.bft.gossipVotesSent--
			}
			p.bftMu.Unlock()
		}
		if err := pc.sendWithOnDrop(m.msgType, vote, onDrop); err != nil {
			onDrop()
		}
	}
}

// CurrentRoundForHeight returns this peer's active Tendermint consensus round for height.
func (p *PeerNode) CurrentRoundForHeight(height uint64) uint32 {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.height != height {
		return 0
	}
	return p.bft.round
}

// BFTLockState returns a snapshot of this peer's Tendermint locked & valid state at height.
func (p *PeerNode) BFTLockState(height uint64) (lockedRound int64, lockedHash ncrypto.Hash, validRound int64, validHash ncrypto.Hash) {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.height != height {
		return -1, ncrypto.Hash{}, -1, ncrypto.Hash{}
	}
	vh := p.bft.validHashV11
	if p.bft.validValue != nil {
		vh = p.bft.validValue.Hash()
	}
	return p.bft.lockedRound, p.bft.lockedBlockHash, p.bft.validRound, vh
}

// CurrentStepForHeight returns this peer's active Tendermint consensus step
// (0=Propose, 1=Prevote, 2=Precommit) for height.
func (p *PeerNode) CurrentStepForHeight(height uint64) uint8 {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.height != height {
		return 0
	}
	return uint8(p.bft.step)
}

// GossipCurrentBFTVotes re-broadcasts known BFT prevotes and precommits for the
// active consensus height/round to connected peers and evaluates any newly
// enabled Tendermint state transitions or timers. This implements CometBFT-style
// periodic vote gossip so validators recovering from crash/restart converge
// without stalling.
// isFatalWALError reports whether err is an unrecoverable WAL persistence or
// self-validation corruption error requiring immediate CometBFT-style halt.
func isFatalWALError(err error) bool {
	return errors.Is(err, ErrFatalWALPersist) || errors.Is(err, ErrSignStateCorrupt)
}

func (p *PeerNode) GossipCurrentBFTVotes() {
	if p.FatalError() != nil {
		return
	}
	vs, curH, _, genesisHash := p.activeConsensusContext()
	if vs == nil {
		return
	}

	nextH := curH + 1
	var toGossip []outboundBFTMsg
	var outbound []outboundBFTMsg
	var commitBlk *ledger.Block
	var commitQC *ledger.QuorumCertificate

	p.bftMu.Lock()
	if p.bft.halted {
		p.bftMu.Unlock()
		return
	}
	if recErr := p.resetHeightLocked(nextH); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return
	}
	outbound, commitBlk, commitQC, stateErr := p.advanceBFTStateLocked(vs, genesisHash)
	if isFatalWALError(stateErr) {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(stateErr)
		return
	}

	collectRound := func(r uint32) {
		hr := hrKey{Height: nextH, Round: r}
		for _, v := range vs.Validators {
			if vm, ok := p.bft.prevotes[hr][v.Address]; ok {
				toGossip = append(toGossip, outboundBFTMsg{msgType: MsgPrevote, vote: vm})
			}
			if vm, ok := p.bft.precommits[hr][v.Address]; ok {
				toGossip = append(toGossip, outboundBFTMsg{msgType: MsgPrecommit, vote: vm})
			}
		}
	}
	if p.transport == nil {
		curR := p.bft.round
		collectRound(curR)
		if p.bft.maxRoundSeen > curR {
			collectRound(p.bft.maxRoundSeen)
		}
	}
	type lastCommitGossipItem struct {
		vote   BFTVoteMsg
		valIdx int
	}
	var lastCommitToGossip []lastCommitGossipItem
	var lastCommitNumVals int
	if curH > 0 && p.bft.lastCommitHeight == curH && len(p.bft.lastCommitVotes) > 0 {
		lastCommitNumVals = len(p.bft.lastCommitVotes)
		for idx, vm := range p.bft.lastCommitVotes {
			if vm != nil {
				lastCommitToGossip = append(lastCommitToGossip, lastCommitGossipItem{vote: *vm, valIdx: idx})
			}
		}
	}
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()

	if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}
	if p.transport != nil {
		for _, pc := range p.connectedPeers(nil) {
			p.gossipActiveVotesToPeer(pc, nextH)
		}
	} else {
		p.flushOutboundBFT(toGossip)
	}
	p.flushOutboundBFT(outbound)
	for _, item := range lastCommitToGossip {
		p.broadcastLastCommitVote(MsgPrecommit, item.vote, item.valIdx, lastCommitNumVals, nil)
	}
	if commitQC != nil {
		p.commitQuorum(commitBlk, commitQC)
	} else {
		p.requestPendingQuorumBlockIfNeeded(true, false)
	}
}

func (p *PeerNode) voteGossipInterval() time.Duration {
	if p.VoteGossipInterval > 0 {
		return p.VoteGossipInterval
	}
	return 200 * time.Millisecond
}

// startBFTVoteGossipLoop launches a background goroutine that periodically
// gossips current-round BFT votes (stopped cleanly on PeerNode.Close).
func (p *PeerNode) startBFTVoteGossipLoop() {
	p.bftMu.Lock()
	if p.bft.voteGossipStarted {
		p.bftMu.Unlock()
		return
	}
	p.bft.voteGossipStarted = true
	p.bftMu.Unlock()

	interval := p.voteGossipInterval()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-p.closed:
				return
			case <-ticker.C:
				p.GossipCurrentBFTVotes()
			}
		}
	}()
}

// EnsureBFTHeight initializes the Tendermint state machine for height and arms
// timeoutPropose if this validator has not yet started the current round timer.
func (p *PeerNode) EnsureBFTHeight(height uint64) {
	p.bftMu.Lock()
	if p.bft.halted {
		p.bftMu.Unlock()
		return
	}
	if recErr := p.resetHeightLocked(height); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return
	}
	if p.bft.step == StepPropose {
		p.scheduleProposeTimerLocked(p.bft.height, p.bft.round)
	}
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()
	if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}
}

// BroadcastProposalMsg broadcasts a signed Wire v8 ProposalMsg to connected peers.
func (p *PeerNode) BroadcastProposalMsg(pm *ProposalMsg, exclude *peerConn) {
	if pm == nil {
		return
	}
	raw, err := encodeWireFrame(MsgProposal, *pm)
	if err != nil {
		return
	}
	for _, pc := range p.connectedPeers(exclude) {
		_ = pc.sendEncoded(MsgProposal, raw, nil)
	}
}

// BroadcastBFTVote broadcasts a signed MsgPrevote or MsgPrecommit ONLY to
// connected peers whose CometBFT PeerRoundState height matches msg.Height and
// that are not already known to hold msg, marking the vote sent ONLY when the
// peer is at msg.Height (SPEC-003 §4.5.6, Round-7 P1 #3).
func (p *PeerNode) BroadcastBFTVote(msgType byte, msg BFTVoteMsg, exclude *peerConn) {
	raw, err := encodeWireFrame(msgType, msg)
	if err != nil {
		return
	}
	peers := p.connectedPeers(exclude)
	for _, pc := range peers {
		if pc.session != nil {
			peer := pc.peerRoundState()
			if peer.Height != msg.Height || msg.Round < peer.Round {
				continue
			}
			if msg.Round > peer.Round {
				p.gossipActiveVotesToPeer(pc, msg.Height)
				continue
			}
		}
		if !pc.tryClaimVoteSend(msg) {
			continue
		}
		p.bftMu.Lock()
		p.bft.gossipVotesSent++
		p.bftMu.Unlock()
		target := pc
		onDrop := func() {
			target.unclaimVoteSend(msg)
			p.bftMu.Lock()
			if p.bft.gossipVotesSent > 0 {
				p.bft.gossipVotesSent--
			}
			p.bftMu.Unlock()
		}
		if err := target.sendEncoded(msgType, raw, onDrop); err != nil {
			onDrop()
		}
	}
	if p.transport != nil {
		p.announceVoteMajority(VoteSetMaj23Msg{msg.Height, msg.Round, msg.VoteType, msg.BlockHash})
	}
}

func (p *PeerNode) flushOutboundBFT(msgs []outboundBFTMsg) {
	for _, m := range msgs {
		p.BroadcastBFTVote(m.msgType, m.vote, nil)
	}
}

func (p *PeerNode) onBFTHeightCommitted(blk *ledger.Block) {
	if blk == nil {
		return
	}
	h := blk.Header.Height
	nextH := h + 1
	bHash := blk.Hash()

	// Preserve both #38 VerifyConsensusContext (if WAL persisted nextH ahead of
	// an earlier tip) AND #50 CometBFT LastCommit archival (Round-11 P0 #2).
	p.chainMu.RLock()
	vsAtH := p.Chain.ValidatorSetAtHeight(h)
	sched := p.Chain.Schedule()
	activeVS := p.Chain.Validators()
	genesisHash := p.Chain.GenesisHash()
	p.chainMu.RUnlock()

	p.bftMu.Lock()
	signState := p.bft.signState
	p.bftMu.Unlock()
	if signState != nil {
		st := signState.State()
		if st.ValidHeight == nextH || st.LockedHeight == nextH {
			if err := signState.VerifyConsensusContext(nextH, &sched, func(vh uint64) *ledger.ValidatorSet {
				if vh == nextH {
					return activeVS
				}
				return nil
			}); err != nil {
				p.triggerFatalConsensusStop(err)
				return
			}
		}
	}

	p.archiveCommit(h, bHash, blk.QC, vsAtH, genesisHash)
	p.bftMu.Lock()
	waiters := p.bft.commitWaiters[h]
	delete(p.bft.commitWaiters, h)
	p.bftMu.Unlock()
	for _, ch := range waiters {
		select {
		case ch <- blk:
		default:
		}
	}
}

func (p *PeerNode) archiveCommit(h uint64, bHash ncrypto.Hash, qc *ledger.QuorumCertificate, vsAtH *ledger.ValidatorSet, genesisHash ncrypto.Hash) {
	nextH := h + 1
	p.bftMu.Lock()
	equivocations := p.archiveCommitLocked(h, bHash, qc, vsAtH, genesisHash)
	var recErr error
	if p.bft.height <= h {
		recErr = p.resetHeightLocked(nextH)
	}
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()

	for _, ev := range equivocations {
		p.submitAndBroadcastEquivocation(ev)
	}

	if recErr != nil {
		p.triggerFatalConsensusStop(recErr)
	} else if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}

}

// Startup restores the same vote tables without emitting network messages.
func (p *PeerNode) archiveCommitLocked(h uint64, bHash ncrypto.Hash, qc *ledger.QuorumCertificate, vsAtH *ledger.ValidatorSet, genesisHash ncrypto.Hash) []*ledger.EquivocationEvidence {
	var equivocations []*ledger.EquivocationEvidence
	// Archive CometBFT LastCommit for height h BEFORE resetHeightLocked(h+1) clears
	// active height maps:
	//   - lastCommitVotes holds ONLY verified precommits at commitRound voting for
	//     bHash (strictly <= len(Validators) entries, indexed by validator index).
	//   - lastCommitSeenPrevotes/Precommits retain rounds <= commitRound strictly
	//     for local equivocation detection (never gossiped).
	//   - If resetHeightLocked(h+1) already ran before onBFTHeightCommitted(blk),
	//     consume the single retained pendingArchive snapshot for h and release it.
	//   - If handleBFTVote already initialized lastCommitHeight == h during the
	//     post-ApplyBlock gap, merge existing lastCommitSeen* rather than overwriting
	//     and report any equivocations discovered during merge.
	if h > 0 && h >= p.bft.lastCommitHeight && vsAtH != nil {
		commitRound := uint32(0)
		if qc != nil {
			commitRound = qc.Round
		}
		valIdx := make(map[ncrypto.Address]int, len(vsAtH.Validators))
		for i, v := range vsAtH.Validators {
			valIdx[v.Address] = i
		}
		lcVotes := make([]*BFTVoteMsg, len(vsAtH.Validators))
		seenPrevotes := make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
		seenPrecommits := make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)

		mergeVoteLocked := func(target map[hrKey]map[ncrypto.Address]BFTVoteMsg, vm BFTVoteMsg) {
			if vm.Height != h || vm.Round > commitRound {
				return
			}
			hr := hrKey{Height: h, Round: vm.Round}
			if target[hr] == nil {
				target[hr] = make(map[ncrypto.Address]BFTVoteMsg)
			}
			if existing, exists := target[hr][vm.Vote.ValidatorAddr]; !exists {
				target[hr][vm.Vote.ValidatorAddr] = vm
			} else if existing.BlockHash != vm.BlockHash {
				if ev := p.recordEquivocationLocked(vsAtH, genesisHash, existing, vm); ev != nil {
					equivocations = append(equivocations, ev)
				}
			}
			if vm.VoteType == ledger.VoteTypeCommit && vm.BlockHash == bHash && vm.BlockHash != (ncrypto.Hash{}) {
				if idx, ok := valIdx[vm.Vote.ValidatorAddr]; ok {
					p.recordObservedCommitSignatureLocked(vm.Vote.ValidatorAddr, h)
					if vm.Round == commitRound && lcVotes[idx] == nil {
						vmCopy := vm
						lcVotes[idx] = &vmCopy
					}
				}
			}
		}

		// 1. Merge any votes already recorded into lastCommitSeen* during the
		//    post-ApplyBlock / pre-archive gap (never overwrite them).
		if p.bft.lastCommitHeight == h {
			for r := uint32(0); r <= commitRound; r++ {
				hr := hrKey{Height: h, Round: r}
				if pvMap := p.bft.lastCommitSeenPrevotes[hr]; len(pvMap) > 0 {
					for _, v := range vsAtH.Validators {
						if vm, ok := pvMap[v.Address]; ok {
							mergeVoteLocked(seenPrevotes, vm)
						}
					}
				}
				if pcMap := p.bft.lastCommitSeenPrecommits[hr]; len(pcMap) > 0 {
					for _, v := range vsAtH.Validators {
						if vm, ok := pcMap[v.Address]; ok {
							mergeVoteLocked(seenPrecommits, vm)
						}
					}
				}
			}
		}

		// 2. Archive height-h votes from active tables or, if resetHeightLocked(h+1)
		//    already ran, from the retained pendingArchive tables (released immediately).
		var srcPrevotes map[hrKey]map[ncrypto.Address]BFTVoteMsg
		var srcPrecommits map[hrKey]map[ncrypto.Address]BFTVoteMsg
		var srcMaxRound uint32
		hasSrc := false
		if p.bft.height == h {
			srcPrevotes = p.bft.prevotes
			srcPrecommits = p.bft.precommits
			srcMaxRound = p.bft.maxRoundSeen
			hasSrc = true
		} else if p.bft.pendingArchiveHeight == h {
			srcPrevotes = p.bft.pendingArchivePrevotes
			srcPrecommits = p.bft.pendingArchivePrecommits
			srcMaxRound = p.bft.pendingArchiveMaxRoundSeen
			hasSrc = true
		}
		if p.bft.pendingArchiveHeight <= h {
			p.clearPendingArchiveLocked()
		}
		if hasSrc {
			limitR := srcMaxRound
			if commitRound < limitR {
				limitR = commitRound
			}
			for r := uint32(0); r <= limitR; r++ {
				hr := hrKey{Height: h, Round: r}
				if pvMap := srcPrevotes[hr]; len(pvMap) > 0 {
					for _, v := range vsAtH.Validators {
						if vm, ok := pvMap[v.Address]; ok {
							mergeVoteLocked(seenPrevotes, vm)
						}
					}
				}
				if pcMap := srcPrecommits[hr]; len(pcMap) > 0 {
					for _, v := range vsAtH.Validators {
						if vm, ok := pcMap[v.Address]; ok {
							mergeVoteLocked(seenPrecommits, vm)
						}
					}
				}
			}
		}

		// 3. Merge QC votes from qc (detecting any equivocation against votes
		//    already recorded for the same validator at commitRound).
		if qc != nil {
			for _, cv := range qc.Votes {
				vm := BFTVoteMsg{
					Height:    h,
					Round:     commitRound,
					VoteType:  ledger.VoteTypeCommit,
					BlockHash: bHash,
					Vote:      cv,
				}
				mergeVoteLocked(seenPrecommits, vm)
			}
		}

		p.bft.lastCommitHeight = h
		p.bft.lastCommitArchivedHeight = h
		p.bft.lastCommitBlockHash = bHash
		p.bft.lastCommitCommitRound = commitRound
		p.bft.lastCommitValSet = vsAtH
		p.bft.lastCommitValIdx = valIdx
		p.bft.lastCommitVotes = lcVotes
		p.bft.lastCommitSeenPrevotes = seenPrevotes
		p.bft.lastCommitSeenPrecommits = seenPrecommits
	} else if p.bft.pendingArchiveHeight <= h {
		p.clearPendingArchiveLocked()
	}
	return equivocations
}

func (p *PeerNode) recordRoundSenderLocked(h uint64, r uint32, addr ncrypto.Address) {
	key := hrKey{Height: h, Round: r}
	if p.bft.roundSenders[key] == nil {
		p.bft.roundSenders[key] = make(map[ncrypto.Address]bool)
	}
	p.bft.roundSenders[key][addr] = true
	if r > p.bft.maxRoundSeen {
		p.bft.maxRoundSeen = r
	}
}

func (p *PeerNode) senderPowerForRoundLocked(vs *ledger.ValidatorSet, h uint64, r uint32) uint64 {
	senders := p.bft.roundSenders[hrKey{Height: h, Round: r}]
	if len(senders) == 0 {
		return 0
	}
	var power uint64
	for _, v := range vs.Validators {
		if senders[v.Address] {
			power += v.VotingPower
		}
	}
	return power
}

func (p *PeerNode) votePowerForHashLocked(vs *ledger.ValidatorSet, logs map[hrKey]map[ncrypto.Address]BFTVoteMsg, h uint64, r uint32, target ncrypto.Hash) uint64 {
	m := logs[hrKey{Height: h, Round: r}]
	if len(m) == 0 {
		return 0
	}
	var power uint64
	for _, v := range vs.Validators {
		if vm, ok := m[v.Address]; ok && vm.BlockHash == target {
			power += v.VotingPower
		}
	}
	return power
}

func (p *PeerNode) anyVotePowerLocked(vs *ledger.ValidatorSet, logs map[hrKey]map[ncrypto.Address]BFTVoteMsg, h uint64, r uint32) uint64 {
	m := logs[hrKey{Height: h, Round: r}]
	if len(m) == 0 {
		return 0
	}
	var power uint64
	for _, v := range vs.Validators {
		if _, ok := m[v.Address]; ok {
			power += v.VotingPower
		}
	}
	return power
}

func (p *PeerNode) collectVotesLocked(vs *ledger.ValidatorSet, logs map[hrKey]map[ncrypto.Address]BFTVoteMsg, h uint64, r uint32, target ncrypto.Hash) []ledger.CommitVote {
	m := logs[hrKey{Height: h, Round: r}]
	if len(m) == 0 {
		return nil
	}
	out := make([]ledger.CommitVote, 0, len(m))
	for _, v := range vs.Validators {
		if vm, ok := m[v.Address]; ok && vm.BlockHash == target {
			out = append(out, vm.Vote)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i].ValidatorAddr[:], out[j].ValidatorAddr[:]) < 0
	})
	return out
}

func (p *PeerNode) findPrecommitQuorumLocked(vs *ledger.ValidatorSet, h uint64, r uint32) (ncrypto.Hash, bool) {
	m := p.bft.precommits[hrKey{Height: h, Round: r}]
	if len(m) == 0 {
		return ncrypto.Hash{}, false
	}
	type hashPower struct {
		hash  ncrypto.Hash
		power uint64
	}
	quorum := vs.QuorumPower()
	var counts []hashPower
	for _, v := range vs.Validators {
		vm, ok := m[v.Address]
		if !ok || vm.BlockHash.IsZero() {
			continue
		}
		found := false
		for i := range counts {
			if counts[i].hash == vm.BlockHash {
				counts[i].power += v.VotingPower
				if counts[i].power >= quorum {
					return counts[i].hash, true
				}
				found = true
				break
			}
		}
		if !found {
			if v.VotingPower >= quorum {
				return vm.BlockHash, true
			}
			counts = append(counts, hashPower{hash: vm.BlockHash, power: v.VotingPower})
		}
	}
	return ncrypto.Hash{}, false
}

func (p *PeerNode) castVoteLocked(vs *ledger.ValidatorSet, genesisHash ncrypto.Hash, h uint64, r uint32, voteType ledger.VoteType, blockHash ncrypto.Hash) (*outboundBFTMsg, error) {
	if p.bft.halted {
		return nil, p.haltedFatalErrLocked()
	}
	kp := p.bft.validatorKey
	if kp == nil || !vs.HasValidator(kp.Address) {
		return nil, nil
	}
	if p.bft.signState == nil {
		return nil, ErrSignStateRequired
	}
	if p.bft.signState.wireV11 && blockHash != (ncrypto.Hash{}) {
		b := p.bft.blocksV11[blockHash]
		if b == nil {
			return nil, ledger.ErrInvalidBlock
		}
		header, err := b.votingHeader(len(vs.Validators))
		if err != nil || header.Hash() != blockHash || header.Height != h {
			return nil, ledger.ErrInvalidBlock
		}
	}
	key := hrKey{Height: h, Round: r}
	var targetMap map[hrKey]map[ncrypto.Address]BFTVoteMsg
	var msgType byte
	if voteType == ledger.VoteTypePrevote {
		targetMap = p.bft.prevotes
		msgType = MsgPrevote
	} else {
		targetMap = p.bft.precommits
		msgType = MsgPrecommit
	}
	if existing, ok := targetMap[key][kp.Address]; ok {
		if existing.BlockHash == blockHash {
			return nil, nil // already cast exact vote
		}
		return nil, ErrDoubleSignPrevented
	}
	cv, err := p.bft.signState.SignAndPersistVote(kp, genesisHash, h, r, voteType, blockHash)
	if err != nil {
		return nil, err
	}
	vm := BFTVoteMsg{
		Height:    h,
		Round:     r,
		VoteType:  voteType,
		BlockHash: blockHash,
		Vote:      cv,
	}
	if targetMap[key] == nil {
		targetMap[key] = make(map[ncrypto.Address]BFTVoteMsg)
	}
	targetMap[key][kp.Address] = vm
	p.recordRoundSenderLocked(h, r, kp.Address)
	return &outboundBFTMsg{msgType: msgType, vote: vm}, nil
}

// advanceBFTStateLocked evaluates all Tendermint Algorithm 1 transition rules
// (arXiv:1807.04938v3, lines 22-56) to a fixed point under p.bftMu, returning
// outbound vote messages to broadcast and an optional finalized (block, QC).
func (p *PeerNode) advanceBFTStateLocked(vs *ledger.ValidatorSet, genesisHash ncrypto.Hash) ([]outboundBFTMsg, *ledger.Block, *ledger.QuorumCertificate, error) {
	if p.bft.halted {
		return nil, nil, nil, p.haltedFatalErrLocked()
	}
	if vs == nil || p.bft.height == 0 {
		return nil, nil, nil, nil
	}
	h := p.bft.height
	quorum := vs.QuorumPower()
	skip := vs.SkipPower()
	var zeroHash ncrypto.Hash
	var outbound []outboundBFTMsg

	for iter := 0; iter < 64; iter++ {
		progress := false

		// Rule 8 (Lines 49-54): Commit on >= QuorumPower precommits for ANY round r.
		for r := uint32(0); r <= p.bft.maxRoundSeen; r++ {
			if blkHash, ok := p.findPrecommitQuorumLocked(vs, h, r); ok {
				votes := p.collectVotesLocked(vs, p.bft.precommits, h, r, blkHash)
				qc := &ledger.QuorumCertificate{
					Height:    h,
					Round:     r,
					BlockHash: blkHash,
					Votes:     votes,
				}
				if p.bft.blocksV11[blkHash] != nil {
					p.clearPendingQuorumLocked()
					return outbound, nil, qc, nil
				}
				if blk, haveBlk := p.bft.blocksByHash[blkHash]; haveBlk && blk != nil {
					p.bft.pendingQuorumHeight = 0
					p.bft.pendingQuorumHash = ncrypto.Hash{}
					p.bft.pendingQuorumQC = nil
					return outbound, blk, qc, nil
				}
				// Round-10 P0 #2: We observed >= 2/3 precommits for blkHash at height h
				// without possessing the block body locally. Record pendingQuorumQC so
				// the caller fetches the block by hash and routes it through commitWithQC.
				p.bft.pendingQuorumHeight = h
				p.bft.pendingQuorumHash = blkHash
				p.bft.pendingQuorumQC = qc
			}
		}

		// Rule 9 (Lines 55-56): Skip to highest round r > round_p with >= SkipPower (f+1) distinct senders.
		highestSkip := p.bft.round
		for r := p.bft.round + 1; r <= p.bft.maxRoundSeen; r++ {
			if p.senderPowerForRoundLocked(vs, h, r) >= skip {
				highestSkip = r
			}
		}
		if highestSkip > p.bft.round {
			p.enterRoundLocked(h, highestSkip)
			progress = true
		}

		curR := p.bft.round
		prop := p.bft.proposalsByHR[hrKey{Height: h, Round: curR}]

		// Rules 2 & 3 (Lines 22-33): Upon Proposal in StepPropose -> cast Prevote.
		if p.bft.step == StepPropose && prop != nil {
			height, vr := prop.coordinates()
			if vr == -1 {
				// Rule 2 (Lines 22-27) + CometBFT PBTS (fresh proposal only):
				voteHash := zeroHash
				if prop.Valid && prop.Timely && (p.bft.lockedRound == -1 || p.bft.lockedBlockHash == prop.BlockHash) {
					voteHash = prop.BlockHash
				}
				out, err := p.castVoteLocked(vs, genesisHash, h, curR, ledger.VoteTypePrevote, voteHash)
				if err != nil {
					return outbound, nil, nil, err
				}
				if out != nil {
					outbound = append(outbound, *out)
				}
				p.bft.step = StepPrevote
				progress = true
			} else if vr >= 0 && vr < int64(curR) {
				// Rule 3 (Lines 28-33): POL re-proposal -> PBTS timeliness bypassed!
				// Accept either a cryptographically verified POL bundled in this
				// proposal (bound to exact height, ValidRound, BlockHash, and
				// active ValidatorSet) or >= QuorumPower locally logged prevotes.
				hasVerifiedPOL := prop.POLVerified &&
					height == h &&
					prop.POLValSetHash == vs.Hash()
				if hasVerifiedPOL || p.votePowerForHashLocked(vs, p.bft.prevotes, h, uint32(vr), prop.BlockHash) >= quorum {
					voteHash := zeroHash
					if prop.Valid && (p.bft.lockedRound <= vr || p.bft.lockedBlockHash == prop.BlockHash) {
						voteHash = prop.BlockHash
					}
					out, err := p.castVoteLocked(vs, genesisHash, h, curR, ledger.VoteTypePrevote, voteHash)
					if err != nil {
						return outbound, nil, nil, err
					}
					if out != nil {
						outbound = append(outbound, *out)
					}
					p.bft.step = StepPrevote
					progress = true
				}
			}
		}

		// Rule 5 (Lines 36-43): Proposal + >= QuorumPower prevotes for v while step >= StepPrevote (first time).
		if p.bft.step >= StepPrevote && prop != nil && prop.Valid && (prop.Block != nil || prop.v11 != nil) && !p.bft.lockedInRound[curR] {
			if p.votePowerForHashLocked(vs, p.bft.prevotes, h, curR, prop.BlockHash) >= quorum {
				polVotes := p.collectVotesLocked(vs, p.bft.prevotes, h, curR, prop.BlockHash)
				blkWire, werr := prop.encodeForWAL()
				if werr != nil {
					return outbound, nil, nil, fmt.Errorf("%w: encode lock/valid block for WAL: %v", ErrFatalWALPersist, werr)
				}
				updateLock := p.bft.step == StepPrevote
				nextLockedRound := p.bft.lockedRound
				nextLockedHash := p.bft.lockedBlockHash
				if updateLock {
					nextLockedRound = int64(curR)
					nextLockedHash = prop.BlockHash
				}
				// Round-9 P1 #4 (CometBFT WAL discipline): Persist lock/valid state to
				// disk BEFORE mutating any in-memory lock/valid fields; on error return
				// ErrFatalWALPersist without mutating memory so callers halt fatally.
				if p.bft.signState != nil {
					if err := p.bft.signState.PersistLockAndValid(
						h,
						updateLock,
						nextLockedRound,
						nextLockedHash,
						blkWire,
						int64(curR),
						prop.BlockHash,
						blkWire,
						polVotes,
					); err != nil {
						return outbound, nil, nil, err
					}
				}
				p.bft.lockedInRound[curR] = true
				if updateLock {
					p.bft.lockedValue = prop.Block
					p.bft.lockedRound = nextLockedRound
					p.bft.lockedBlockHash = nextLockedHash
				}
				// Unconditionally update validValue/validRound/validPOL even if already in StepPrecommit.
				p.bft.validValue = prop.Block
				if prop.v11 != nil {
					p.bft.validHashV11 = prop.BlockHash
				}
				p.bft.validRound = int64(curR)
				p.bft.validPOL = polVotes
				if updateLock {
					out, err := p.castVoteLocked(vs, genesisHash, h, curR, ledger.VoteTypeCommit, prop.BlockHash)
					if err != nil {
						return outbound, nil, nil, err
					}
					if out != nil {
						outbound = append(outbound, *out)
					}
					p.bft.step = StepPrecommit
				}
				progress = true
			}
		}

		// Rule 6 (Lines 44-46): >= QuorumPower prevotes for nil in StepPrevote -> Precommit(nil).
		if p.bft.step == StepPrevote && p.votePowerForHashLocked(vs, p.bft.prevotes, h, curR, zeroHash) >= quorum {
			out, err := p.castVoteLocked(vs, genesisHash, h, curR, ledger.VoteTypeCommit, zeroHash)
			if err != nil {
				return outbound, nil, nil, err
			}
			if out != nil {
				outbound = append(outbound, *out)
			}
			p.bft.step = StepPrecommit
			progress = true
		}

		// Rule 4 (Lines 34-35): >= QuorumPower any prevotes in StepPrevote for first time -> timeoutPrevote.
		if p.bft.step == StepPrevote && !p.bft.prevoteTimeoutScheduled[curR] {
			if p.anyVotePowerLocked(vs, p.bft.prevotes, h, curR) >= quorum {
				p.bft.prevoteTimeoutScheduled[curR] = true
				p.schedulePrevoteTimerLocked(h, curR)
			}
		}

		// Rule 7 (Lines 47-48): >= QuorumPower any precommits in curR for first time -> timeoutPrecommit.
		if !p.bft.precommitTimeoutScheduled[curR] {
			if p.anyVotePowerLocked(vs, p.bft.precommits, h, curR) >= quorum {
				p.bft.precommitTimeoutScheduled[curR] = true
				p.schedulePrecommitTimerLocked(h, curR)
			}
		}

		if !progress {
			break
		}
	}

	return outbound, nil, nil, nil
}

// OnTimeoutPropose implements Tendermint Algorithm 1 Lines 57-60:
// if still in (height, round, StepPropose), cast MsgPrevote(nil) and enter StepPrevote.
func (p *PeerNode) OnTimeoutPropose(height uint64, round uint32) {
	if p.FatalError() != nil {
		return
	}
	vs, curH, _, genesisHash := p.activeConsensusContext()
	if vs == nil || height != curH+1 {
		return
	}

	var outbound []outboundBFTMsg
	var commitBlk *ledger.Block
	var commitQC *ledger.QuorumCertificate

	var fatalErr error
	p.bftMu.Lock()
	if p.bft.halted || p.bft.timersClosed {
		p.bftMu.Unlock()
		return
	}
	if recErr := p.resetHeightLocked(height); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return
	}
	if p.bft.height == height && p.bft.round == round && p.bft.step == StepPropose {
		out, err := p.castVoteLocked(vs, genesisHash, height, round, ledger.VoteTypePrevote, ncrypto.Hash{})
		if isFatalWALError(err) {
			fatalErr = err
		} else if err == nil {
			if out != nil {
				outbound = append(outbound, *out)
			}
			p.bft.step = StepPrevote
			more, blk, qc, stateErr := p.advanceBFTStateLocked(vs, genesisHash)
			if isFatalWALError(stateErr) {
				fatalErr = stateErr
			} else {
				outbound = append(outbound, more...)
				commitBlk, commitQC = blk, qc
			}
		}
	}
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()

	if fatalErr != nil {
		p.triggerFatalConsensusStop(fatalErr)
		return
	}

	if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}
	p.flushOutboundBFT(outbound)
	if commitQC != nil {
		p.commitQuorum(commitBlk, commitQC)
	}
}

// OnTimeoutPrevote implements Tendermint Algorithm 1 Lines 61-64:
// if still in (height, round, StepPrevote), cast MsgPrecommit(nil) and enter StepPrecommit.
func (p *PeerNode) OnTimeoutPrevote(height uint64, round uint32) {
	if p.FatalError() != nil {
		return
	}
	vs, curH, _, genesisHash := p.activeConsensusContext()
	if vs == nil || height != curH+1 {
		return
	}

	var outbound []outboundBFTMsg
	var commitBlk *ledger.Block
	var commitQC *ledger.QuorumCertificate

	var fatalErr error
	p.bftMu.Lock()
	if p.bft.halted || p.bft.timersClosed {
		p.bftMu.Unlock()
		return
	}
	if recErr := p.resetHeightLocked(height); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return
	}
	if p.bft.height == height && p.bft.round == round && p.bft.step == StepPrevote {
		out, err := p.castVoteLocked(vs, genesisHash, height, round, ledger.VoteTypeCommit, ncrypto.Hash{})
		if isFatalWALError(err) {
			fatalErr = err
		} else if err == nil {
			if out != nil {
				outbound = append(outbound, *out)
			}
			p.bft.step = StepPrecommit
			more, blk, qc, stateErr := p.advanceBFTStateLocked(vs, genesisHash)
			if isFatalWALError(stateErr) {
				fatalErr = stateErr
			} else {
				outbound = append(outbound, more...)
				commitBlk, commitQC = blk, qc
			}
		}
	}
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()

	if fatalErr != nil {
		p.triggerFatalConsensusStop(fatalErr)
		return
	}

	if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}
	p.flushOutboundBFT(outbound)
	if commitQC != nil {
		p.commitQuorum(commitBlk, commitQC)
	}
}

// OnTimeoutPrecommit implements Tendermint Algorithm 1 Lines 65-67:
// if still on (height, round), advance to round + 1 (StepPropose).
func (p *PeerNode) OnTimeoutPrecommit(height uint64, round uint32) {
	if p.FatalError() != nil {
		return
	}
	vs, curH, _, genesisHash := p.activeConsensusContext()
	if vs == nil || height != curH+1 {
		return
	}

	var outbound []outboundBFTMsg
	var commitBlk *ledger.Block
	var commitQC *ledger.QuorumCertificate

	var fatalErr error
	p.bftMu.Lock()
	if p.bft.halted || p.bft.timersClosed {
		p.bftMu.Unlock()
		return
	}
	if recErr := p.resetHeightLocked(height); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return
	}
	if p.bft.height == height && p.bft.round == round && round < ledger.MaxBFTRound {
		p.enterRoundLocked(height, round+1)
		more, blk, qc, stateErr := p.advanceBFTStateLocked(vs, genesisHash)
		if isFatalWALError(stateErr) {
			fatalErr = stateErr
		} else {
			outbound = append(outbound, more...)
			commitBlk, commitQC = blk, qc
		}
	}
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()

	if fatalErr != nil {
		p.triggerFatalConsensusStop(fatalErr)
		return
	}

	if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}
	p.flushOutboundBFT(outbound)
	if commitQC != nil {
		p.commitQuorum(commitBlk, commitQC)
	}
}

// BuildSignedProposalMsg atomically fsyncs the proposal high-water mark to
// priv_validator_state.json (CometBFT write-WAL-before-broadcast, Round-8 P1 #6)
// and then constructs and signs a Wire v8+ ProposalMsg using this peer's local
// validator key.
func (p *PeerNode) BuildSignedProposalMsg(round uint32, validRound int64, blk *ledger.Block, pol []ledger.CommitVote) (*ProposalMsg, error) {
	if p.syncRuntimeV11() != nil {
		return nil, ErrSignStateRequired
	}
	if ferr := p.FatalError(); ferr != nil {
		return nil, ferr
	}
	p.bftMu.Lock()
	if p.bft.halted {
		err := p.haltedFatalErrLocked()
		p.bftMu.Unlock()
		return nil, err
	}
	kp := p.bft.validatorKey
	signState := p.bft.signState
	p.bftMu.Unlock()
	if kp == nil {
		return nil, ErrNoValidatorKey
	}
	if signState == nil {
		return nil, ErrSignStateRequired
	}
	if blk == nil || blk.QC != nil {
		return nil, ledger.ErrInvalidBlock
	}
	p.chainMu.RLock()
	var genesisHash ncrypto.Hash
	if p.Chain.BlockCount() > 0 {
		genesisHash = p.Chain.GenesisHash()
	}
	p.chainMu.RUnlock()

	emitBlk, sig, err := signState.SignAndPersistProposal(kp, genesisHash, round, validRound, blk)
	if err != nil {
		if isFatalWALError(err) {
			p.triggerFatalConsensusStop(err)
		}
		return nil, err
	}
	wb, err := toWireBlock(emitBlk)
	if err != nil {
		return nil, err
	}
	var polCopy []ledger.CommitVote
	if len(pol) > 0 {
		polCopy = make([]ledger.CommitVote, len(pol))
		copy(polCopy, pol)
	}
	return &ProposalMsg{
		Height:         emitBlk.Header.Height,
		Round:          round,
		ValidRound:     validRound,
		Block:          wb,
		POLPrevotes:    polCopy,
		Proposer:       kp.Address,
		ProposerPubKey: kp.PublicKeyBytes(),
		ProposerSig:    sig,
	}, nil
}

// ProposeBFTBlockOverP2P runs a full Round-0 cross-process Tendermint Wire v8 BFT round.
func (p *PeerNode) ProposeBFTBlockOverP2P(timestampUnix int64, timeout time.Duration) (*ledger.Block, error) {
	return p.ProposeBFTBlockOverP2PForRound(0, timestampUnix, timeout)
}

// ProposeBFTBlockOverP2PForRound runs a full cross-process Tendermint Algorithm 1
// round (arXiv:1807.04938v3, lines 11-21):
//  1. If validValue != nil (0 <= validRound < round), re-proposes validValue with
//     validRound and bundled POLPrevotes (preserving Block.Hash and bypassing PBTS).
//  2. Otherwise builds a fresh candidate block on an isolated dry-run clone (ValidRound = -1).
//  3. Signs ProposalMsg, drives the local Tendermint state machine (fsyncing WAL
//     before signing MsgPrevote), broadcasts MsgProposal + votes over TCP, and waits
//     until >= 2/3+ MsgPrecommit votes finalize the height.
func (p *PeerNode) ProposeBFTBlockOverP2PForRound(round uint32, timestampUnix int64, timeout time.Duration) (*ledger.Block, error) {
	if p.syncRuntimeV11() != nil {
		return nil, ErrSignStateRequired
	}
	if ferr := p.FatalError(); ferr != nil {
		return nil, ferr
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	p.bftMu.Lock()
	if p.bft.halted {
		err := p.haltedFatalErrLocked()
		p.bftMu.Unlock()
		return nil, err
	}
	kp := p.bft.validatorKey
	hasWAL := p.bft.signState != nil
	p.bftMu.Unlock()
	if kp == nil {
		return nil, ErrNoValidatorKey
	}
	if !hasWAL {
		return nil, ErrSignStateRequired
	}

	p.chainMu.RLock()
	vs := p.Chain.Validators()
	if vs == nil {
		p.chainMu.RUnlock()
		return nil, ledger.ErrEmptyValidatorSet
	}
	nextH := p.Chain.Height() + 1
	tipHash := p.Chain.Tip().Hash()
	genesisHash := p.Chain.GenesisHash()
	p.chainMu.RUnlock()

	expectedProp, propErr := vs.ProposerForRound(nextH, round, tipHash)
	if propErr != nil {
		return nil, propErr
	}
	if kp.Address != expectedProp.Address {
		return nil, fmt.Errorf("%w: round %d got %s, scheduled %s", ledger.ErrUnexpectedProposer, round, kp.Address.Short(), expectedProp.Address.Short())
	}

	var cand *ledger.Block
	var validRound int64 = -1
	var polPrevotes []ledger.CommitVote
	var existingPM *ProposalMsg

	p.bftMu.Lock()
	if recErr := p.resetHeightLocked(nextH); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return nil, recErr
	}
	if round > p.bft.round {
		p.enterRoundLocked(nextH, round)
	}
	// If we already constructed a proposal for (nextH, round), re-broadcast that exact
	// proposal idempotently (zero equivocation across retries).
	if prev := p.bft.proposalsByHR[hrKey{Height: nextH, Round: round}]; prev != nil && prev.Msg != nil && prev.Msg.Proposer == kp.Address && prev.Block != nil {
		existingPM = prev.Msg
		cand = prev.Block
		validRound = prev.Msg.ValidRound
	} else if p.bft.validValue != nil && p.bft.validRound >= 0 && p.bft.validRound < int64(round) && len(p.bft.validPOL) > 0 {
		// Tendermint Algorithm 1 Lines 15-16: re-propose validValue with validRound & POLPrevotes!
		cand = p.bft.validValue
		validRound = p.bft.validRound
		polPrevotes = make([]ledger.CommitVote, len(p.bft.validPOL))
		copy(polPrevotes, p.bft.validPOL)
	}
	p.bftMu.Unlock()

	if cand == nil {
		var examPayload *ledger.BlockExamPayload
		p.chainMu.RLock()
		curEp := p.Chain.ActiveEpochNumber()
		_, hCommit, hExam, _, _ := p.Chain.Schedule().Bounds(curEp)
		curTipHash := p.Chain.Tip().Hash()
		var hCommitTs int64
		if b, ok := p.Chain.BlockAt(hCommit); ok {
			hCommitTs = b.Header.TimestampUnix
		}
		builder := p.BuildExamPayload
		p.chainMu.RUnlock()

		// Phase A2: Fetch/assemble exam strictly OUTSIDE consensus before proposing H_exam+1.
		if nextH == hExam+1 {
			if builder == nil {
				return nil, ledger.ErrExamPayloadInvalid
			}
			var berr error
			examPayload, berr = builder(curEp, hCommitTs, curTipHash)
			if berr != nil {
				return nil, berr
			}
		}

		p.chainMu.RLock()
		var dropped []ledger.TxRejection
		var err error
		cand, dropped, err = p.Chain.BuildCandidateBlockForRoundWithExamReport(kp, round, timestampUnix, examPayload)
		p.chainMu.RUnlock()
		if len(dropped) > 0 {
			p.chainMu.Lock()
			for _, rej := range dropped {
				if rej.Nonce <= p.Chain.NextNonce(rej.Sender) {
					p.Chain.EvictMempoolTx(rej.TxID)
				}
			}
			p.chainMu.Unlock()
			if cb := p.OnTxDropped; cb != nil {
				cb(dropped)
			}
		}
		if err != nil {
			if errors.Is(err, protocol.ErrInternalDASInvariant) {
				p.triggerFatalConsensusStop(err)
			}
			return nil, err
		}
	}
	if serr := CheckProducedBlockSize(cand, len(vs.Validators)); serr != nil {
		return nil, serr
	}

	pm := existingPM
	if pm == nil {
		var err error
		pm, err = p.BuildSignedProposalMsg(round, validRound, cand, polPrevotes)
		if err != nil {
			if errors.Is(err, protocol.ErrInternalDASInvariant) {
				p.triggerFatalConsensusStop(err)
			}
			return nil, err
		}
		// If SignAndPersistProposal re-emitted an earlier persisted block (same (h,r)
		// crash-restart where only TimestampUnix differed), align cand to pm.Block.
		if pm.Block != nil {
			if restored, rerr := fromWireBlock(pm.Block); rerr == nil && restored != nil {
				if serr := CheckProducedBlockSize(restored, len(vs.Validators)); serr != nil {
					return nil, serr
				}
				cand = restored
			}
		}
	}

	commitCh := make(chan *ledger.Block, 1)
	blkHash := cand.Hash()

	p.bftMu.Lock()
	if p.bft.halted {
		err := p.haltedFatalErrLocked()
		p.bftMu.Unlock()
		return nil, err
	}
	if recErr := p.resetHeightLocked(nextH); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return nil, recErr
	}
	if p.bft.signState != nil {
		st := p.bft.signState.State()
		if st.LastHeight > nextH ||
			(st.LastHeight == nextH && (st.SkippedHeight || st.LastRound > round)) ||
			(st.LastHeight == nextH && st.LastRound == round && st.LastBlockHash != "" && st.LastBlockHash != blkHash.Hex()) {
			p.bftMu.Unlock()
			return nil, fmt.Errorf("%w: refusing conflicting/regressed proposal at (h=%d, r=%d)", ErrDoubleSignPrevented, nextH, round)
		}
	}
	if existing, ok := p.bft.prevotes[hrKey{Height: nextH, Round: round}][kp.Address]; ok && existing.BlockHash != blkHash {
		p.bftMu.Unlock()
		return nil, fmt.Errorf("%w: already prevoted different block at (h=%d, r=%d)", ErrDoubleSignPrevented, nextH, round)
	}
	if round > p.bft.round {
		p.enterRoundLocked(nextH, round)
	}
	p.bft.commitWaiters[nextH] = append(p.bft.commitWaiters[nextH], commitCh)
	p.bft.blocksByHash[blkHash] = cand
	p.bft.proposalsByHR[hrKey{Height: nextH, Round: round}] = &storedProposal{
		Msg:       pm,
		Block:     cand,
		BlockHash: blkHash,
		Valid:     true,
		Timely:    true, // Proposer's own candidate (peers independently check PBTS for vr==-1)
	}
	p.recordRoundSenderLocked(nextH, round, kp.Address)
	outbound, commitBlk, commitQC, stateErr := p.advanceBFTStateLocked(vs, genesisHash)
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()

	if stateErr != nil {
		if isFatalWALError(stateErr) {
			p.triggerFatalConsensusStop(stateErr)
		}
		return nil, stateErr
	}
	if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}

	// If this candidate anchors a Layer 1 RealityBundle ExamRoot (H_exam+1),
	// broadcast it over FIFO TCP before MsgProposal so peers have it immediately.
	if !cand.Header.ExamRoot.IsZero() {
		var zero ncrypto.Hash
		if b, ok := p.GetExamBundleByRoot(cand.Header.Epoch, zero, cand.Header.ExamRoot); ok {
			p.BroadcastExamBundle(b, nil)
		}
	}
	p.BroadcastProposalMsg(pm, nil)
	p.flushOutboundBFT(outbound)

	if commitBlk != nil && commitQC != nil {
		finalBlk, commitErr := p.commitWithQC(commitBlk, commitQC)
		if commitErr != nil {
			return nil, commitErr
		}
		if finalBlk != nil {
			return finalBlk, nil
		}
	}

	// Check if height already committed concurrently
	p.chainMu.RLock()
	if blk, ok := p.Chain.BlockAt(nextH); ok {
		p.chainMu.RUnlock()
		return blk, nil
	}
	p.chainMu.RUnlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case finalBlk := <-commitCh:
		return finalBlk, nil
	case <-timer.C:
		return nil, fmt.Errorf("%w: height %d round %d", ErrQuorumTimeout, nextH, round)
	case <-p.closed:
		if ferr := p.FatalError(); ferr != nil {
			return nil, ferr
		}
		return nil, errors.New("p2p: node closed while awaiting BFT quorum")
	}
}

func (p *PeerNode) handleProposal(pc *peerConn, payload []byte) int {
	var pm ProposalMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&pm); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return 0
	}
	return p.processProposalMsg(pc, &pm)
}

// processProposalMsg validates and applies a Wire v8 ProposalMsg to the local
// Tendermint Algorithm 1 state machine. Returns a non-zero peer penalty score
// when the sender delivered an objectively malformed or tampered block body.
func (p *PeerNode) processProposalMsg(pc *peerConn, pm *ProposalMsg) int {
	if p.FatalError() != nil {
		return 0
	}
	if pm == nil || pm.Block == nil || pm.Round > ledger.MaxBFTRound || pm.ValidRound < -1 || (pm.ValidRound >= 0 && pm.ValidRound >= int64(pm.Round)) {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return 0
	}
	blk, err := fromWireBlock(pm.Block)
	if err != nil || blk.Header.Height != pm.Height || blk.QC != nil {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return 50
	}
	blkHash := blk.Hash()

	vs, curH, tipHash, genesisHash := p.activeConsensusContext()

	if vs == nil {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return 0
	}
	if pm.Height <= curH {
		return 0 // Stale proposal for already-finalized height
	}
	if pm.Height > curH+1 {
		return 0 // Future height; peer sync will catch up via MsgGetBlocks
	}

	// Authenticate ProposalMsg envelope against scheduled proposer for (Height, Round).
	expectedProp, propErr := vs.ProposerForRound(pm.Height, pm.Round, tipHash)
	if propErr != nil || pm.Proposer != expectedProp.Address || ncrypto.AddressFromPublicKey(pm.ProposerPubKey) != pm.Proposer {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return 0
	}
	if _, err := ledger.VerifyProposal(vs, genesisHash, pm.Height, pm.Round, pm.ValidRound, blkHash, pm.Proposer, pm.ProposerSig); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return 0
	}

	// Validate ValidRound / POL invariants before touching consensus state:
	//  - Fresh proposal (ValidRound == -1): must carry empty POLPrevotes and match inner block header round/proposer.
	//  - POL re-proposal (ValidRound >= 0): must carry valid >= QuorumPower prevotes at (Height, ValidRound, blkHash)
	//    (either bundled in POLPrevotes or already logged locally) and inner block header round <= ValidRound.
	var verifiedPOL []ledger.CommitVote
	var polVerified bool
	var polValSetHash ncrypto.Hash
	if pm.ValidRound == -1 {
		if len(pm.POLPrevotes) > 0 || blk.Header.Round != pm.Round || blk.Header.Proposer != pm.Proposer {
			p.bftMu.Lock()
			p.bft.rejectedProposals++
			p.bftMu.Unlock()
			return 50
		}
	} else {
		if blk.Header.Round > uint32(pm.ValidRound) {
			p.bftMu.Lock()
			p.bft.rejectedProposals++
			p.bftMu.Unlock()
			return 0
		}
		if len(pm.POLPrevotes) > 0 {
			if err := ledger.VerifyPOLPrevotes(vs, genesisHash, pm.Height, pm.ValidRound, blkHash, pm.POLPrevotes); err != nil {
				p.bftMu.Lock()
				p.bft.rejectedProposals++
				p.bftMu.Unlock()
				return 0
			}
			verifiedPOL = pm.POLPrevotes
			polVerified = true
			polValSetHash = vs.Hash()
		} else {
			p.bftMu.Lock()
			if recErr := p.resetHeightLocked(pm.Height); recErr != nil {
				p.bftMu.Unlock()
				p.triggerFatalConsensusStop(recErr)
				return 0
			}
			hasLocalPOL := p.votePowerForHashLocked(vs, p.bft.prevotes, pm.Height, uint32(pm.ValidRound), blkHash) >= vs.QuorumPower()
			p.bftMu.Unlock()
			if !hasLocalPOL {
				p.bftMu.Lock()
				p.bft.rejectedProposals++
				p.bftMu.Unlock()
				return 0
			}
		}
	}

	// Deduplicate identical (Height, Round) proposal already processed.
	hr := hrKey{Height: pm.Height, Round: pm.Round}
	p.bftMu.Lock()
	if p.bft.halted || p.bft.height > pm.Height {
		p.bftMu.Unlock()
		return 0
	}
	if recErr := p.resetHeightLocked(pm.Height); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return 0
	}
	matchesPendingQuorum := p.bft.pendingQuorumQC != nil && p.bft.pendingQuorumHeight == pm.Height && p.bft.pendingQuorumHash == blkHash
	if prev := p.bft.proposalsByHR[hr]; prev != nil && !matchesPendingQuorum {
		// Recovery re-send: if exact same proposal arrives again, re-send our vote
		// for this round to the requesting peer if we have one.
		var resend []outboundBFTMsg
		if prev.BlockHash == blkHash && p.bft.validatorKey != nil {
			if pv, ok := p.bft.prevotes[hr][p.bft.validatorKey.Address]; ok {
				resend = append(resend, outboundBFTMsg{msgType: MsgPrevote, vote: pv})
			}
			if pcVote, ok := p.bft.precommits[hr][p.bft.validatorKey.Address]; ok {
				resend = append(resend, outboundBFTMsg{msgType: MsgPrecommit, vote: pcVote})
			}
		}
		p.bftMu.Unlock()
		if pc != nil {
			for _, m := range resend {
				_ = pc.send(m.msgType, m.vote)
			}
		}
		return 0
	}
	p.bftMu.Unlock()

	// Round-11/12 P0 #1: Shared stateless block-body entry gate for ALL
	// proposals (fresh, POL, and pending-quorum fetch) BEFORE writing to
	// proposalsByHR or blocksByHash. Because ProposalMsg.ProposerSig only signs
	// Header.Hash(), a malicious relay can mutate ProposerSig, ProposerPubKey,
	// Txs, Evidence, or ExamPayload while keeping the proposal signature valid.
	// Any stateless body mismatch is strictly a sender fault: reject, do NOT
	// occupy the (h,r) dedup slot, penalize sender (+50), rotate peer only if
	// sender is the active in-flight pending-quorum target, and NEVER trigger
	// local fatal stop so a subsequent honest copy for (h,r) processes normally.
	p.chainMu.RLock()
	sched := p.Chain.Schedule()
	limit := ProposalBlockLimit(p.Chain.ValidatorCount())
	p.chainMu.RUnlock()
	if err := validateBlockBodyWithLimit(blk, &sched, true, limit); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		if matchesPendingQuorum {
			if p.markPendingFetchPeerBad(pc, blkHash) {
				p.requestPendingQuorumBlockIfNeeded(false, true)
			}
		}
		return 50
	}

	// Independently verify candidate block deterministically (zero mutation, zero I/O, zero wall clock).
	p.chainMu.RLock()
	verifyErr := p.Chain.VerifyCandidateBlock(blk)
	p.chainMu.RUnlock()
	if errors.Is(verifyErr, protocol.ErrInternalDASInvariant) {
		// Round-12 P2 #12: local DAS self-check invariant failure is an unrecoverable
		// local node bug — never treat as an invalid proposal (do not vote nil, do not
		// penalize the peer); lock out the signer and halt immediately.
		p.triggerFatalConsensusStop(verifyErr)
		return 0
	}

	valid := verifyErr == nil
	// CometBFT PBTS: check timeliness ONLY on fresh proposals (ValidRound == -1).
	// POL re-proposals (ValidRound >= 0) bypass PBTS so old-timestamp locked values finalize!
	timely := true
	if pm.ValidRound == -1 {
		timely = p.isProposalTimestampTimely(blk.Header.TimestampUnix)
	}
	if !valid || !timely {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
	}

	var outbound []outboundBFTMsg
	var commitBlk *ledger.Block
	var commitQC *ledger.QuorumCertificate
	var gossipProp bool
	var polEquivocations []*ledger.EquivocationEvidence

	p.bftMu.Lock()
	if p.bft.halted || p.bft.height > pm.Height {
		p.bftMu.Unlock()
		return 0
	}
	if recErr := p.resetHeightLocked(pm.Height); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return 0
	}
	// Ingest verified POL prevotes into our local prevote log for ValidRound.
	if len(verifiedPOL) > 0 {
		polKey := hrKey{Height: pm.Height, Round: uint32(pm.ValidRound)}
		if p.bft.prevotes[polKey] == nil {
			p.bft.prevotes[polKey] = make(map[ncrypto.Address]BFTVoteMsg, len(verifiedPOL))
		}
		for _, cv := range verifiedPOL {
			incoming := BFTVoteMsg{
				Height:    pm.Height,
				Round:     uint32(pm.ValidRound),
				VoteType:  ledger.VoteTypePrevote,
				BlockHash: blkHash,
				Vote:      cv,
			}
			if existing, exists := p.bft.prevotes[polKey][cv.ValidatorAddr]; !exists {
				p.bft.prevotes[polKey][cv.ValidatorAddr] = incoming
			} else if existing.BlockHash != blkHash {
				if ev := p.recordEquivocationLocked(vs, genesisHash, existing, incoming); ev != nil {
					polEquivocations = append(polEquivocations, ev)
				}
			}
		}
	}
	matchesPending := p.bft.pendingQuorumQC != nil && p.bft.pendingQuorumHeight == pm.Height && p.bft.pendingQuorumHash == blkHash
	if _, exists := p.bft.proposalsByHR[hr]; !exists || matchesPending {
		if valid || matchesPending {
			p.bft.blocksByHash[blkHash] = blk
		}
		if !exists {
			p.bft.proposalsByHR[hr] = &storedProposal{
				Msg:           pm,
				Block:         blk,
				BlockHash:     blkHash,
				Valid:         valid,
				Timely:        timely,
				POLVerified:   polVerified,
				POLValSetHash: polValSetHash,
			}
			p.recordRoundSenderLocked(pm.Height, pm.Round, pm.Proposer)
			gossipProp = valid && timely
			if p.bft.validatorKey != nil {
				if prevVote, ok := p.bft.prevotes[hr][p.bft.validatorKey.Address]; ok && prevVote.BlockHash != blkHash {
					p.bft.rejectedProposals++
				}
			}
		}
		var stateErr error
		outbound, commitBlk, commitQC, stateErr = p.advanceBFTStateLocked(vs, genesisHash)
		if isFatalWALError(stateErr) {
			p.bftMu.Unlock()
			p.triggerFatalConsensusStop(stateErr)
			return 0
		}
		if stateErr != nil {
			p.bft.rejectedProposals++
		}
	}
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()

	if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}

	if gossipProp {
		p.BroadcastProposalMsg(pm, pc)
	}
	for _, ev := range polEquivocations {
		p.submitAndBroadcastEquivocation(ev)
	}
	p.flushOutboundBFT(outbound)
	if commitBlk != nil && commitQC != nil {
		if _, cerr := p.commitWithQC(commitBlk, commitQC); cerr == nil {
			p.clearFetchGlobalTimeout(pc)
		}
	} else {
		p.requestPendingQuorumBlockIfNeeded(false, false)
	}
	return 0
}

func (p *PeerNode) handleBFTVote(pc *peerConn, msgType byte, payload []byte) bool {
	var vm BFTVoteMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&vm); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedVotes++
		p.bftMu.Unlock()
		return true
	}
	if (msgType == MsgPrevote && vm.VoteType != ledger.VoteTypePrevote) ||
		(msgType == MsgPrecommit && vm.VoteType != ledger.VoteTypeCommit) ||
		vm.Round > ledger.MaxBFTRound {
		p.bftMu.Lock()
		p.bft.rejectedVotes++
		p.bftMu.Unlock()
		return true
	}
	return p.processBFTVote(pc, msgType, vm)
}

// processBFTVote validates and applies an incoming BFT vote. It deduplicates
// identical (height, round, voteType, validator, blockHash) votes BEFORE
// touching the chain lock or fetching the validator set (and uses the
// per-height immutable validator-set cache without deep-copying on every vote,
// Round-7 P1 #3), updates per-peer PeerRoundState, and returns true when the
// vote is objectively invalid so readLoop can penalize the sending peer.
func (p *PeerNode) processBFTVote(pc *peerConn, msgType byte, vm BFTVoteMsg) bool {
	if p.FatalError() != nil {
		return false
	}
	// Pre-verify deduplication FIRST (before acquiring chainMu or fetching ValidatorSet):
	// if we already verified and stored an identical vote for this active height
	// or CometBFT LastCommit height (curH), skip validator-set lookup and ML-DSA-65
	// verification immediately and record that pc already has vm. Differing BlockHashes
	// fall through to VerifyBFTVote so equivocation is verified and reported while
	// forged conflicting votes penalize pc.
	key := hrKey{Height: vm.Height, Round: vm.Round}
	p.bftMu.Lock()
	if p.bft.halted {
		p.bftMu.Unlock()
		return false
	}
	if p.bft.height == vm.Height {
		var preMap map[hrKey]map[ncrypto.Address]BFTVoteMsg
		if vm.VoteType == ledger.VoteTypePrevote {
			preMap = p.bft.prevotes
		} else {
			preMap = p.bft.precommits
		}
		if existing, exists := preMap[key][vm.Vote.ValidatorAddr]; exists && existing.BlockHash == vm.BlockHash {
			p.bft.dedupedVotes++
			p.bftMu.Unlock()
			if pc != nil {
				pc.markPeerHasVote(vm)
			}
			return false
		}
	} else if p.bft.lastCommitHeight == vm.Height && vm.Height > 0 {
		// Pre-verify dedup against LastCommit seen table; also mark sender bit if
		// this matches the archived commit-round committed-block LastCommit vote.
		if vm.Round > p.bft.lastCommitCommitRound {
			p.bftMu.Unlock()
			return false
		}
		var lcMap map[hrKey]map[ncrypto.Address]BFTVoteMsg
		if vm.VoteType == ledger.VoteTypePrevote {
			lcMap = p.bft.lastCommitSeenPrevotes
		} else {
			lcMap = p.bft.lastCommitSeenPrecommits
		}
		if existing, exists := lcMap[key][vm.Vote.ValidatorAddr]; exists && existing.BlockHash == vm.BlockHash {
			p.bft.dedupedVotes++
			valIdx, hasIdx := p.bft.lastCommitValIdx[vm.Vote.ValidatorAddr]
			numVals := len(p.bft.lastCommitVotes)
			isLC := vm.VoteType == ledger.VoteTypeCommit && vm.Round == p.bft.lastCommitCommitRound && vm.BlockHash == p.bft.lastCommitBlockHash
			p.bftMu.Unlock()
			if pc != nil && isLC && hasIdx {
				pc.markPeerHasLastCommitVote(vm.Height, valIdx, numVals)
			}
			return false
		}
	}
	p.bftMu.Unlock()

	vs, curH, _, genesisHash := p.activeConsensusContext()
	if vs == nil {
		p.bftMu.Lock()
		p.bft.rejectedVotes++
		p.bftMu.Unlock()
		return false
	}
	if vm.Height == curH && curH > 0 {
		// Round-10/14 P0 #1 (CometBFT LastCommit): do NOT drop late votes at
		// round <= lastCommitCommitRound for the just-committed height curH.
		// Only commit-round precommits voting for lastCommitBlockHash enter
		// lastCommitVotes and are gossiped (using validator-index bit arrays);
		// conflicting votes trigger local equivocation detection and MsgEvidence
		// gossip (never LastCommit vote re-gossip).
		p.bftMu.Lock()
		var vsLast *ledger.ValidatorSet
		var lcCommitRound uint32
		var lcBlockHash ncrypto.Hash
		lcReady := p.bft.lastCommitHeight == curH && p.bft.lastCommitValSet != nil
		if lcReady {
			vsLast = p.bft.lastCommitValSet
			lcCommitRound = p.bft.lastCommitCommitRound
			lcBlockHash = p.bft.lastCommitBlockHash
		}
		p.bftMu.Unlock()
		if !lcReady && p.syncRuntimeV11() == nil {
			p.chainMu.RLock()
			vsLast = p.Chain.ValidatorSetAtHeight(curH)
			if b, ok := p.Chain.BlockAt(curH); ok && b != nil {
				lcBlockHash = b.Hash()
				if b.QC != nil {
					lcCommitRound = b.QC.Round
				}
			}
			p.chainMu.RUnlock()
		}
		if vsLast == nil || vm.Round > lcCommitRound {
			return false
		}
		if _, err := ledger.VerifyBFTVote(vsLast, genesisHash, vm.Height, vm.Round, vm.VoteType, vm.BlockHash, vm.Vote); err != nil {
			p.bftMu.Lock()
			p.bft.rejectedVotes++
			p.bftMu.Unlock()
			return true
		}

		var lcGossip bool
		var lcValIdx int = -1
		var lcNumVals int
		var lcEquiv *ledger.EquivocationEvidence
		p.bftMu.Lock()
		if p.bft.halted {
			p.bftMu.Unlock()
			return false
		}
		if p.bft.lastCommitHeight != curH {
			valIdx := make(map[ncrypto.Address]int, len(vsLast.Validators))
			for i, v := range vsLast.Validators {
				valIdx[v.Address] = i
			}
			p.bft.lastCommitHeight = curH
			p.bft.lastCommitBlockHash = lcBlockHash
			p.bft.lastCommitCommitRound = lcCommitRound
			p.bft.lastCommitValSet = vsLast
			p.bft.lastCommitValIdx = valIdx
			p.bft.lastCommitVotes = make([]*BFTVoteMsg, len(vsLast.Validators))
			p.bft.lastCommitSeenPrevotes = make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
			p.bft.lastCommitSeenPrecommits = make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
		}
		if vm.Round > p.bft.lastCommitCommitRound {
			p.bftMu.Unlock()
			return false
		}
		var targetMap map[hrKey]map[ncrypto.Address]BFTVoteMsg
		if vm.VoteType == ledger.VoteTypePrevote {
			targetMap = p.bft.lastCommitSeenPrevotes
		} else {
			targetMap = p.bft.lastCommitSeenPrecommits
		}
		if targetMap[key] == nil {
			targetMap[key] = make(map[ncrypto.Address]BFTVoteMsg)
		}
		if existing, exists := targetMap[key][vm.Vote.ValidatorAddr]; !exists {
			targetMap[key][vm.Vote.ValidatorAddr] = vm
		} else if existing.BlockHash != vm.BlockHash {
			lcEquiv = p.recordEquivocationLocked(vsLast, genesisHash, existing, vm)
		}
		if vm.VoteType == ledger.VoteTypeCommit && vm.BlockHash == p.bft.lastCommitBlockHash && vm.BlockHash != (ncrypto.Hash{}) {
			if idx, ok := p.bft.lastCommitValIdx[vm.Vote.ValidatorAddr]; ok && idx < len(p.bft.lastCommitVotes) {
				p.recordObservedCommitSignatureLocked(vm.Vote.ValidatorAddr, vm.Height)
				if vm.Round == p.bft.lastCommitCommitRound {
					lcValIdx = idx
					lcNumVals = len(p.bft.lastCommitVotes)
					if p.bft.lastCommitVotes[idx] == nil {
						vmCopy := vm
						p.bft.lastCommitVotes[idx] = &vmCopy
						lcGossip = true
					}
				}
			}
		}
		p.bftMu.Unlock()

		if pc != nil && lcValIdx >= 0 {
			pc.markPeerHasLastCommitVote(vm.Height, lcValIdx, lcNumVals)
		}
		if lcEquiv != nil {
			p.submitAndBroadcastEquivocation(lcEquiv)
		}
		if lcGossip {
			p.broadcastLastCommitVote(MsgPrecommit, vm, lcValIdx, lcNumVals, pc)
		}
		return false
	}
	if vm.Height < curH {
		return false // Stale vote older than LastCommit height
	}
	if vm.Height > curH+1 {
		return false // Future height; peer sync will catch up
	}

	if _, err := ledger.VerifyBFTVote(vs, genesisHash, vm.Height, vm.Round, vm.VoteType, vm.BlockHash, vm.Vote); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedVotes++
		p.bftMu.Unlock()
		return true
	}
	if cb := p.onVoteVerifiedForTest; cb != nil {
		cb(vm)
	}
	if pc != nil {
		pc.markPeerHasVote(vm)
	}

	var isNew bool
	var isLastCommit bool
	var outbound []outboundBFTMsg
	var commitBlk *ledger.Block
	var commitQC *ledger.QuorumCertificate
	var equivocation *ledger.EquivocationEvidence

	p.bftMu.Lock()
	if p.bft.halted {
		p.bftMu.Unlock()
		return false
	}
	if p.bft.height > vm.Height {
		// Height vm.Height committed concurrently while we verified the vote;
		// route into LastCommit rather than regressing p.bft.height backwards.
		var lcValIdx int = -1
		var lcNumVals int
		if p.bft.lastCommitHeight == vm.Height && vm.Round <= p.bft.lastCommitCommitRound {
			var lcMap map[hrKey]map[ncrypto.Address]BFTVoteMsg
			if vm.VoteType == ledger.VoteTypePrevote {
				lcMap = p.bft.lastCommitSeenPrevotes
			} else {
				lcMap = p.bft.lastCommitSeenPrecommits
			}
			if lcMap[key] == nil {
				lcMap[key] = make(map[ncrypto.Address]BFTVoteMsg)
			}
			if existing, exists := lcMap[key][vm.Vote.ValidatorAddr]; !exists {
				lcMap[key][vm.Vote.ValidatorAddr] = vm
			} else if existing.BlockHash != vm.BlockHash {
				vsRef := p.bft.lastCommitValSet
				if vsRef == nil {
					vsRef = vs
				}
				equivocation = p.recordEquivocationLocked(vsRef, genesisHash, existing, vm)
			}
			if vm.VoteType == ledger.VoteTypeCommit && vm.BlockHash == p.bft.lastCommitBlockHash && vm.BlockHash != (ncrypto.Hash{}) {
				if idx, ok := p.bft.lastCommitValIdx[vm.Vote.ValidatorAddr]; ok && idx < len(p.bft.lastCommitVotes) {
					p.recordObservedCommitSignatureLocked(vm.Vote.ValidatorAddr, vm.Height)
					if vm.Round == p.bft.lastCommitCommitRound {
						lcValIdx = idx
						lcNumVals = len(p.bft.lastCommitVotes)
						if p.bft.lastCommitVotes[idx] == nil {
							vmCopy := vm
							p.bft.lastCommitVotes[idx] = &vmCopy
							isNew = true
							isLastCommit = true
						}
					}
				}
			}
		} else if p.bft.pendingArchiveHeight == vm.Height {
			// resetHeightLocked(h+1) ran while this vote was being verified, before
			// onBFTHeightCommitted(blk_h) archived height h: record into the pending
			// archive map so onBFTHeightCommitted consumes it instead of dropping it.
			var paMap map[hrKey]map[ncrypto.Address]BFTVoteMsg
			if vm.VoteType == ledger.VoteTypePrevote {
				if p.bft.pendingArchivePrevotes == nil {
					p.bft.pendingArchivePrevotes = make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
				}
				paMap = p.bft.pendingArchivePrevotes
			} else {
				if p.bft.pendingArchivePrecommits == nil {
					p.bft.pendingArchivePrecommits = make(map[hrKey]map[ncrypto.Address]BFTVoteMsg)
				}
				paMap = p.bft.pendingArchivePrecommits
			}
			if paMap[key] == nil {
				paMap[key] = make(map[ncrypto.Address]BFTVoteMsg)
			}
			if existing, exists := paMap[key][vm.Vote.ValidatorAddr]; !exists {
				paMap[key][vm.Vote.ValidatorAddr] = vm
			} else if existing.BlockHash != vm.BlockHash {
				equivocation = p.recordEquivocationLocked(vs, genesisHash, existing, vm)
			}
			if vm.Round > p.bft.pendingArchiveMaxRoundSeen {
				p.bft.pendingArchiveMaxRoundSeen = vm.Round
			}
		}
		p.bftMu.Unlock()
		if pc != nil && lcValIdx >= 0 {
			pc.markPeerHasLastCommitVote(vm.Height, lcValIdx, lcNumVals)
		}
		if equivocation != nil {
			p.submitAndBroadcastEquivocation(equivocation)
		}
		if isNew && isLastCommit {
			p.broadcastLastCommitVote(MsgPrecommit, vm, lcValIdx, lcNumVals, pc)
		}
		return false
	}

	if recErr := p.resetHeightLocked(vm.Height); recErr != nil {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(recErr)
		return false
	}
	var targetMap map[hrKey]map[ncrypto.Address]BFTVoteMsg
	if vm.VoteType == ledger.VoteTypePrevote {
		targetMap = p.bft.prevotes
	} else {
		targetMap = p.bft.precommits
	}
	if targetMap[key] == nil {
		targetMap[key] = make(map[ncrypto.Address]BFTVoteMsg)
	}
	if existing, exists := targetMap[key][vm.Vote.ValidatorAddr]; !exists {
		targetMap[key][vm.Vote.ValidatorAddr] = vm
		isNew = true
	} else if existing.BlockHash != vm.BlockHash {
		equivocation = p.recordEquivocationLocked(vs, genesisHash, existing, vm)
	}
	p.recordRoundSenderLocked(vm.Height, vm.Round, vm.Vote.ValidatorAddr)
	outbound, commitBlk, commitQC, stateErr := p.advanceBFTStateLocked(vs, genesisHash)
	if isFatalWALError(stateErr) {
		p.bftMu.Unlock()
		p.triggerFatalConsensusStop(stateErr)
		return false
	}
	nrs, nrsChanged := p.popChangedNewRoundStepLocked()
	p.bftMu.Unlock()

	if nrsChanged {
		p.BroadcastNewRoundStep(nrs)
	}
	if equivocation != nil {
		p.submitAndBroadcastEquivocation(equivocation)
	}
	if isNew {
		p.BroadcastBFTVote(msgType, vm, pc)
	}
	p.flushOutboundBFT(outbound)
	if commitQC != nil {
		p.commitQuorum(commitBlk, commitQC)
	} else {
		p.requestPendingQuorumBlockIfNeeded(false, false)
	}
	return false
}

// commitWithQC seals cand with its +2/3 QuorumCertificate using cand.Clone()
// (preserving ALL block fields including Block.Evidence; never manually copying
// fields) and commits it under a single chainMu write lock in strict CometBFT
// order: dry-run validate (PrepareBlock) -> persist to disk (OnPersistBlockLocked)
// -> advance in-memory tip (CommitPreparedBlock) -> post-commit metadata/lineage
// (OnBlockCommittedLocked). Any failure latches p.bft.halted & SignStateStore
// LockOutFatal BEFORE releasing chainMu so no concurrent readLoop can apply or
// persist height+1 in an unlock window (Round-8/11/13 P0 #1).
func (p *PeerNode) commitWithQC(cand *ledger.Block, qc *ledger.QuorumCertificate) (*ledger.Block, error) {
	if ferr := p.FatalError(); ferr != nil {
		return nil, ferr
	}
	p.bftMu.Lock()
	if p.bft.halted {
		err := p.haltedFatalErrLocked()
		p.bftMu.Unlock()
		return nil, err
	}
	p.bftMu.Unlock()
	if cand == nil || qc == nil {
		return nil, nil
	}
	blkHash := cand.Hash()
	if p.hasSeen(blkHash) {
		return nil, nil
	}
	finalBlk := cand.Clone()
	finalBlk.QC = qc.Clone()

	p.chainMu.Lock()
	if p.IsBFTHalted() || p.FatalError() != nil {
		ferr := p.FatalError()
		p.chainMu.Unlock()
		return nil, ferr
	}
	if finalBlk.Header.Height != p.Chain.Height()+1 {
		p.chainMu.Unlock()
		return nil, nil
	}
	prepared, err := p.Chain.PrepareBlock(finalBlk)
	if err != nil {
		fatalErr := fmt.Errorf("%w: height=%d hash=%s: %w", ErrFatalConsensusCommit, finalBlk.Header.Height, blkHash.Short(), err)
		wrapped := p.LatchFatalStop(fatalErr)
		p.chainMu.Unlock()
		p.triggerFatalConsensusStop(wrapped)
		return nil, wrapped
	}
	if persist := p.OnPersistBlockLocked; persist != nil {
		if perr := persist(finalBlk); perr != nil {
			wrapped := p.LatchFatalStop(perr)
			p.chainMu.Unlock()
			p.triggerFatalConsensusStop(wrapped)
			return nil, wrapped
		}
	}
	p.Chain.CommitPreparedBlock(prepared)
	if post := p.OnBlockCommittedLocked; post != nil {
		if cerr := post(finalBlk); cerr != nil {
			wrapped := p.LatchFatalStop(cerr)
			p.chainMu.Unlock()
			p.triggerFatalConsensusStop(wrapped)
			return nil, wrapped
		}
	}
	p.chainMu.Unlock()

	p.markSeen(blkHash)
	if cb := p.OnBlockApplied; cb != nil {
		cb(finalBlk)
	}
	if ferr := p.FatalError(); ferr != nil || p.IsBFTHalted() {
		return nil, ferr
	}
	p.onBFTHeightCommitted(finalBlk)
	p.queueBlockRelay(finalBlk.Header.Height, nil)
	return finalBlk, nil
}
