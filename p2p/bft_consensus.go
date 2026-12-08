package p2p

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"sort"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
)

// CometBFT Proposer-Based Timestamps (PBTS) validator-side timeliness bounds.
// Enforced strictly in p2p/ voting decisions (never inside ledger.applyBlock).
const (
	DefaultPBTSPrecision = 5 * time.Second
	DefaultPBTSMsgDelay  = 10 * time.Second
)

// IsProposalTimestampTimely evaluates the CometBFT PBTS timeliness predicate:
//
//	localNowUnix - precisionSec <= proposalTs <= localNowUnix + precisionSec + msgDelaySec
func IsProposalTimestampTimely(proposalTs, localNowUnix, precisionSec, msgDelaySec int64) bool {
	return proposalTs >= localNowUnix-precisionSec && proposalTs <= localNowUnix+precisionSec+msgDelaySec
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

var (
	ErrNoValidatorKey = errors.New("p2p: node has no local BFT validator key configured")
	ErrQuorumTimeout  = errors.New("p2p: timed out waiting for 2/3+ BFT commit votes over P2P")
)

type vcKey struct {
	Height   uint64
	NewRound uint32
}

type bftState struct {
	validatorKey        *ncrypto.KeyPair
	signState           *SignStateStore
	proposals           map[ncrypto.Hash]*ledger.Block
	votes               map[ncrypto.Hash]map[ncrypto.Address]ledger.CommitVote
	votedHeight         map[uint64]ncrypto.Hash
	qcWaiters           map[ncrypto.Hash][]chan *ledger.QuorumCertificate
	curRoundHeight      uint64
	curRound            uint32
	viewChanges         map[vcKey]map[ncrypto.Address][]byte
	rejectedProposals   int
	rejectedVotes       int
	rejectedViewChanges int
}

func newBFTState() bftState {
	return bftState{
		proposals:   make(map[ncrypto.Hash]*ledger.Block),
		votes:       make(map[ncrypto.Hash]map[ncrypto.Address]ledger.CommitVote),
		votedHeight: make(map[uint64]ncrypto.Hash),
		qcWaiters:   make(map[ncrypto.Hash][]chan *ledger.QuorumCertificate),
		viewChanges: make(map[vcKey]map[ncrypto.Address][]byte),
	}
}

// SetValidatorKey equips this PeerNode with its local ML-DSA-65 BFT validator
// signing key. Private keys never leave the local process; peers exchange only
// MsgProposal and MsgVote frames over TCP.
func (p *PeerNode) SetValidatorKey(kp *ncrypto.KeyPair) {
	p.bftMu.Lock()
	p.bft.validatorKey = kp
	p.bftMu.Unlock()
}

// SetSignStatePath strictly loads an existing crash-safe priv_validator_state.json
// WAL bound to this chain's genesis hash. Returns ErrSignStateMissing if absent
// (validators must explicitly initialize the WAL before signing, P0 #2).
func (p *PeerNode) SetSignStatePath(path string) error {
	p.chainMu.RLock()
	if len(p.Chain.Blocks) == 0 {
		p.chainMu.RUnlock()
		return errors.New("p2p: chain has no genesis block")
	}
	genesisHash := p.Chain.Blocks[0].Hash()
	p.chainMu.RUnlock()

	store, err := OpenSignStateStore(path, genesisHash)
	if err != nil {
		return err
	}
	p.bftMu.Lock()
	p.bft.signState = store
	p.bftMu.Unlock()
	return nil
}

// InitSignStatePath explicitly initializes a new priv_validator_state.json WAL
// bound to this chain's genesis hash and attaches it to this PeerNode. Passing
// skipThroughHeight > 0 skips that in-progress height before resuming signing.
func (p *PeerNode) InitSignStatePath(path string, skipThroughHeight uint64) error {
	p.chainMu.RLock()
	if len(p.Chain.Blocks) == 0 {
		p.chainMu.RUnlock()
		return errors.New("p2p: chain has no genesis block")
	}
	genesisHash := p.Chain.Blocks[0].Hash()
	p.chainMu.RUnlock()

	store, err := InitSignStateStore(path, genesisHash, skipThroughHeight)
	if err != nil {
		return err
	}
	p.bftMu.Lock()
	p.bft.signState = store
	p.bftMu.Unlock()
	return nil
}

// RejectedProposals returns the count of invalid/Byzantine BFT proposals dropped.
func (p *PeerNode) RejectedProposals() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.rejectedProposals
}

// RejectedVotes returns the count of invalid/forged BFT commit votes dropped.
func (p *PeerNode) RejectedVotes() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.rejectedVotes
}

// RejectedViewChanges returns the count of invalid/forged MsgViewChange frames dropped.
func (p *PeerNode) RejectedViewChanges() int {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	return p.bft.rejectedViewChanges
}

// CurrentRoundForHeight returns this peer's active BFT consensus round for height
// (0 until 2/3+ unique validators sign MsgViewChange advancing height to a higher round).
func (p *PeerNode) CurrentRoundForHeight(height uint64) uint32 {
	p.bftMu.Lock()
	defer p.bftMu.Unlock()
	if p.bft.curRoundHeight != height {
		return 0
	}
	return p.bft.curRound
}

func (p *PeerNode) broadcastViewChange(msg ViewChangeMsg, exclude *peerConn) {
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.send(MsgViewChange, msg)
	}
}

// TriggerViewChange signs and broadcasts this validator's ML-DSA-65 timeout vote
// to advance height to newRound (> 0) when the primary proposer is unresponsive.
// Returns the peer's updated active round for height.
func (p *PeerNode) TriggerViewChange(height uint64, newRound uint32) (uint32, error) {
	if newRound == 0 {
		return 0, fmt.Errorf("p2p: view-change newRound must be > 0")
	}
	p.bftMu.Lock()
	kp := p.bft.validatorKey
	signState := p.bft.signState
	p.bftMu.Unlock()
	if kp == nil {
		return 0, ErrNoValidatorKey
	}
	if signState == nil {
		return 0, ErrSignStateRequired
	}

	p.chainMu.RLock()
	vs := p.Chain.Validators
	curH := p.Chain.Height()
	var genesisHash ncrypto.Hash
	if len(p.Chain.Blocks) > 0 {
		genesisHash = p.Chain.Blocks[0].Hash()
	}
	p.chainMu.RUnlock()
	if vs == nil {
		return 0, ledger.ErrEmptyValidatorSet
	}
	if !vs.HasValidator(kp.Address) {
		return 0, ledger.ErrUnknownValidator
	}
	if height <= curH {
		return 0, nil
	}

	sig, err := ledger.SignViewChange(kp, genesisHash, height, newRound)
	if err != nil {
		return 0, err
	}
	msg := ViewChangeMsg{
		Height:    height,
		NewRound:  newRound,
		Validator: kp.Address,
		Signature: sig,
	}

	key := vcKey{Height: height, NewRound: newRound}
	p.bftMu.Lock()
	if p.bft.viewChanges[key] == nil {
		p.bft.viewChanges[key] = make(map[ncrypto.Address][]byte)
	}
	p.bft.viewChanges[key][kp.Address] = sig
	activeRound := p.checkViewChangeQuorumLocked(vs, height, newRound)
	p.bftMu.Unlock()

	p.broadcastViewChange(msg, nil)
	return activeRound, nil
}

func (p *PeerNode) checkViewChangeQuorumLocked(vs *ledger.ValidatorSet, height uint64, newRound uint32) uint32 {
	if p.bft.curRoundHeight != height {
		p.bft.curRoundHeight = height
		p.bft.curRound = 0
	}
	key := vcKey{Height: height, NewRound: newRound}
	sigs := p.bft.viewChanges[key]
	var power uint64
	for _, v := range vs.Validators {
		if _, ok := sigs[v.Address]; ok {
			power += v.VotingPower
		}
	}
	if power >= vs.QuorumPower() && newRound > p.bft.curRound {
		p.bft.curRound = newRound
	}
	return p.bft.curRound
}

func (p *PeerNode) handleViewChange(pc *peerConn, payload []byte) {
	var msg ViewChangeMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&msg); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedViewChanges++
		p.bftMu.Unlock()
		return
	}

	p.chainMu.RLock()
	vs := p.Chain.Validators
	curH := p.Chain.Height()
	var genesisHash ncrypto.Hash
	if len(p.Chain.Blocks) > 0 {
		genesisHash = p.Chain.Blocks[0].Hash()
	}
	p.chainMu.RUnlock()

	if vs == nil || msg.NewRound == 0 {
		p.bftMu.Lock()
		p.bft.rejectedViewChanges++
		p.bftMu.Unlock()
		return
	}
	if msg.Height <= curH {
		return // Stale view-change for an already-finalized height
	}
	if _, err := ledger.VerifyViewChange(vs, genesisHash, msg.Height, msg.NewRound, msg.Validator, msg.Signature); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedViewChanges++
		p.bftMu.Unlock()
		return
	}

	key := vcKey{Height: msg.Height, NewRound: msg.NewRound}
	var isNew bool
	p.bftMu.Lock()
	if p.bft.viewChanges[key] == nil {
		p.bft.viewChanges[key] = make(map[ncrypto.Address][]byte)
	}
	if _, exists := p.bft.viewChanges[key][msg.Validator]; !exists {
		p.bft.viewChanges[key][msg.Validator] = msg.Signature
		isNew = true
	}
	p.checkViewChangeQuorumLocked(vs, msg.Height, msg.NewRound)
	p.bftMu.Unlock()

	if isNew {
		p.broadcastViewChange(msg, pc)
	}
}

func (p *PeerNode) broadcastProposal(blk *ledger.Block, exclude *peerConn) {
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
		_ = pc.send(MsgProposal, ProposalMsg{Block: wb})
	}
}

func (p *PeerNode) broadcastVote(msg VoteMsg, exclude *peerConn) {
	p.peersMu.RLock()
	targets := make([]*peerConn, 0, len(p.peers))
	for pc := range p.peers {
		if pc != exclude {
			targets = append(targets, pc)
		}
	}
	p.peersMu.RUnlock()
	for _, pc := range targets {
		_ = pc.send(MsgVote, msg)
	}
}

// ProposeBFTBlockOverP2P runs a full Round-0 cross-process post-quantum BFT round.
func (p *PeerNode) ProposeBFTBlockOverP2P(timestampUnix int64, timeout time.Duration) (*ledger.Block, error) {
	return p.ProposeBFTBlockOverP2PForRound(0, timestampUnix, timeout)
}

// ProposeBFTBlockOverP2PForRound runs a full cross-process post-quantum BFT round
// at consensus round (0 = primary proposer; >0 = view-change backup proposer):
//  1. Builds (or re-broadcasts locked) dry-run candidate block without mutating live chain state.
//  2. Signs the proposer's own ML-DSA-65 CommitVote and enforces anti-equivocation.
//  3. Broadcasts MsgProposal + MsgVote to all connected P2P peers.
//  4. Waits until 2/3+ unique validator ML-DSA-65 votes arrive over TCP, attaches
//     the verified QuorumCertificate, commits via ApplyBlock, and gossips MsgBlock.
func (p *PeerNode) ProposeBFTBlockOverP2PForRound(round uint32, timestampUnix int64, timeout time.Duration) (*ledger.Block, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	p.bftMu.Lock()
	kp := p.bft.validatorKey
	p.bftMu.Unlock()
	if kp == nil {
		return nil, ErrNoValidatorKey
	}

	p.chainMu.RLock()
	vs := p.Chain.Validators
	if vs == nil {
		p.chainMu.RUnlock()
		return nil, ledger.ErrEmptyValidatorSet
	}
	nextH := p.Chain.Height() + 1
	genesisHash := p.Chain.Blocks[0].Hash()
	p.chainMu.RUnlock()

	// Tendermint/HotStuff Locked-Proposal Liveness: if this validator already locked
	// and voted for a candidate proposal at nextH (e.g. a peer joined slightly late on
	// the previous tick), re-broadcast that EXACT locked proposal & vote (zero equivocation!)
	// instead of generating a conflicting timestamp hash.
	var cand *ledger.Block
	var blkHash ncrypto.Hash
	var vote ledger.CommitVote
	qcCh := make(chan *ledger.QuorumCertificate, 1)

	p.bftMu.Lock()
	if prevH, already := p.bft.votedHeight[nextH]; already {
		if prevProp, ok := p.bft.proposals[prevH]; ok && prevProp != nil {
			cand = prevProp
			blkHash = prevH
			if prevVote, vok := p.bft.votes[prevH][kp.Address]; vok {
				vote = prevVote
			}
		}
	}
	p.bftMu.Unlock()

	if cand == nil {
		var examPayload *ledger.BlockExamPayload
		p.chainMu.RLock()
		curEp := p.Chain.ActiveEpoch.Epoch
		_, hCommit, hExam, _, _ := p.Chain.Schedule.Bounds(curEp)
		tipHash := p.Chain.Tip().Hash()
		var hCommitTs int64
		if int(hCommit) < len(p.Chain.Blocks) {
			hCommitTs = p.Chain.Blocks[hCommit].Header.TimestampUnix
		}
		builder := p.BuildExamPayload
		p.chainMu.RUnlock()

		// Phase A2: Fetch/assemble exam strictly OUTSIDE consensus before proposing H_exam+1.
		if nextH == hExam+1 {
			if builder == nil {
				return nil, ledger.ErrExamPayloadInvalid
			}
			var berr error
			examPayload, berr = builder(curEp, hCommitTs, tipHash)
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
			// Evict head-nonce or expired transactions that failed candidate execution
			// so terminally invalid txs cannot stay jammed in the proposer's mempool.
			p.chainMu.Lock()
			for _, rej := range dropped {
				if rej.Nonce <= p.Chain.Nonces[rej.Sender] {
					p.Chain.EvictMempoolTx(rej.TxID)
				}
			}
			p.chainMu.Unlock()
			if cb := p.OnTxDropped; cb != nil {
				cb(dropped)
			}
		}
		if err != nil {
			return nil, err
		}
		blkHash = cand.Hash()
	}

	p.bftMu.Lock()
	if prevH, already := p.bft.votedHeight[cand.Header.Height]; already && prevH != blkHash {
		p.bftMu.Unlock()
		return nil, fmt.Errorf("p2p: anti-equivocation lock refused second proposal at height %d", cand.Header.Height)
	}
	if len(vote.Signature) == 0 {
		if p.bft.signState == nil {
			p.bftMu.Unlock()
			return nil, ErrSignStateRequired
		}
		if werr := p.bft.signState.CheckAndPersistVote(cand.Header.Height, cand.Header.Round, ledger.VoteTypeCommit, blkHash); werr != nil {
			p.bftMu.Unlock()
			return nil, werr
		}
		var serr error
		vote, serr = ledger.SignCommitVote(kp, genesisHash, cand.Header)
		if serr != nil {
			p.bftMu.Unlock()
			return nil, serr
		}
	}
	p.bft.votedHeight[cand.Header.Height] = blkHash
	p.bft.proposals[blkHash] = cand
	if p.bft.votes[blkHash] == nil {
		p.bft.votes[blkHash] = make(map[ncrypto.Address]ledger.CommitVote)
	}
	p.bft.votes[blkHash][vote.ValidatorAddr] = vote
	p.bft.qcWaiters[blkHash] = append(p.bft.qcWaiters[blkHash], qcCh)
	qcNow := p.buildQCLocked(vs, cand.Header.Height, blkHash)
	p.bftMu.Unlock()

	// If this candidate block anchors a Layer 1 RealityBundle ExamRoot (e.g. H_exam+1),
	// broadcast the verified bundle immediately BEFORE MsgProposal so every peer receives
	// it over FIFO TCP before verifying the proposal!
	if !cand.Header.ExamRoot.IsZero() {
		var zero ncrypto.Hash
		if b, ok := p.GetExamBundleByRoot(cand.Header.Epoch, zero, cand.Header.ExamRoot); ok {
			p.BroadcastExamBundle(b, nil)
		}
	}
	// Broadcast candidate proposal and our own ML-DSA-65 vote over TCP
	p.broadcastProposal(cand, nil)
	p.broadcastVote(VoteMsg{Height: cand.Header.Height, Round: cand.Header.Round, BlockHash: blkHash, Vote: vote}, nil)

	var qc *ledger.QuorumCertificate
	if qcNow != nil {
		qc = qcNow
	} else {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case qc = <-qcCh:
		case <-timer.C:
			return nil, fmt.Errorf("%w: height %d", ErrQuorumTimeout, cand.Header.Height)
		case <-p.closed:
			return nil, errors.New("p2p: node closed while awaiting BFT quorum")
		}
	}

	finalBlk := p.commitWithQC(cand, qc)
	if finalBlk == nil {
		// Already committed via auto-commit goroutine -> retrieve committed block from chain
		p.chainMu.RLock()
		if int(cand.Header.Height) < len(p.Chain.Blocks) {
			finalBlk = p.Chain.Blocks[cand.Header.Height]
		}
		p.chainMu.RUnlock()
	}
	if finalBlk == nil {
		return nil, errors.New("p2p: failed to commit BFT finalized block")
	}
	return finalBlk, nil
}

func (p *PeerNode) handleProposal(pc *peerConn, payload []byte) {
	var pm ProposalMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&pm); err != nil || pm.Block == nil {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return
	}
	blk, err := fromWireBlock(pm.Block)
	if err != nil {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return
	}
	blkHash := blk.Hash()

	p.bftMu.Lock()
	// Prevent premature round hijacking: reject proposals for Round > active view-change round!
	localRound := uint32(0)
	if p.bft.curRoundHeight == blk.Header.Height {
		localRound = p.bft.curRound
	}
	if blk.Header.Round > localRound {
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return
	}
	if _, seen := p.bft.proposals[blkHash]; seen {
		// Recovery re-send: if we already verified and voted for this locked proposal,
		// re-send our existing CommitVote to the requester so late peers can complete QC!
		var resendVote *VoteMsg
		if kp := p.bft.validatorKey; kp != nil {
			if existingVote, ok := p.bft.votes[blkHash][kp.Address]; ok {
				vm := VoteMsg{Height: blk.Header.Height, Round: blk.Header.Round, BlockHash: blkHash, Vote: existingVote}
				resendVote = &vm
			}
		}
		p.bftMu.Unlock()
		if resendVote != nil && pc != nil {
			_ = pc.send(MsgVote, *resendVote)
		}
		return
	}
	p.bftMu.Unlock()

	// Independently verify candidate proposal on an isolated dry-run clone (zero mutation, zero I/O!)
	p.chainMu.RLock()
	vs := p.Chain.Validators
	var genesisHash ncrypto.Hash
	if len(p.Chain.Blocks) > 0 {
		genesisHash = p.Chain.Blocks[0].Hash()
	}
	var verifyErr error
	if vs == nil {
		verifyErr = ledger.ErrEmptyValidatorSet
	} else {
		verifyErr = p.Chain.VerifyCandidateBlock(blk)
	}
	p.chainMu.RUnlock()

	if verifyErr != nil {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return
	}

	// CometBFT PBTS validator-side timeliness check (SPEC-003 §3.5 / E6):
	// Strictly inside p2p/ voting decision (never in ledger.applyBlock). If the
	// proposal timestamp falls outside [localNow - PRECISION, localNow + PRECISION + MSGDELAY],
	// honest validators cast nil (withhold commit vote) so proposers cannot fast-forward time.
	if !p.isProposalTimestampTimely(blk.Header.TimestampUnix) {
		p.bftMu.Lock()
		p.bft.rejectedProposals++
		p.bftMu.Unlock()
		return
	}

	var myVote *VoteMsg
	var readyQC *ledger.QuorumCertificate
	var waiters []chan *ledger.QuorumCertificate

	p.bftMu.Lock()
	p.bft.proposals[blkHash] = blk
	kp := p.bft.validatorKey
	// Sign a CommitVote iff this peer holds a validator key in the active committee
	// AND has NOT previously voted for a conflicting block hash at this height!
	if kp != nil && vs.HasValidator(kp.Address) {
		prevH, already := p.bft.votedHeight[blk.Header.Height]
		if !already || prevH == blkHash {
			canSign := p.bft.signState != nil
			if canSign {
				if werr := p.bft.signState.CheckAndPersistVote(blk.Header.Height, blk.Header.Round, ledger.VoteTypeCommit, blkHash); werr != nil {
					p.bft.rejectedProposals++
					canSign = false
				}
			} else {
				p.bft.rejectedProposals++
			}
			if canSign {
				if v, serr := ledger.SignCommitVote(kp, genesisHash, blk.Header); serr == nil {
					p.bft.votedHeight[blk.Header.Height] = blkHash
					if p.bft.votes[blkHash] == nil {
						p.bft.votes[blkHash] = make(map[ncrypto.Address]ledger.CommitVote)
					}
					p.bft.votes[blkHash][v.ValidatorAddr] = v
					vm := VoteMsg{Height: blk.Header.Height, Round: blk.Header.Round, BlockHash: blkHash, Vote: v}
					myVote = &vm
				}
			}
		}
	}
	readyQC = p.buildQCLocked(vs, blk.Header.Height, blkHash)
	if readyQC != nil {
		waiters = p.bft.qcWaiters[blkHash]
		delete(p.bft.qcWaiters, blkHash)
	}
	p.bftMu.Unlock()

	// Gossip valid proposal onward (the H_exam+1 block embeds ExamPayload directly)
	// and broadcast our ML-DSA-65 vote.
	p.broadcastProposal(blk, pc)
	if myVote != nil {
		p.broadcastVote(*myVote, nil)
	}
	if readyQC != nil {
		for _, ch := range waiters {
			select {
			case ch <- readyQC:
			default:
			}
		}
		p.commitWithQC(blk, readyQC)
	}
}

func (p *PeerNode) handleVote(pc *peerConn, payload []byte) {
	var vm VoteMsg
	if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&vm); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedVotes++
		p.bftMu.Unlock()
		return
	}

	p.chainMu.RLock()
	vs := p.Chain.Validators
	curH := p.Chain.Height()
	var genesisHash ncrypto.Hash
	if len(p.Chain.Blocks) > 0 {
		genesisHash = p.Chain.Blocks[0].Hash()
	}
	p.chainMu.RUnlock()

	if vs == nil || vm.Height <= curH {
		// Stale vote for an already-finalized height is harmlessly ignored; missing BFT rejects
		if vs == nil {
			p.bftMu.Lock()
			p.bft.rejectedVotes++
			p.bftMu.Unlock()
		}
		return
	}

	// Verify FIPS 204 ML-DSA-65 signature and active validator membership
	if _, err := ledger.VerifyCommitVote(vs, genesisHash, vm.Height, vm.Round, vm.BlockHash, vm.Vote); err != nil {
		p.bftMu.Lock()
		p.bft.rejectedVotes++
		p.bftMu.Unlock()
		return
	}

	var readyQC *ledger.QuorumCertificate
	var prop *ledger.Block
	var waiters []chan *ledger.QuorumCertificate
	var isNew bool

	p.bftMu.Lock()
	if p.bft.votes[vm.BlockHash] == nil {
		p.bft.votes[vm.BlockHash] = make(map[ncrypto.Address]ledger.CommitVote)
	}
	if _, exists := p.bft.votes[vm.BlockHash][vm.Vote.ValidatorAddr]; !exists {
		p.bft.votes[vm.BlockHash][vm.Vote.ValidatorAddr] = vm.Vote
		isNew = true
	}
	readyQC = p.buildQCLocked(vs, vm.Height, vm.BlockHash)
	if readyQC != nil {
		prop = p.bft.proposals[vm.BlockHash]
		waiters = p.bft.qcWaiters[vm.BlockHash]
		delete(p.bft.qcWaiters, vm.BlockHash)
	}
	p.bftMu.Unlock()

	if isNew {
		p.broadcastVote(vm, pc)
	}
	if readyQC != nil {
		for _, ch := range waiters {
			select {
			case ch <- readyQC:
			default:
			}
		}
		if prop != nil {
			p.commitWithQC(prop, readyQC)
		}
	}
}

func (p *PeerNode) buildQCLocked(vs *ledger.ValidatorSet, height uint64, blkHash ncrypto.Hash) *ledger.QuorumCertificate {
	if vs == nil {
		return nil
	}
	voteMap := p.bft.votes[blkHash]
	if len(voteMap) == 0 {
		return nil
	}
	var power uint64
	votes := make([]ledger.CommitVote, 0, len(voteMap))
	for _, v := range vs.Validators {
		if cv, ok := voteMap[v.Address]; ok {
			power += v.VotingPower
			votes = append(votes, cv)
		}
	}
	if power < vs.QuorumPower() {
		return nil
	}
	sort.Slice(votes, func(i, j int) bool {
		return bytes.Compare(votes[i].ValidatorAddr[:], votes[j].ValidatorAddr[:]) < 0
	})
	return &ledger.QuorumCertificate{
		Height:    height,
		BlockHash: blkHash,
		Votes:     votes,
	}
}

func (p *PeerNode) commitWithQC(cand *ledger.Block, qc *ledger.QuorumCertificate) *ledger.Block {
	blkHash := cand.Hash()
	if p.hasSeen(blkHash) {
		return nil
	}
	finalBlk := &ledger.Block{
		Header:         cand.Header,
		Txs:            cand.Txs,
		ExamPayload:    cand.ExamPayload,
		ProposerPubKey: cand.ProposerPubKey,
		ProposerSig:    cand.ProposerSig,
		QC:             qc,
	}

	p.chainMu.Lock()
	if finalBlk.Header.Height != p.Chain.Height()+1 {
		p.chainMu.Unlock()
		return nil
	}
	if err := p.Chain.ApplyBlock(finalBlk); err != nil {
		p.chainMu.Unlock()
		return nil
	}
	p.chainMu.Unlock()

	p.markSeen(blkHash)
	if cb := p.OnBlockApplied; cb != nil {
		cb(finalBlk)
	}
	p.BroadcastBlock(finalBlk, nil)
	return finalBlk
}
