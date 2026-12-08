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

var (
	ErrNoValidatorKey = errors.New("p2p: node has no local BFT validator key configured")
	ErrQuorumTimeout  = errors.New("p2p: timed out waiting for 2/3+ BFT commit votes over P2P")
)

type bftState struct {
	validatorKey      *ncrypto.KeyPair
	proposals         map[ncrypto.Hash]*ledger.Block
	votes             map[ncrypto.Hash]map[ncrypto.Address]ledger.CommitVote
	votedHeight       map[uint64]ncrypto.Hash
	qcWaiters         map[ncrypto.Hash][]chan *ledger.QuorumCertificate
	rejectedProposals int
	rejectedVotes     int
}

func newBFTState() bftState {
	return bftState{
		proposals:   make(map[ncrypto.Hash]*ledger.Block),
		votes:       make(map[ncrypto.Hash]map[ncrypto.Address]ledger.CommitVote),
		votedHeight: make(map[uint64]ncrypto.Hash),
		qcWaiters:   make(map[ncrypto.Hash][]chan *ledger.QuorumCertificate),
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

// ProposeBFTBlockOverP2P runs a full cross-process post-quantum BFT round:
//  1. Builds a dry-run candidate block (without mutating local chain state).
//  2. Signs the proposer's own ML-DSA-65 CommitVote and enforces anti-equivocation.
//  3. Broadcasts MsgProposal + MsgVote to all connected P2P peers.
//  4. Waits until 2/3+ unique validator ML-DSA-65 votes arrive over TCP, attaches
//     the verified QuorumCertificate, commits via ApplyBlock, and gossips MsgBlock.
func (p *PeerNode) ProposeBFTBlockOverP2P(timestampUnix int64, timeout time.Duration) (*ledger.Block, error) {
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
		p.chainMu.RLock()
		var err error
		cand, err = p.Chain.BuildCandidateBlock(kp, timestampUnix)
		p.chainMu.RUnlock()
		if err != nil {
			return nil, err
		}
		blkHash = cand.Hash()
		vote, err = ledger.SignCommitVote(kp, cand.Header)
		if err != nil {
			return nil, err
		}
	} else if len(vote.Signature) == 0 {
		var err error
		vote, err = ledger.SignCommitVote(kp, cand.Header)
		if err != nil {
			return nil, err
		}
	}

	p.bftMu.Lock()
	if prevH, already := p.bft.votedHeight[cand.Header.Height]; already && prevH != blkHash {
		p.bftMu.Unlock()
		return nil, fmt.Errorf("p2p: anti-equivocation lock refused second proposal at height %d", cand.Header.Height)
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

	// Broadcast candidate proposal and our own ML-DSA-65 vote over TCP
	p.broadcastProposal(cand, nil)
	p.broadcastVote(VoteMsg{Height: cand.Header.Height, BlockHash: blkHash, Vote: vote}, nil)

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
	if _, seen := p.bft.proposals[blkHash]; seen {
		// Recovery re-send: if we already verified and voted for this locked proposal,
		// re-send our existing CommitVote to the requester so late peers can complete QC!
		var resendVote *VoteMsg
		if kp := p.bft.validatorKey; kp != nil {
			if existingVote, ok := p.bft.votes[blkHash][kp.Address]; ok {
				vm := VoteMsg{Height: blk.Header.Height, BlockHash: blkHash, Vote: existingVote}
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

	// Independently verify candidate proposal on an isolated dry-run clone (zero mutation!)
	p.chainMu.RLock()
	vs := p.Chain.Validators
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
			if v, serr := ledger.SignCommitVote(kp, blk.Header); serr == nil {
				p.bft.votedHeight[blk.Header.Height] = blkHash
				if p.bft.votes[blkHash] == nil {
					p.bft.votes[blkHash] = make(map[ncrypto.Address]ledger.CommitVote)
				}
				p.bft.votes[blkHash][v.ValidatorAddr] = v
				vm := VoteMsg{Height: blk.Header.Height, BlockHash: blkHash, Vote: v}
				myVote = &vm
			}
		}
	}
	readyQC = p.buildQCLocked(vs, blk.Header.Height, blkHash)
	if readyQC != nil {
		waiters = p.bft.qcWaiters[blkHash]
		delete(p.bft.qcWaiters, blkHash)
	}
	p.bftMu.Unlock()

	// Gossip valid proposal onward and broadcast our ML-DSA-65 vote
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
	if _, err := ledger.VerifyCommitVote(vs, vm.Height, vm.BlockHash, vm.Vote); err != nil {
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
