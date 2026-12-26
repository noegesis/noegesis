package node

import (
	"encoding/base64"
	"encoding/hex"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/internal/counted"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// MaxProvenanceBlockRange caps the number of blocks scanned when constructing
// provenance artifacts so BlockRange never scales linearly with unbounded chain height.
const MaxProvenanceBlockRange uint64 = 256

type ProofVote struct {
	ValidatorAddr string `json:"validator_addr"`
	SignatureHex  string `json:"signature_hex"`
}

type ProofQC struct {
	Height    uint64      `json:"height"`
	Round     uint32      `json:"round"`
	BlockHash string      `json:"block_hash"`
	Votes     []ProofVote `json:"votes"`
}

type ProofMerkle struct {
	Index     int      `json:"index"`
	LeafCount int      `json:"leaf_count"`
	Siblings  []string `json:"siblings"`
	IsRight   []bool   `json:"is_right"`
}

type qcVoteDTO = ProofVote
type qcDTO = ProofQC
type merkleProofDTO = ProofMerkle

type valSetChainStepDTO struct {
	Height     uint64              `json:"height"`
	HeaderHex  string              `json:"header_hex"`
	QC         *qcDTO              `json:"qc,omitempty"`
	Validators []ValidatorPubEntry `json:"validators,omitempty"`
}

type valDTO struct {
	Name               string  `json:"name,omitempty"`
	Address            string  `json:"address"`
	AddressHex         string  `json:"address_hex"`
	StakeNOE           float64 `json:"stake_noe"`
	OnChainStakedNOE   float64 `json:"onchain_staked_noe"`
	BootstrapWeightNOE float64 `json:"bootstrap_weight_noe"`
	StakeSource        string  `json:"stake_source"`
	VotingPower        uint64  `json:"voting_power"`
	SharePct           float64 `json:"share_pct"`
}

// brainProvenanceStatic holds the immutable on-chain provenance artifacts for a
// finalized BrainGeneration, computed once when the generation enters Lineage.
type brainProvenanceStatic struct {
	Gen                    BrainGeneration
	CommitTxID             string
	CommitBlockHeight      uint64
	CommitBlockHash        string
	CommitBlockHeaderHex   string
	CommitTxBase64         string
	CommitTxProof          *merkleProofDTO
	RevealTxID             string
	RevealBlockHeight      uint64
	RevealBlockHash        string
	RevealBlockHeaderHex   string
	RevealTxBase64         string
	RevealTxProof          *merkleProofDTO
	FinalizedBlockHeight   uint64
	FinalizedBlockHash     string
	FinalizedHeaderHex     string
	FinalizedQC            *qcDTO
	ValidatorSetChainProof []valSetChainStepDTO
	ExamRoot               string
	ExamHash               string
	ExamBase64             string
}

// nodeExamsSnapshot is an immutable snapshot of per-epoch exam caches, rebuilt
// only when a new exam or Layer-1 RealityBundle is recorded.
type nodeExamsSnapshot struct {
	CanaryExams           map[uint64]*evalvm.Exam
	FullExams             map[uint64]*evalvm.Exam
	ExamBundles           map[uint64]*miner.RealityBundle
	LatestExamBundle      *miner.RealityBundle
	LatestExamBundleEpoch uint64
}

// accountStateEntry holds an account's committed liquid balance, locked bond,
// nonce, and on-chain validator stake inside the structurally-shared persistent
// radix-16 trie (Round-8 P0 #3: O(touched * log16 N) per block, zero full copies).
type accountStateEntry struct {
	Balance        uint64
	LockedBond     uint64
	Nonce          uint64
	ValidatorStake uint64
}

// blockCommitmentPageSize is the fixed page width of the lock-free O(1)
// append-only committed block header summary table published in nodeSnapshot.
const blockCommitmentPageSize = 256

// blockCommitmentEntry stores the full committed block hash and full state root
// for a single height so GET /api/block?height=<h> serves O(1) lock-free reads
// without acquiring n.mu or scanning the chain.
type blockCommitmentEntry struct {
	Hash      ncrypto.Hash
	StateRoot ncrypto.Hash
}

// txIndexEntry is a compact committed txID -> block metadata record stored
// inside the persistent radix-16 txIndex trie (strings formatted lazily on read).
type txIndexEntry struct {
	Height    uint64
	BlockHash ncrypto.Hash
	Epoch     uint64
	Type      ledger.TxType
	Sender    ncrypto.Address
	Nonce     uint64
}

func (e txIndexEntry) toStatusRecord(id ncrypto.Hash) TxStatusRecord {
	return TxStatusRecord{
		TxID:        id.Hex(),
		Type:        e.Type.String(),
		Sender:      e.Sender.String(),
		Nonce:       e.Nonce,
		Status:      "included",
		BlockHeight: e.Height,
		BlockHash:   e.BlockHash.Hex(),
		Epoch:       e.Epoch,
	}
}

type nodeTxIndexSegment struct {
	height uint64
	ids    []ncrypto.Hash
}

type memPendingEntry struct {
	Rec    TxStatusRecord
	Sender ncrypto.Address
	Type   ledger.TxType
}

// mempoolSnapshot is an independent, lock-free structurally-shared snapshot
// updated incrementally in O(1) on POST /api/tx/submit, P2P OnTxDropped, and
// block commit (Round-8 P0 #3 & Round-9 P0 #2). Updating it NEVER touches
// committed chain state and NEVER scans the mempool under n.mu.
type mempoolSnapshot struct {
	MempoolCount         int
	PendingFreeSlots     int
	PendingCountBySender *ncrypto.Trie32[uint64]
	PendingByID          *ncrypto.Trie32[*memPendingEntry]
	TxStatuses           *ncrypto.Trie32[*TxStatusRecord]
	RecentTxStatuses     []*TxStatusRecord
}

func effectiveFreeEntryStatus(baseBits uint8, baseRem int, pendingFree int) (open bool, reqBits uint8) {
	reqBits = baseBits
	remSlots := baseRem
	if pendingFree > 0 && remSlots > 0 {
		if pendingFree >= remSlots {
			remSlots = 0
		} else {
			remSlots -= pendingFree
			if int(reqBits)+pendingFree > 255 {
				reqBits = 255
			} else {
				reqBits += uint8(pendingFree)
			}
		}
	}
	return remSlots > 0, reqBits
}

// blockRangeBounded paginates library-capped ledger.Chain.BlockRange calls
// (each strictly capped at ledger.DefaultMaxBlockRange) up to maxTotal blocks.
func blockRangeBounded(chain *ledger.Chain, from, to, maxTotal uint64) []*ledger.Block {
	if chain == nil || maxTotal == 0 || from > to {
		return nil
	}
	if to-from >= maxTotal {
		to = from + maxTotal - 1
	}
	var out []*ledger.Block
	for cur := from; cur <= to; {
		batch := chain.BlockRange(cur, to)
		if len(batch) == 0 {
			break
		}
		out = append(out, batch...)
		lastH := batch[len(batch)-1].Header.Height
		if lastH >= to {
			break
		}
		cur = lastH + 1
	}
	return out
}

// nodeSnapshot is an immutable, lock-free read-only snapshot of committed
// node/chain state published via atomic.Pointer ONLY on startup, block commit,
// or exam bundle arrival. HTTP handlers read exclusively from this snapshot
// (and the separate small mempoolSnapshot) without acquiring n.mu.
type nodeSnapshot struct {
	// Chain tip & consensus header metadata
	GenesisHash                string
	PolicyHash                 string
	Height                     uint64
	TipHash                    string
	StateRoot                  string
	ChainVerified              bool
	Epoch                      uint64
	Stage                      string
	HStart                     uint64
	HCommit                    uint64
	HExam                      uint64
	HReveal                    uint64
	HFinal                     uint64
	ActiveEpochFutureBlockHash ncrypto.Hash

	// Policy & supply metrics (mempool-adjusted free-entry status computed on read with memSnap)
	TierLimits              evalvm.TierLimits
	MinBondNoets            uint64
	BaseBootstrapDifficulty uint8
	BaseRemainingFreeSlots  int
	FreeSlotsUsed           int
	CirculatingNoets        uint64
	TotalMintedNoets        uint64
	TotalBurnedNoets        uint64
	RemainingReserve        uint64

	// Storage & DAS stats
	StorageChunks       int
	StorageBytes        uint64
	DASSamples          int
	TotalDedupSaved     uint64
	TotalGCBytes        uint64
	TotalGCChunks       int
	BaselineManifest    *storage.BrainManifest
	BaselineChunkRoot   string
	BaselineChunkHashes []string

	// Validators
	BFTActive                 bool
	AutoSyncValidators        bool
	TotalPower                uint64
	QuorumPower               uint64
	TotalOnChainStake         uint64
	TotalProposerFees         uint64
	NextProposer              string
	ValidatorRows             []valDTO
	ValidatorCount            int
	ValidatorSigning          []ValidatorSigningStatus
	ValidatorSigningAddrs     []ncrypto.Address
	ValidatorSigningTruncated bool

	// Bounded recent block views (immutable)
	RecentBlocks        []BlockDTO
	RecentSynapseBlocks []synapseBlockView

	// Lock-free O(1) height-indexed committed block hash & state root pages.
	// Slots < BlockCommitCount are write-once before atomic snapshot publication,
	// so concurrent readers observe immutable entries without acquiring n.mu.
	BlockCommitPages []*[blockCommitmentPageSize]blockCommitmentEntry
	BlockCommitCount uint64

	// Immutable epoch history & lineage/provenance caches (shared across commits when unchanged)
	EpochHistory []*protocol.EpochSummary
	Lineage      []BrainGeneration
	Provenances  []brainProvenanceStatic

	// Named demo accounts + persistent structurally-shared O(log16 N) account state trie
	Accounts     []AccountDTO
	AccountAddrs map[string]ncrypto.Address
	AddrLabels   map[ncrypto.Address]string
	AccountsTrie *ncrypto.Trie32[accountStateEntry]

	// Persistent structurally-shared txID -> committed block metadata trie (bounded by TxLookupLimit)
	TxIndex *ncrypto.Trie32[txIndexEntry]

	// Immutable exam & formal-seed view
	Exams         *nodeExamsSnapshot
	FormalEp      uint64
	FormalHExam   uint64
	FormalSeed    ncrypto.Hash
	ActiveExamLck bool
}

type synapseBlockView struct {
	Height       uint64
	Round        uint32
	Epoch        uint64
	Hash         string
	PrevHash     string
	ExamRoot     string
	TxCount      int
	QCVotes      int
	Proposer     string
	Timestamp    int64
	BaselineArch string
}

func buildQCDTO(qc *ledger.QuorumCertificate) *qcDTO {
	if qc == nil {
		return nil
	}
	votes := make([]ProofVote, 0, len(qc.Votes))
	for _, v := range qc.Votes {
		votes = append(votes, qcVoteDTO{
			ValidatorAddr: v.ValidatorAddr.String(),
			SignatureHex:  hex.EncodeToString(v.Signature),
		})
	}
	return &qcDTO{
		Height:    qc.Height,
		Round:     qc.Round,
		BlockHash: qc.BlockHash.Hex(),
		Votes:     votes,
	}
}

func buildTxMerkleProofDTO(blk *ledger.Block, txIdx int) *merkleProofDTO {
	if blk == nil || txIdx < 0 || txIdx >= len(blk.Txs) {
		return nil
	}
	leaves := make([]ncrypto.Hash, len(blk.Txs))
	for i, tx := range blk.Txs {
		leaves[i] = tx.ID()
	}
	return buildMerkleProofDTO(leaves, txIdx)
}

func buildMerkleProofDTO(leaves []ncrypto.Hash, txIdx int) *merkleProofDTO {
	mp, err := ncrypto.BuildMerkleProof(leaves, txIdx)
	if err != nil {
		return nil
	}
	sibs := make([]string, len(mp.Siblings))
	for i, s := range mp.Siblings {
		sibs[i] = s.Hex()
	}
	return &merkleProofDTO{
		Index:     mp.Index,
		LeafCount: mp.LeafCount,
		Siblings:  sibs,
		IsRight:   append([]bool(nil), mp.IsRight...),
	}
}

func (n *DevnetNode) buildStaticProvenanceLocked(gen BrainGeneration) brainProvenanceStatic {
	p := brainProvenanceStatic{Gen: gen}
	if gen.Epoch > 0 {
		hStart, _, _, _, hFinal := n.Chain.Schedule().Bounds(gen.Epoch)
		if fBlk, ok := n.Chain.BlockAt(hFinal); ok {
			p.FinalizedBlockHeight = fBlk.Header.Height
			p.FinalizedBlockHash = fBlk.Hash().Hex()
			p.FinalizedHeaderHex = hex.EncodeToString(fBlk.Header.Encode())
			if !fBlk.Header.ExamRoot.IsZero() {
				p.ExamRoot = fBlk.Header.ExamRoot.Hex()
			}
			p.FinalizedQC = buildQCDTO(fBlk.QC)

			// Build CometBFT sequential light-client chain from height 1..hFinal
			// bounded strictly by MaxProvenanceBlockRange so provenance never scans
			// an unbounded prefix of the chain.
			if fBlk.QC != nil && hFinal <= MaxProvenanceBlockRange {
				rangeBlks := blockRangeBounded(n.Chain, 1, hFinal, MaxProvenanceBlockRange)
				chainSteps := make([]valSetChainStepDTO, 0, len(rangeBlks))
				completeQCs := uint64(len(rangeBlks)) == hFinal
				// Round-7 P1 #6: omit Validators at heights where V_h is unchanged
				// from V_{h-1} (starting from genesis V_0) so proof size is O(#changes * |V|).
				var prevVHash ncrypto.Hash
				if bootVS := n.Chain.BootstrapValidators(); bootVS != nil && len(bootVS.Validators) > 0 {
					prevVHash = bootVS.Hash()
				}
				for _, b := range rangeBlks {
					if !completeQCs {
						break
					}
					if b.QC == nil {
						completeQCs = false
						break
					}
					vsAtH := n.Chain.ValidatorSetAtHeight(b.Header.Height)
					if vsAtH == nil && n.provenanceValSets != nil {
						vsAtH = n.provenanceValSets[b.Header.Height]
					}
					if vsAtH == nil || len(vsAtH.Validators) == 0 {
						completeQCs = false
						break
					}
					curVHash := vsAtH.Hash()
					var valEntries []ValidatorPubEntry
					if curVHash != prevVHash {
						valEntries = make([]ValidatorPubEntry, 0, len(vsAtH.Validators))
						for _, v := range vsAtH.Validators {
							valEntries = append(valEntries, ValidatorPubEntry{
								Address:     v.Address.String(),
								PubKeyHex:   hex.EncodeToString(v.PubKey),
								VotingPower: v.VotingPower,
							})
						}
						prevVHash = curVHash
					}
					chainSteps = append(chainSteps, valSetChainStepDTO{
						Height:     b.Header.Height,
						HeaderHex:  hex.EncodeToString(b.Header.Encode()),
						QC:         buildQCDTO(b.QC),
						Validators: valEntries,
					})
				}
				if completeQCs {
					p.ValidatorSetChainProof = chainSteps
				}
			}
		}

		epochBlocks := blockRangeBounded(n.Chain, hStart, hFinal, MaxProvenanceBlockRange)
		var winnerAddr ncrypto.Address
		hasWinnerAddr := false
		for _, blk := range epochBlocks {
			if blk.Header.Epoch != gen.Epoch {
				continue
			}
			for txIdx, tx := range blk.Txs {
				if tx.Type == ledger.TxReveal && tx.Reveal != nil && tx.Reveal.Brain != nil {
					if tx.Reveal.Brain.ArchHash().Hex() == gen.ArchHash &&
						tx.Reveal.Brain.WeightRoot().Hex() == gen.WeightRoot {
						p.RevealTxID = tx.ID().Hex()
						p.RevealBlockHeight = blk.Header.Height
						p.RevealBlockHash = blk.Hash().Hex()
						p.RevealBlockHeaderHex = hex.EncodeToString(blk.Header.Encode())
						p.RevealTxProof = buildTxMerkleProofDTO(blk, txIdx)
						winnerAddr = tx.Sender
						hasWinnerAddr = true
						if raw, err := p2p.EncodeTx(tx); err == nil {
							p.RevealTxBase64 = base64.StdEncoding.EncodeToString(raw)
						}
						break
					}
				}
			}
			if p.RevealTxID != "" {
				break
			}
		}
		if hasWinnerAddr {
			for _, blk := range epochBlocks {
				if blk.Header.Epoch != gen.Epoch {
					continue
				}
				for txIdx, tx := range blk.Txs {
					if (tx.Type == ledger.TxCommit || tx.Type == ledger.TxBootstrapCommit) &&
						tx.Commitment != nil && tx.Sender == winnerAddr {
						p.CommitTxID = tx.ID().Hex()
						p.CommitBlockHeight = blk.Header.Height
						p.CommitBlockHash = blk.Hash().Hex()
						p.CommitBlockHeaderHex = hex.EncodeToString(blk.Header.Encode())
						p.CommitTxProof = buildTxMerkleProofDTO(blk, txIdx)
						if raw, err := p2p.EncodeTx(tx); err == nil {
							p.CommitTxBase64 = base64.StdEncoding.EncodeToString(raw)
						}
						break
					}
				}
				if p.CommitTxID != "" {
					break
				}
			}
		}
		if full, ok := n.FullExams[gen.Epoch]; ok && full != nil {
			p.ExamHash = full.Hash().Hex()
			raw := make([]byte, len(full.Tokens))
			for i, tok := range full.Tokens {
				raw[i] = byte(tok)
			}
			p.ExamBase64 = base64.StdEncoding.EncodeToString(raw)
		}
	} else if g0, ok := n.Chain.BlockAt(0); ok {
		p.FinalizedBlockHeight = 0
		p.FinalizedBlockHash = g0.Hash().Hex()
		p.FinalizedHeaderHex = hex.EncodeToString(g0.Header.Encode())
	}
	return p
}

func (n *DevnetNode) recordProvenanceValSetLocked(h uint64) {
	if h == 0 || h > MaxProvenanceBlockRange {
		return
	}
	if n.provenanceValSets == nil {
		n.provenanceValSets = make(map[uint64]*ledger.ValidatorSet)
	}
	if _, exists := n.provenanceValSets[h]; exists {
		return
	}
	if vs := n.Chain.ValidatorSetAtHeight(h); vs != nil && len(vs.Validators) > 0 {
		n.provenanceValSets[h] = vs
	}
}

func (n *DevnetNode) effectiveTxLookupLimit() uint64 {
	if n.txLookupLimit == 0 {
		return ledger.DefaultTxLookupLimit
	}
	return n.txLookupLimit
}

// rebuildAccountTrieFullLocked seeds the persistent account state trie once at
// startup (or if a white-box caller jumped more than maxTouchedHistory blocks
// directly on Chain without publishing). Normal block commits NEVER call this.
func (n *DevnetNode) rebuildAccountTrieFullLocked() {
	var builder ncrypto.Trie32Builder[accountStateEntry]
	seen := make(map[ncrypto.Address]struct{})
	addAddr := func(a ncrypto.Address) {
		if _, ok := seen[a]; ok {
			return
		}
		seen[a] = struct{}{}
		builder.Set(a, accountStateEntry{
			Balance:        n.Chain.BalanceOf(a),
			LockedBond:     n.Chain.LockedBondOf(a),
			Nonce:          n.Chain.NextNonce(a),
			ValidatorStake: n.Chain.ValidatorStakeOf(a),
		})
	}
	for a := range n.Chain.BalancesSnapshot() {
		addAddr(a)
	}
	for a := range n.Chain.LockedBondsSnapshot() {
		addAddr(a)
	}
	for a := range n.Chain.NoncesSnapshot() {
		addAddr(a)
	}
	for a := range n.Chain.ValidatorStakesSnapshot() {
		addAddr(a)
	}
	n.acctTrie = builder.Build()
	n.acctIndexedHeight = n.Chain.Height()
	n.acctTrieInitialized = true
}

// syncAccountTrieLocked incrementally updates ONLY accounts touched by newly
// committed blocks in O(touched * log16 N), structurally sharing all untouched
// subtrees with previous snapshots (Round-8 P0 #3).
func (n *DevnetNode) syncAccountTrieLocked() {
	curH := n.Chain.Height()
	if !n.acctTrieInitialized {
		n.rebuildAccountTrieFullLocked()
		return
	}
	if curH <= n.acctIndexedHeight {
		return
	}
	for h := n.acctIndexedHeight + 1; h <= curH; h++ {
		touched, ok := n.Chain.TouchedAccountsAt(h)
		if !ok {
			n.rebuildAccountTrieFullLocked()
			return
		}
		for _, addr := range touched {
			n.acctTrie = n.acctTrie.Set(addr, accountStateEntry{
				Balance:        n.Chain.BalanceOf(addr),
				LockedBond:     n.Chain.LockedBondOf(addr),
				Nonce:          n.Chain.NextNonce(addr),
				ValidatorStake: n.Chain.ValidatorStakeOf(addr),
			})
		}
	}
	n.acctIndexedHeight = curH
}

// BlockCommitment returns the committed block hash and state root for height h
// in O(1) time without acquiring any lock or scanning the chain.
func (s *nodeSnapshot) BlockCommitment(h uint64) (blockCommitmentEntry, bool) {
	if s == nil || h >= s.BlockCommitCount {
		return blockCommitmentEntry{}, false
	}
	pageIdx := int(h / blockCommitmentPageSize)
	if pageIdx < 0 || pageIdx >= len(s.BlockCommitPages) || s.BlockCommitPages[pageIdx] == nil {
		return blockCommitmentEntry{}, false
	}
	return s.BlockCommitPages[pageIdx][h%blockCommitmentPageSize], true
}

func (n *DevnetNode) recordBlockCommitmentLocked(height uint64, hash, stateRoot ncrypto.Hash) {
	if height != n.blockCommitCount {
		// Defensive: only append contiguous committed heights; never overwrite an
		// already-published slot that concurrent snapshot readers may inspect.
		return
	}
	pageIdx := int(height / blockCommitmentPageSize)
	if pageIdx >= len(n.blockCommitPages) {
		next := make([]*[blockCommitmentPageSize]blockCommitmentEntry, pageIdx+1)
		copy(next, n.blockCommitPages)
		next[pageIdx] = new([blockCommitmentPageSize]blockCommitmentEntry)
		n.blockCommitPages = next
	}
	n.blockCommitPages[pageIdx][height%blockCommitmentPageSize] = blockCommitmentEntry{
		Hash:      hash,
		StateRoot: stateRoot,
	}
	n.blockCommitCount = height + 1
}

// indexNewBlocksForSnapshotLocked incrementally indexes newly committed blocks
// into the persistent structurally-shared txIndexTrie (O(len(blk.Txs) * log16 K);
// 0 allocations on empty blocks) and enforces height-segmented TxLookupLimit
// pruning (analogous to go-ethereum --txlookuplimit, Round-8 P0 #3).
func (n *DevnetNode) indexNewBlocksForSnapshotLocked() {
	if n.blockCommitCount == 0 {
		if gen, ok := n.Chain.BlockSummaryAt(0); ok {
			n.recordBlockCommitmentLocked(0, gen.Hash, gen.Header.StateRoot)
		}
	}
	curH := n.Chain.Height()
	if curH <= n.txIndexedHeight {
		return
	}
	for h := n.txIndexedHeight + 1; h <= curH; h++ {
		n.recordProvenanceValSetLocked(h)
		blk, ok := n.Chain.BlockAt(h)
		if !ok || blk == nil {
			continue
		}
		bHash := blk.Hash()
		n.recordBlockCommitmentLocked(blk.Header.Height, bHash, blk.Header.StateRoot)
		// T3 read-only observability: record each validator's latest committed
		// QC signing height incrementally on block commit and disk replay.
		if blk.QC != nil {
			if n.validatorLastSignedHeight == nil {
				n.validatorLastSignedHeight = make(map[ncrypto.Address]uint64)
			}
			for _, v := range blk.QC.Votes {
				if blk.Header.Height > n.validatorLastSignedHeight[v.ValidatorAddr] {
					n.validatorLastSignedHeight[v.ValidatorAddr] = blk.Header.Height
				}
			}
		}
		if len(blk.Txs) == 0 {
			continue
		}
		ids := make([]ncrypto.Hash, 0, len(blk.Txs))
		for _, tx := range blk.Txs {
			if tx == nil {
				continue
			}
			id := tx.ID()
			ids = append(ids, id)
			n.txIndexTrie = n.txIndexTrie.Set(id, txIndexEntry{
				Height:    blk.Header.Height,
				BlockHash: bHash,
				Epoch:     blk.Header.Epoch,
				Type:      tx.Type,
				Sender:    tx.Sender,
				Nonce:     tx.Nonce,
			})
		}
		if len(ids) > 0 {
			if n.txIndexQueue == nil {
				n.txIndexQueue = counted.NewFIFOQueue[nodeTxIndexSegment]()
			}
			n.txIndexQueue.Enqueue(nodeTxIndexSegment{
				height: blk.Header.Height,
				ids:    ids,
			})
		}
	}
	limit := n.effectiveTxLookupLimit()
	if limit != ledger.TxLookupUnlimited && curH >= limit && n.txIndexQueue != nil {
		cutoff := curH - limit
		for {
			seg, ok := n.txIndexQueue.Peek()
			if !ok || seg.height > cutoff {
				break
			}
			for _, id := range seg.ids {
				n.txIndexTrie = n.txIndexTrie.Delete(id)
			}
			n.txIndexQueue.Dequeue()
		}
	}
	n.txIndexedHeight = curH
}

func (n *DevnetNode) syncIncrementalCachesLocked() {
	// 1. Epoch history & cumulative storage dedup/GC stats (O(1) on normal blocks)
	epLen := n.Chain.EpochHistoryLen()
	if epLen > len(n.cachedEpochHistory) {
		next := make([]*protocol.EpochSummary, epLen)
		copy(next, n.cachedEpochHistory)
		for i := len(n.cachedEpochHistory); i < epLen; i++ {
			if s, ok := n.Chain.EpochSummaryAt(i); ok && s != nil {
				next[i] = s
				n.cachedDedupSaved += s.DedupSavedBytes
				n.cachedGCBytes += s.GCReclaimedBytes
				n.cachedGCChunks += s.GCReclaimedChunks
			}
		}
		n.cachedEpochHistory = next
	}

	// 2. Lineage & per-generation static provenance (O(1) on normal blocks)
	if len(n.Lineage) > len(n.cachedLineage) {
		lin := make([]BrainGeneration, len(n.Lineage))
		copy(lin, n.Lineage)
		provs := make([]brainProvenanceStatic, len(n.Lineage))
		copy(provs, n.cachedProvenances)
		for i := len(n.cachedProvenances); i < len(n.Lineage); i++ {
			provs[i] = n.buildStaticProvenanceLocked(n.Lineage[i])
		}
		n.cachedLineage = lin
		n.cachedProvenances = provs
	}

	// 3. Exam caches (rebuilt only when examVersion advances)
	if n.cachedExams == nil || n.cachedExamVersion != n.examVersion {
		canaryCopy := make(map[uint64]*evalvm.Exam, len(n.CanaryExams))
		for k, v := range n.CanaryExams {
			canaryCopy[k] = v
		}
		fullCopy := make(map[uint64]*evalvm.Exam, len(n.FullExams))
		for k, v := range n.FullExams {
			fullCopy[k] = v
		}
		bundleCopy := make(map[uint64]*miner.RealityBundle, len(n.ExamBundles))
		var latestEp uint64
		var latestBundle *miner.RealityBundle
		for k, v := range n.ExamBundles {
			bundleCopy[k] = v
			if v != nil && k >= latestEp {
				latestEp = k
				latestBundle = v
			}
		}
		n.cachedExams = &nodeExamsSnapshot{
			CanaryExams:           canaryCopy,
			FullExams:             fullCopy,
			ExamBundles:           bundleCopy,
			LatestExamBundle:      latestBundle,
			LatestExamBundleEpoch: latestEp,
		}
		n.cachedExamVersion = n.examVersion
	}

	// 4. Incremental persistent account trie (O(touched * log16 N)) & persistent txID trie
	n.syncAccountTrieLocked()
	n.indexNewBlocksForSnapshotLocked()
}

// publishCommittedSnapshotLocked builds a fresh immutable committed nodeSnapshot
// using structurally-shared persistent tries (zero full account/tx map rebuilds)
// and publishes it atomically. Called ONLY on startup, block commit, or exam
// bundle arrival — NEVER on POST /api/tx/submit or P2P OnTxDropped.
func (n *DevnetNode) publishCommittedSnapshotLocked() {
	if n.Chain == nil {
		return
	}
	n.syncIncrementalCachesLocked()

	ep := n.Chain.ActiveEpochNumber()
	hStart, hCommit, hExam, hReveal, hFinal := n.Chain.Schedule().Bounds(ep)
	futureBH := n.Chain.ActiveEpochFutureBlockHash()
	if !futureBH.IsZero() {
		n.lastSealedFormalEp = ep
		n.lastSealedFormalHExam = hExam
		n.lastSealedFormalSeed = futureBH
	}

	formalEp := ep
	formalHExam := hExam
	formalSeed := futureBH
	if formalSeed.IsZero() && !n.lastSealedFormalSeed.IsZero() {
		formalEp = n.lastSealedFormalEp
		formalHExam = n.lastSealedFormalHExam
		formalSeed = n.lastSealedFormalSeed
	}

	baseReqBits, baseRemSlots, _ := n.Chain.ActiveEpochRequiredFreeEntryDifficulty()

	accountAddrs := make(map[string]ncrypto.Address, len(n.AccountAddrs))
	addrLabels := make(map[ncrypto.Address]string, len(n.AccountAddrs))
	for name, a := range n.AccountAddrs {
		accountAddrs[name] = a
		addrLabels[a] = name
	}
	accounts := make([]AccountDTO, 0, len(n.AccOrder)+1)
	for _, name := range n.AccOrder {
		addr := n.AccountAddrs[name]
		acct, _ := n.acctTrie.Get(addr)
		accounts = append(accounts, AccountDTO{
			Name:       name,
			Address:    addr.String(),
			BalanceNOE: noetsToNOE(acct.Balance),
			LockedNOE:  noetsToNOE(acct.LockedBond),
			Nonce:      acct.Nonce,
		})
	}
	if len(accounts) == 0 && n.Identity != nil && n.Identity.LatticeKey != nil {
		addr := n.Identity.LatticeKey.Address
		acct, _ := n.acctTrie.Get(addr)
		accounts = append(accounts, AccountDTO{
			Name:       "LocalNode (ML-DSA-65)",
			Address:    addr.String(),
			BalanceNOE: noetsToNOE(acct.Balance),
			LockedNOE:  noetsToNOE(acct.LockedBond),
			Nonce:      acct.Nonce,
		})
	}

	// Bounded recent blocks (max 15 for /api/blocks, max 12 for Synapse Pulse)
	// maintained incrementally via zero-tx-clone BlockSummaryAt so each committed
	// block formats only the newly appended height (O(1) regardless of chain height).
	cnt := n.Chain.BlockCount()
	if cnt != n.cachedRecentBlockCnt {
		const maxRecentBlocks = 15
		const maxRecentSynapse = 12
		if cnt < n.cachedRecentBlockCnt || cnt-n.cachedRecentBlockCnt > maxRecentBlocks {
			recentBlocks := make([]BlockDTO, 0, maxRecentBlocks)
			recentSynapse := make([]synapseBlockView, 0, maxRecentSynapse)
			if cnt > 0 {
				start := uint64(0)
				if cnt > maxRecentBlocks {
					start = uint64(cnt - maxRecentBlocks)
				}
				for h := uint64(cnt - 1); ; h-- {
					if bs, ok := n.Chain.BlockSummaryAt(h); ok {
						var examRootShort string
						if !bs.Header.ExamRoot.IsZero() {
							examRootShort = bs.Header.ExamRoot.Short()
						}
						recentBlocks = append(recentBlocks, BlockDTO{
							Height:             bs.Header.Height,
							Hash:               bs.Hash.Short(),
							PrevHash:           bs.Header.PrevHash.Short(),
							Epoch:              bs.Header.Epoch,
							TxCount:            bs.TxCount,
							TxRoot:             bs.Header.TxRoot.Short(),
							StateRoot:          bs.Header.StateRoot.Short(),
							BaselineArchHash:   bs.Header.BaselineArchHash.Short(),
							BaselineWeightRoot: bs.Header.BaselineWeightRoot.Short(),
							ExamRoot:           examRootShort,
						})
						if len(recentSynapse) < maxRecentSynapse {
							recentSynapse = append(recentSynapse, synapseBlockView{
								Height:       bs.Header.Height,
								Round:        bs.Header.Round,
								Epoch:        bs.Header.Epoch,
								Hash:         bs.Hash.Hex(),
								PrevHash:     bs.Header.PrevHash.Hex(),
								ExamRoot:     bs.Header.ExamRoot.Hex(),
								TxCount:      bs.TxCount,
								QCVotes:      bs.QCVotes,
								Proposer:     bs.Header.Proposer.Short(),
								Timestamp:    bs.Header.TimestampUnix,
								BaselineArch: bs.Header.BaselineArchHash.Hex(),
							})
						}
					}
					if h == start {
						break
					}
				}
			}
			n.cachedRecentBlocks = recentBlocks
			n.cachedRecentSynapse = recentSynapse
		} else {
			added := cnt - n.cachedRecentBlockCnt
			newBlocks := make([]BlockDTO, 0, min(maxRecentBlocks, added+len(n.cachedRecentBlocks)))
			newSynapse := make([]synapseBlockView, 0, min(maxRecentSynapse, added+len(n.cachedRecentSynapse)))
			for h := uint64(cnt - 1); h >= uint64(n.cachedRecentBlockCnt); h-- {
				if bs, ok := n.Chain.BlockSummaryAt(h); ok {
					var examRootShort string
					if !bs.Header.ExamRoot.IsZero() {
						examRootShort = bs.Header.ExamRoot.Short()
					}
					newBlocks = append(newBlocks, BlockDTO{
						Height:             bs.Header.Height,
						Hash:               bs.Hash.Short(),
						PrevHash:           bs.Header.PrevHash.Short(),
						Epoch:              bs.Header.Epoch,
						TxCount:            bs.TxCount,
						TxRoot:             bs.Header.TxRoot.Short(),
						StateRoot:          bs.Header.StateRoot.Short(),
						BaselineArchHash:   bs.Header.BaselineArchHash.Short(),
						BaselineWeightRoot: bs.Header.BaselineWeightRoot.Short(),
						ExamRoot:           examRootShort,
					})
					if len(newSynapse) < maxRecentSynapse {
						newSynapse = append(newSynapse, synapseBlockView{
							Height:       bs.Header.Height,
							Round:        bs.Header.Round,
							Epoch:        bs.Header.Epoch,
							Hash:         bs.Hash.Hex(),
							PrevHash:     bs.Header.PrevHash.Hex(),
							ExamRoot:     bs.Header.ExamRoot.Hex(),
							TxCount:      bs.TxCount,
							QCVotes:      bs.QCVotes,
							Proposer:     bs.Header.Proposer.Short(),
							Timestamp:    bs.Header.TimestampUnix,
							BaselineArch: bs.Header.BaselineArchHash.Hex(),
						})
					}
				}
				if h == 0 {
					break
				}
			}
			remBlocks := maxRecentBlocks - len(newBlocks)
			if remBlocks > len(n.cachedRecentBlocks) {
				remBlocks = len(n.cachedRecentBlocks)
			}
			if remBlocks > 0 {
				newBlocks = append(newBlocks, n.cachedRecentBlocks[:remBlocks]...)
			}
			remSynapse := maxRecentSynapse - len(newSynapse)
			if remSynapse > len(n.cachedRecentSynapse) {
				remSynapse = len(n.cachedRecentSynapse)
			}
			if remSynapse > 0 {
				newSynapse = append(newSynapse, n.cachedRecentSynapse[:remSynapse]...)
			}
			n.cachedRecentBlocks = newBlocks
			n.cachedRecentSynapse = newSynapse
		}
		n.cachedRecentBlockCnt = cnt
	}
	recentBlocks := n.cachedRecentBlocks
	recentSynapse := n.cachedRecentSynapse

	// Validators view
	activeVS := n.Chain.Validators()
	bftActive := activeVS != nil
	vs := activeVS
	if vs == nil {
		vs = n.Chain.StakedValidators()
	}
	var valRows []valDTO
	var totalPower, quorumPower, totalOnChainStake uint64
	var nextProposer string
	var valCount int
	var valSigning []ValidatorSigningStatus
	var valSigningAddrs []ncrypto.Address
	var valSigningTruncated bool
	if bftActive && activeVS != nil {
		valCount = len(activeVS.Validators)
		limit := valCount
		if limit > MaxStatusValidators {
			limit = MaxStatusValidators
			valSigningTruncated = true
		}
		valSigning = make([]ValidatorSigningStatus, 0, limit)
		valSigningAddrs = make([]ncrypto.Address, 0, limit)
		for i := 0; i < limit; i++ {
			v := activeVS.Validators[i]
			var lastSigned *uint64
			if h, ok := n.validatorLastSignedHeight[v.Address]; ok && h > 0 {
				hCopy := h
				lastSigned = &hCopy
			}
			valSigning = append(valSigning, ValidatorSigningStatus{
				Address:          v.Address.String(),
				LastSignedHeight: lastSigned,
			})
			valSigningAddrs = append(valSigningAddrs, v.Address)
		}
	}
	if vs != nil {
		totalPower = vs.TotalPower
		quorumPower = vs.QuorumPower()
		if prop, err := vs.ProposerForHeight(n.Chain.Height()+1, n.Chain.TipHash()); err == nil {
			nextProposer = prop.Address.String()
		}
		valRows = make([]valDTO, 0, len(vs.Validators))
		for _, v := range vs.Validators {
			pct := 0.0
			if totalPower > 0 {
				pct = (float64(v.VotingPower) * 100.0) / float64(totalPower)
			}
			onChain := n.Chain.ValidatorStakeOf(v.Address)
			totalOnChainStake += onChain
			src := "genesis_bootstrap_weight"
			bootWeight := v.VotingPower
			if onChain > 0 {
				src = "onchain_stake"
				bootWeight = 0
			}
			valRows = append(valRows, valDTO{
				Name:               addrLabels[v.Address],
				Address:            v.Address.String(),
				AddressHex:         v.Address.Hex(),
				StakeNOE:           noetsToNOE(v.VotingPower),
				OnChainStakedNOE:   noetsToNOE(onChain),
				BootstrapWeightNOE: noetsToNOE(bootWeight),
				StakeSource:        src,
				VotingPower:        v.VotingPower,
				SharePct:           pct,
			})
		}
	}

	// Baseline manifest & storage stats
	manifest := n.Chain.ActiveEpochBaselineManifest()
	var chunkRoot string
	var chunkHashes []string
	if manifest != nil {
		chunkRoot = manifest.ChunkMerkleRoot.Hex()
		chunkHashes = make([]string, len(manifest.ChunkHashes))
		for i, h := range manifest.ChunkHashes {
			chunkHashes[i] = h.Hex()
		}
	}
	var storeChunks int
	var storeBytes uint64
	if n.store != nil {
		storeChunks = n.store.ChunkCount()
		storeBytes = n.store.TotalBytes()
	}

	pol := n.Chain.Policy()
	tip := n.Chain.Tip()
	var tipHashHex, stateRootHex string
	if tip != nil {
		tipHashHex = tip.Hash().Hex()
		stateRootHex = tip.Header.StateRoot.Hex()
	}
	snap := &nodeSnapshot{
		GenesisHash:                n.Chain.GenesisHash().Hex(),
		PolicyHash:                 pol.PolicyHash().Hex(),
		Height:                     n.Chain.Height(),
		TipHash:                    tipHashHex,
		StateRoot:                  stateRootHex,
		ChainVerified:              n.chainVerified,
		Epoch:                      ep,
		Stage:                      n.Chain.ActiveEpochStage().String(),
		HStart:                     hStart,
		HCommit:                    hCommit,
		HExam:                      hExam,
		HReveal:                    hReveal,
		HFinal:                     hFinal,
		ActiveEpochFutureBlockHash: futureBH,
		TierLimits:                 pol.Tier,
		MinBondNoets:               pol.MinBondNoets,
		BaseBootstrapDifficulty:    baseReqBits,
		BaseRemainingFreeSlots:     baseRemSlots,
		FreeSlotsUsed:              n.Chain.ActiveEpochFreeSlotsUsed(),
		CirculatingNoets:           n.Chain.CirculatingSupply(),
		TotalMintedNoets:           n.Chain.TotalMinted(),
		TotalBurnedNoets:           n.Chain.TotalBurned(),
		RemainingReserve:           n.Chain.RemainingReserve(),
		StorageChunks:              storeChunks,
		StorageBytes:               storeBytes,
		DASSamples:                 n.Chain.DASSamples(),
		TotalDedupSaved:            n.cachedDedupSaved,
		TotalGCBytes:               n.cachedGCBytes,
		TotalGCChunks:              n.cachedGCChunks,
		BaselineManifest:           manifest,
		BaselineChunkRoot:          chunkRoot,
		BaselineChunkHashes:        chunkHashes,
		BFTActive:                  bftActive,
		AutoSyncValidators:         n.Chain.AutoSyncValidators(),
		TotalPower:                 totalPower,
		QuorumPower:                quorumPower,
		TotalOnChainStake:          totalOnChainStake,
		TotalProposerFees:          n.Chain.TotalProposerFees(),
		NextProposer:               nextProposer,
		ValidatorRows:              valRows,
		ValidatorCount:             valCount,
		ValidatorSigning:           valSigning,
		ValidatorSigningAddrs:      valSigningAddrs,
		ValidatorSigningTruncated:  valSigningTruncated,
		RecentBlocks:               recentBlocks,
		RecentSynapseBlocks:        recentSynapse,
		BlockCommitPages:           n.blockCommitPages,
		BlockCommitCount:           n.blockCommitCount,
		EpochHistory:               n.cachedEpochHistory,
		Lineage:                    n.cachedLineage,
		Provenances:                n.cachedProvenances,
		Accounts:                   accounts,
		AccountAddrs:               accountAddrs,
		AddrLabels:                 addrLabels,
		AccountsTrie:               n.acctTrie,
		TxIndex:                    n.txIndexTrie,
		Exams:                      n.cachedExams,
		FormalEp:                   formalEp,
		FormalHExam:                formalHExam,
		FormalSeed:                 formalSeed,
		ActiveExamLck:              futureBH.IsZero(),
	}
	n.snap.Store(snap)
	n.committedPublishSeq.Add(1)
}

// addMempoolPendingLocked inserts a single admitted transaction into the
// persistent mempool tries in O(log16 M) without scanning the pool (Round-9 P0 #2).
func (n *DevnetNode) addMempoolPendingLocked(id ncrypto.Hash, sender ncrypto.Address, typ ledger.TxType, rec TxStatusRecord) {
	if !n.memTrieInitialized {
		n.rebuildMempoolTrieFullLocked()
	}
	if _, exists := n.memPendingByID.Get(id); exists {
		return
	}
	entry := &memPendingEntry{
		Rec:    rec,
		Sender: sender,
		Type:   typ,
	}
	n.memPendingByID.Set(id, entry)
	n.memPendingTrie = n.memPendingTrie.Set(id, entry)
	prev, _ := n.memPendingSenderCounts.Get(sender)
	nextCnt := prev + 1
	n.memPendingSenderCounts.Set(sender, nextCnt)
	n.memPendingBySenderTrie = n.memPendingBySenderTrie.Set(sender, nextCnt)
	if typ == ledger.TxBootstrapCommit {
		n.memPendingFreeSlots++
	}
}

// removeMempoolPendingLocked removes a single included, evicted, or replaced
// transaction from the persistent mempool tries in O(log16 M) (Round-9 P0 #2).
func (n *DevnetNode) removeMempoolPendingLocked(id ncrypto.Hash) {
	if !n.memTrieInitialized {
		return
	}
	entry, ok := n.memPendingByID.Get(id)
	if !ok || entry == nil {
		return
	}
	n.memPendingByID.Delete(id)
	n.memPendingTrie = n.memPendingTrie.Delete(id)
	if cur, ok := n.memPendingSenderCounts.Get(entry.Sender); ok {
		if cur <= 1 {
			n.memPendingSenderCounts.Delete(entry.Sender)
			n.memPendingBySenderTrie = n.memPendingBySenderTrie.Delete(entry.Sender)
		} else {
			n.memPendingSenderCounts.Set(entry.Sender, cur-1)
			n.memPendingBySenderTrie = n.memPendingBySenderTrie.Set(entry.Sender, cur-1)
		}
	}
	if entry.Type == ledger.TxBootstrapCommit && n.memPendingFreeSlots > 0 {
		n.memPendingFreeSlots--
	}
}

// drainMempoolEventsLocked consumes all pending MempoolEvent additions and
// removals emitted by ledger.Chain across HTTP submit, P2P gossip admission,
// RBF replacement, capacity eviction, queue promotion/demotion, and post-block
// pruning, applying each transition incrementally to the persistent mempool
// tries in O(k log16 M) (Round-10 P0 #4).
func (n *DevnetNode) drainMempoolEventsLocked() {
	if n.Chain == nil || !n.memTrieInitialized {
		return
	}
	events := n.Chain.DrainMempoolEvents()
	if len(events) == 0 {
		return
	}
	ep := n.Chain.ActiveEpochNumber()
	for _, ev := range events {
		// Round-11 P0 #3: Internal queue moves (queued->pending promotion or
		// pending->queued demotion) keep the transaction live in the pool and
		// MUST NEVER mark its TxStatusRecord as evicted.
		if ev.Reason == ledger.MempoolEventReasonMoved {
			continue
		}
		switch ev.Kind {
		case ledger.MempoolEventAdded:
			rec := TxStatusRecord{
				TxID:   ev.TxID.Hex(),
				Type:   ev.Type.String(),
				Sender: ev.Sender.String(),
				Nonce:  ev.Nonce,
				Status: "pending",
				Epoch:  ep,
			}
			n.addMempoolPendingLocked(ev.TxID, ev.Sender, ev.Type, rec)
			// Round-12/13 P0 #3 (N1): When a previously evicted/dropped tx is
			// re-admitted (e.g., via gossip or HTTP), refresh its stale
			// non-included/non-pending TxStatusRecord back to "pending" so live
			// in-pool transactions are never mislabeled "evicted", without pushing
			// duplicate "pending" entries into RecentTxStatuses on single submit.
			if !n.isTxIncludedLocked(ev.TxID) {
				if cur, ok := n.txStatuses[ev.TxID]; !ok || cur == nil || (cur.Status != "included" && cur.Status != "pending") {
					recCopy := rec
					n.recordTxStatusLocked(ev.TxID, &recCopy)
				}
			}
		case ledger.MempoolEventRemoved:
			n.removeMempoolPendingLocked(ev.TxID)
			if ev.Reason == ledger.MempoolEventReasonIncluded {
				continue
			}
			if cur, ok := n.txStatuses[ev.TxID]; ok && cur != nil && cur.Status == "pending" && !n.isTxIncludedLocked(ev.TxID) {
				updated := *cur
				updated.Status = "evicted"
				if ev.Reason == ledger.MempoolEventReasonReplaced {
					updated.Reason = "replaced in mempool (RBF)"
				} else {
					updated.Reason = "evicted from mempool"
				}
				n.recordTxStatusLocked(ev.TxID, &updated)
			}
		}
	}
}

// storeMempoolSnapshotLocked drains any pending Chain mempool events and
// publishes the current persistent mempool & recent tx-status tries atomically
// in O(k log16 M) under n.mu (zero full mempool scan and zero txStatuses map
// copy, Round-10 P0 #4).
func (n *DevnetNode) storeMempoolSnapshotLocked() {
	if n.Chain == nil {
		return
	}
	if !n.memTrieInitialized {
		n.rebuildMempoolTrieFullLocked()
	} else {
		n.drainMempoolEventsLocked()
	}
	n.materializeRecentTxStatusesLocked()
	n.memSnap.Store(&mempoolSnapshot{
		MempoolCount:         n.Chain.MempoolCount(),
		PendingFreeSlots:     n.memPendingFreeSlots,
		PendingCountBySender: n.memPendingBySenderTrie,
		PendingByID:          n.memPendingTrie,
		TxStatuses:           n.txStatusesTrie,
		RecentTxStatuses:     n.recentTxStatuses,
	})
}

// rebuildMempoolTrieFullLocked seeds the persistent mempool & txStatuses tries
// once at startup or when white-box callers invoke PublishSnapshot(), and enables
// Chain's lossless MempoolEvent stream so all subsequent paths stay synchronized.
func (n *DevnetNode) rebuildMempoolTrieFullLocked() {
	if n.Chain == nil {
		return
	}
	n.Chain.EnableMempoolEvents()
	ep := n.Chain.ActiveEpochNumber()
	memTxs := n.Chain.MempoolSummary()
	var pendingBuilder ncrypto.Trie32Builder[*memPendingEntry]
	pendingByID := counted.NewMempoolHashMap[*memPendingEntry](len(memTxs))
	senderCounts := counted.NewMempoolAddressMap[uint64](len(memTxs))
	pendingFree := 0
	for _, tx := range memTxs {
		if tx.Type == ledger.TxBootstrapCommit {
			pendingFree++
		}
		prev, _ := senderCounts.Get(tx.Sender)
		senderCounts.Set(tx.Sender, prev+1)
		rec := TxStatusRecord{
			TxID:   tx.ID.Hex(),
			Type:   tx.Type.String(),
			Sender: tx.Sender.String(),
			Nonce:  tx.Nonce,
			Status: "pending",
			Epoch:  ep,
		}
		entry := &memPendingEntry{
			Rec:    rec,
			Sender: tx.Sender,
			Type:   tx.Type,
		}
		pendingByID.Set(tx.ID, entry)
		pendingBuilder.Set(tx.ID, entry)
	}
	var senderBuilder ncrypto.Trie32Builder[uint64]
	senderCounts.ForEachSorted(func(addr ncrypto.Address, cnt uint64) bool {
		senderBuilder.Set(addr, cnt)
		return true
	})
	var statusBuilder ncrypto.Trie32Builder[*TxStatusRecord]
	for k, v := range n.txStatuses {
		if v != nil {
			statusBuilder.Set(k, v)
		}
	}
	n.memPendingByID = pendingByID
	n.memPendingSenderCounts = senderCounts
	n.memPendingTrie = pendingBuilder.Build()
	n.memPendingBySenderTrie = senderBuilder.Build()
	n.memPendingFreeSlots = pendingFree
	n.txStatusesTrie = statusBuilder.Build()
	n.memTrieInitialized = true
}

// publishMempoolSnapshotLocked performs a full rebuild + atomic publish of
// mempoolSnapshot (used on startup and white-box tests).
func (n *DevnetNode) publishMempoolSnapshotLocked() {
	if n.Chain == nil {
		return
	}
	n.rebuildMempoolTrieFullLocked()
	n.storeMempoolSnapshotLocked()
}

func (n *DevnetNode) loadSnapshot() *nodeSnapshot {
	return n.snap.Load()
}

var emptyMempoolSnapshot = &mempoolSnapshot{}

func (n *DevnetNode) loadMempoolSnapshot() *mempoolSnapshot {
	if ms := n.memSnap.Load(); ms != nil {
		return ms
	}
	return emptyMempoolSnapshot
}

// PublishSnapshot refreshes both committed and mempool lock-free HTTP snapshots
// from the current Chain state. Production block/mempool paths call the
// targeted publish helpers automatically; this helper exists for white-box
// tests that mutate Chain directly.
func (n *DevnetNode) PublishSnapshot() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.publishCommittedSnapshotLocked()
	n.publishMempoolSnapshotLocked()
}
