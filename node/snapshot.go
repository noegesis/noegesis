package node

import (
	"encoding/base64"
	"encoding/hex"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/evalvm"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
	"github.com/noegesis/noegesis/storage"
)

// MaxProvenanceBlockRange caps the number of blocks scanned when constructing
// provenance artifacts so BlockRange never scales linearly with unbounded chain height.
const MaxProvenanceBlockRange uint64 = 256

type qcVoteDTO struct {
	ValidatorAddr string `json:"validator_addr"`
	SignatureHex  string `json:"signature_hex"`
}

type qcDTO struct {
	Height    uint64      `json:"height"`
	Round     uint32      `json:"round"`
	BlockHash string      `json:"block_hash"`
	Votes     []qcVoteDTO `json:"votes"`
}

type merkleProofDTO struct {
	Index     int      `json:"index"`
	LeafCount int      `json:"leaf_count"`
	Siblings  []string `json:"siblings"`
	IsRight   []bool   `json:"is_right"`
}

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

// nodeSnapshot is an immutable, lock-free read-only snapshot of node/chain state
// published via atomic.Pointer after every block commit and mempool/tx-status
// update. HTTP handlers read exclusively from this snapshot without acquiring n.mu.
type nodeSnapshot struct {
	// Chain tip & consensus header metadata
	GenesisHash                string
	PolicyHash                 string
	Height                     uint64
	TipHash                    string
	ChainVerified              bool
	Epoch                      uint64
	Stage                      string
	HStart                     uint64
	HCommit                    uint64
	HExam                      uint64
	HReveal                    uint64
	HFinal                     uint64
	ActiveEpochFutureBlockHash ncrypto.Hash

	// Policy & supply metrics
	TierLimits          evalvm.TierLimits
	MinBondNoets        uint64
	BootstrapOpen       bool
	BootstrapDifficulty uint8
	FreeSlotsUsed       int
	PendingFreeSlots    int
	MempoolCount        int
	CirculatingNoets    uint64
	TotalMintedNoets    uint64
	TotalBurnedNoets    uint64
	RemainingReserve    uint64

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
	BFTActive          bool
	AutoSyncValidators bool
	TotalPower         uint64
	QuorumPower        uint64
	TotalOnChainStake  uint64
	TotalProposerFees  uint64
	NextProposer       string
	ValidatorRows      []valDTO

	// Bounded recent block views (immutable)
	RecentBlocks        []BlockDTO
	RecentSynapseBlocks []synapseBlockView

	// Immutable epoch history & lineage/provenance caches (shared across commits when unchanged)
	EpochHistory []*protocol.EpochSummary
	Lineage      []BrainGeneration
	Provenances  []brainProvenanceStatic

	// Accounts & O(1) balance/nonce lookup tables
	Accounts      []AccountDTO
	AccountAddrs  map[string]ncrypto.Address
	AddrLabels    map[ncrypto.Address]string
	Balances      map[ncrypto.Address]uint64
	LockedBonds   map[ncrypto.Address]uint64
	Nonces        map[ncrypto.Address]uint64
	PendingNonces map[ncrypto.Address]uint64

	// O(1) lock-free txID -> status index (256-bucket CoW from ApplyBlock) + mempool/recent statuses
	TxIndex          [256]map[ncrypto.Hash]TxStatusRecord
	PendingByID      map[ncrypto.Hash]TxStatusRecord
	PendingList      []TxStatusRecord
	TxStatuses       map[ncrypto.Hash]TxStatusRecord
	RecentTxStatuses []TxStatusRecord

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
	votes := make([]qcVoteDTO, 0, len(qc.Votes))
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
				rangeBlks := n.Chain.BlockRange(1, hFinal, MaxProvenanceBlockRange)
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

		epochBlocks := n.Chain.BlockRange(hStart, hFinal, MaxProvenanceBlockRange)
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

// indexNewBlocksForSnapshotLocked incrementally indexes any newly committed
// blocks into the 256-bucket CoW txIndex map array (0 bucket copies for empty
// blocks, at most len(blk.Txs) bucket copies for non-empty blocks).
func (n *DevnetNode) indexNewBlocksForSnapshotLocked() {
	curH := n.Chain.Height()
	if curH <= n.txIndexedHeight {
		return
	}
	var dirty [256]bool
	var pending []struct {
		id  ncrypto.Hash
		rec TxStatusRecord
	}
	for h := n.txIndexedHeight + 1; h <= curH; h++ {
		n.recordProvenanceValSetLocked(h)
		blk, ok := n.Chain.BlockAt(h)
		if !ok || blk == nil || len(blk.Txs) == 0 {
			continue
		}
		bHashHex := blk.Hash().Hex()
		for _, tx := range blk.Txs {
			if tx == nil {
				continue
			}
			id := tx.ID()
			dirty[id[0]] = true
			pending = append(pending, struct {
				id  ncrypto.Hash
				rec TxStatusRecord
			}{
				id: id,
				rec: TxStatusRecord{
					TxID:        id.Hex(),
					Type:        tx.Type.String(),
					Sender:      tx.Sender.String(),
					Nonce:       tx.Nonce,
					Status:      "included",
					BlockHeight: blk.Header.Height,
					BlockHash:   bHashHex,
					Epoch:       blk.Header.Epoch,
				},
			})
		}
	}
	if len(pending) > 0 {
		for b := 0; b < 256; b++ {
			if !dirty[b] {
				continue
			}
			oldBucket := n.txIndexBuckets[b]
			newBucket := make(map[ncrypto.Hash]TxStatusRecord, len(oldBucket)+4)
			for k, v := range oldBucket {
				newBucket[k] = v
			}
			n.txIndexBuckets[b] = newBucket
		}
		for _, item := range pending {
			n.txIndexBuckets[item.id[0]][item.id] = item.rec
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

	// 4. Incremental txID -> height CoW index
	n.indexNewBlocksForSnapshotLocked()
}

// publishSnapshotLocked builds a fresh immutable nodeSnapshot and publishes it
// atomically for lock-free HTTP readers. Caller MUST hold n.mu (R or W lock;
// callers mutating caches hold W lock, PublishSnapshot holds W lock).
func (n *DevnetNode) publishSnapshotLocked() {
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

	// Mempool snapshot (bounded by MaxMempoolSize, independent of chain length)
	memTxs := n.Chain.MempoolSnapshot()
	pendingFree := 0
	pendingByID := make(map[ncrypto.Hash]TxStatusRecord, len(memTxs))
	pendingList := make([]TxStatusRecord, 0, len(memTxs))
	pendingCountBySender := make(map[ncrypto.Address]uint64)
	for _, tx := range memTxs {
		if tx.Type == ledger.TxBootstrapCommit {
			pendingFree++
		}
		pendingCountBySender[tx.Sender]++
		rec := TxStatusRecord{
			TxID:   tx.ID().Hex(),
			Type:   tx.Type.String(),
			Sender: tx.Sender.String(),
			Nonce:  tx.Nonce,
			Status: "pending",
			Epoch:  ep,
		}
		pendingByID[tx.ID()] = rec
		pendingList = append(pendingList, rec)
	}

	reqBits, remSlots, _ := n.Chain.ActiveEpochRequiredFreeEntryDifficulty()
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

	// Balances, locked bonds, nonces & pending nonces
	balances := n.Chain.BalancesSnapshot()
	lockedBonds := n.Chain.LockedBondsSnapshot()
	nonces := n.Chain.NoncesSnapshot()
	pendingNonces := make(map[ncrypto.Address]uint64, len(nonces)+len(pendingCountBySender))
	for a, nc := range nonces {
		pendingNonces[a] = nc
	}
	for a, cnt := range pendingCountBySender {
		pendingNonces[a] += cnt
	}

	accountAddrs := make(map[string]ncrypto.Address, len(n.AccountAddrs))
	addrLabels := make(map[ncrypto.Address]string, len(n.AccountAddrs))
	for name, a := range n.AccountAddrs {
		accountAddrs[name] = a
		addrLabels[a] = name
	}
	accounts := make([]AccountDTO, 0, len(n.AccOrder)+1)
	for _, name := range n.AccOrder {
		addr := n.AccountAddrs[name]
		accounts = append(accounts, AccountDTO{
			Name:       name,
			Address:    addr.String(),
			BalanceNOE: noetsToNOE(balances[addr]),
			LockedNOE:  noetsToNOE(lockedBonds[addr]),
			Nonce:      nonces[addr],
		})
	}
	if len(accounts) == 0 && n.Identity != nil && n.Identity.LatticeKey != nil {
		addr := n.Identity.LatticeKey.Address
		accounts = append(accounts, AccountDTO{
			Name:       "LocalNode (ML-DSA-65)",
			Address:    addr.String(),
			BalanceNOE: noetsToNOE(balances[addr]),
			LockedNOE:  noetsToNOE(lockedBonds[addr]),
			Nonce:      nonces[addr],
		})
	}

	// Bounded recent blocks (max 15 for /api/blocks, max 12 for Synapse Pulse)
	cnt := n.Chain.BlockCount()
	var rawRecent []*ledger.Block
	if cnt > 0 {
		start := uint64(0)
		if cnt > 15 {
			start = uint64(cnt - 15)
		}
		rawRecent = n.Chain.BlockRange(start, uint64(cnt-1), 15)
	}
	recentBlocks := make([]BlockDTO, 0, len(rawRecent))
	recentSynapse := make([]synapseBlockView, 0, 12)
	for i := len(rawRecent) - 1; i >= 0; i-- {
		b := rawRecent[i]
		var examRootShort string
		if !b.Header.ExamRoot.IsZero() {
			examRootShort = b.Header.ExamRoot.Short()
		}
		recentBlocks = append(recentBlocks, BlockDTO{
			Height:             b.Header.Height,
			Hash:               b.Hash().Short(),
			PrevHash:           b.Header.PrevHash.Short(),
			Epoch:              b.Header.Epoch,
			TxCount:            len(b.Txs),
			TxRoot:             b.Header.TxRoot.Short(),
			StateRoot:          b.Header.StateRoot.Short(),
			BaselineArchHash:   b.Header.BaselineArchHash.Short(),
			BaselineWeightRoot: b.Header.BaselineWeightRoot.Short(),
			ExamRoot:           examRootShort,
		})
		if len(recentSynapse) < 12 {
			qcVotes := 0
			if b.QC != nil {
				qcVotes = len(b.QC.Votes)
			}
			recentSynapse = append(recentSynapse, synapseBlockView{
				Height:       b.Header.Height,
				Round:        b.Header.Round,
				Epoch:        b.Header.Epoch,
				Hash:         b.Hash().Hex(),
				PrevHash:     b.Header.PrevHash.Hex(),
				ExamRoot:     b.Header.ExamRoot.Hex(),
				TxCount:      len(b.Txs),
				QCVotes:      qcVotes,
				Proposer:     b.Header.Proposer.Short(),
				Timestamp:    b.Header.TimestampUnix,
				BaselineArch: b.Header.BaselineArchHash.Hex(),
			})
		}
	}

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

	// Bounded recent tx status cache (maxTrackedTxStatuses = 1024, recent = 50)
	txStatuses := make(map[ncrypto.Hash]TxStatusRecord, len(n.txStatuses))
	for k, v := range n.txStatuses {
		if v != nil {
			txStatuses[k] = *v
		}
	}
	recentTxStatuses := make([]TxStatusRecord, 0, 50)
	for i := len(n.txStatusOrder) - 1; i >= 0 && len(recentTxStatuses) < 50; i-- {
		if rec, ok := txStatuses[n.txStatusOrder[i]]; ok {
			recentTxStatuses = append(recentTxStatuses, rec)
		}
	}

	pol := n.Chain.Policy()
	snap := &nodeSnapshot{
		GenesisHash:                n.Chain.GenesisHash().Hex(),
		PolicyHash:                 pol.PolicyHash().Hex(),
		Height:                     n.Chain.Height(),
		TipHash:                    n.Chain.Tip().Hash().Hex(),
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
		BootstrapOpen:              remSlots > 0,
		BootstrapDifficulty:        reqBits,
		FreeSlotsUsed:              n.Chain.ActiveEpochFreeSlotsUsed(),
		PendingFreeSlots:           pendingFree,
		MempoolCount:               n.Chain.MempoolCount(),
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
		RecentBlocks:               recentBlocks,
		RecentSynapseBlocks:        recentSynapse,
		EpochHistory:               n.cachedEpochHistory,
		Lineage:                    n.cachedLineage,
		Provenances:                n.cachedProvenances,
		Accounts:                   accounts,
		AccountAddrs:               accountAddrs,
		AddrLabels:                 addrLabels,
		Balances:                   balances,
		LockedBonds:                lockedBonds,
		Nonces:                     nonces,
		PendingNonces:              pendingNonces,
		TxIndex:                    n.txIndexBuckets,
		PendingByID:                pendingByID,
		PendingList:                pendingList,
		TxStatuses:                 txStatuses,
		RecentTxStatuses:           recentTxStatuses,
		Exams:                      n.cachedExams,
		FormalEp:                   formalEp,
		FormalHExam:                formalHExam,
		FormalSeed:                 formalSeed,
		ActiveExamLck:              futureBH.IsZero(),
	}
	n.snap.Store(snap)
}

func (n *DevnetNode) loadSnapshot() *nodeSnapshot {
	return n.snap.Load()
}

// PublishSnapshot refreshes the lock-free HTTP snapshot from the current Chain state.
// Production block/mempool paths call publishSnapshotLocked automatically; this
// helper exists for white-box tests that mutate Chain directly.
func (n *DevnetNode) PublishSnapshot() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.publishSnapshotLocked()
}
