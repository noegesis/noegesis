package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	ncrypto "github.com/noegesis/noegesis/crypto"
	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/p2p"
)

// SyncNodeV11 owns the data directory lock until all network workers stop.
// It can serve and verify certified history without access to a validator key.
type SyncNodeV11 struct {
	peer           *p2p.PeerNode
	genesis        *ledger.ExecutionStateV11
	history        *certifiedHistoryV11
	exportSlot     chan struct{}
	submitSlots    chan struct{}
	lock           *DataDirLock
	walPath        string
	soloJournal    *soloJournalV11
	mode           string
	lifecycle      sync.Mutex
	validator      bool
	closed         bool
	cancelProducer context.CancelFunc
	producerDone   chan struct{}
}

// EnableValidator attaches an existing signing WAL under the same directory
// lock as certified history. A missing WAL must be initialized explicitly.
func (n *SyncNodeV11) EnableValidator(key *ncrypto.KeyPair) error {
	n.lifecycle.Lock()
	defer n.lifecycle.Unlock()
	if n.closed {
		return os.ErrClosed
	}
	if n.genesis.State.Committee.SoloProposer != (ncrypto.Address{}) {
		if n.soloJournal == nil {
			return p2p.ErrSignStateRequired
		}
		if err := n.peer.EnableSoloProposerV11(key, n.soloJournal.save); err != nil {
			return err
		}
		n.validator = true
		return nil
	}
	if err := n.peer.EnableValidatorV11(n.walPath, key); err != nil {
		return err
	}
	n.validator = true
	return nil
}

func (n *SyncNodeV11) Propose(timestamp int64, exam *ledger.BlockExamPayload, candidates []*ledger.Tx) error {
	n.lifecycle.Lock()
	defer n.lifecycle.Unlock()
	if n.closed {
		return os.ErrClosed
	}
	return n.peer.ProposeNextV11(timestamp, exam, candidates)
}

func (n *SyncNodeV11) Start(addr string) error {
	return n.StartWithDiscovery(addr, "", false)
}

// StartWithDiscovery configures discovery before any transport goroutine runs.
func (n *SyncNodeV11) StartWithDiscovery(addr, advertise string, allowPrivate bool) error {
	n.lifecycle.Lock()
	defer n.lifecycle.Unlock()
	if n.closed {
		return os.ErrClosed
	}
	if n.peer.Addr() != "" {
		return errors.New("node: listener already started")
	}
	if advertise != "" {
		normalized, ok := p2p.ValidateDialAddr(advertise)
		if !ok {
			return errors.New("invalid advertised address")
		}
		advertise = normalized
	}
	if allowPrivate && n.mode != NetworkDevnet {
		return errors.New("private peer discovery requires devnet")
	}
	n.peer.AdvertiseAddr, n.peer.AllowPrivateAddrs = advertise, allowPrivate
	return n.peer.Start(addr)
}

func (n *SyncNodeV11) SubmitSignedTx(tx *ledger.Tx) (ncrypto.Hash, error) {
	return n.peer.SubmitTxV11(tx)
}

// StartProducer runs outside consensus. The validator cannot start on a
// public network without configured feeds, even when the next block is empty.
func (n *SyncNodeV11) StartProducer(interval time.Duration, feeds map[string]string) error {
	n.lifecycle.Lock()
	defer n.lifecycle.Unlock()
	if n.closed {
		return os.ErrClosed
	}
	if !n.validator {
		return p2p.ErrSignStateRequired
	}
	if interval <= 0 || n.peer.Addr() == "" || n.cancelProducer != nil {
		return errors.New("node: invalid producer interval, missing listener or producer already running")
	}
	sources := make(map[string]string, len(feeds))
	for name, url := range feeds {
		if strings.TrimSpace(name) == "" || strings.TrimSpace(url) == "" {
			return ErrRealityFeedsRequired
		}
		sources[name] = url
	}
	if n.mode != NetworkDevnet && len(sources) == 0 {
		return ErrRealityFeedsRequired
	}
	if n.mode == NetworkTechtest {
		if err := validateTechFeeds(sources); err != nil {
			return err
		}
	}
	var corpus []byte
	if n.mode == NetworkDevnet && len(sources) == 0 {
		var err error
		corpus, err = devnetCorpusV11(filepath.Dir(n.walPath))
		if err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.cancelProducer = cancel
	n.producerDone = make(chan struct{})
	go n.runProducer(ctx, interval, sources, corpus)
	return nil
}

// Only an offline devnet proposer may use a pinned local corpus. Never replace
// an existing snapshot, even if it is unreadable or has been truncated.
func devnetCorpusV11(dir string) ([]byte, error) {
	path := filepath.Join(dir, realityCorpusFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		initial := loadCorpusOrFallback(
			[]string{"spec/SPEC-001-DETERMINISTIC-VM.md", "../spec/SPEC-001-DETERMINISTIC-VM.md"},
			fallbackRealityText,
		)
		created, err := publishFileNoReplace(dir, realityCorpusFile, initial)
		if err != nil {
			return nil, err
		}
		if created {
			return initial, nil
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 512 || info.Size() > p2p.MaxFrameBytes {
		return nil, errors.New("node: invalid devnet reality corpus snapshot")
	}
	corpus, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(corpus)) != info.Size() {
		return nil, errors.New("node: devnet reality corpus changed during read")
	}
	return corpus, nil
}

func (n *SyncNodeV11) runProducer(ctx context.Context, interval time.Duration, feeds map[string]string, corpus []byte) {
	defer close(n.producerDone)
	poll := interval
	if n.mode == NetworkTechtest {
		// Poll promptly across round changes, but target the configured spacing
		// from the last committed timestamp, independently of proposer rotation.
		poll = min(interval, 500*time.Millisecond)
		child, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); n.collectTechSlots(child, feeds) }()
		defer func() { cancel(); <-done }()
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	fetch := func(slot ledger.ExamSlotV11, cutoff int64) (*ledger.BlockExamPayload, error) {
		payload, _, err := assembleExamPayload(ctx, n.mode, feeds, corpus, slot.Epoch, cutoff, slot.FutureBlockHash)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return payload, err
	}
	var lastFailure string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n.peer.FatalError() != nil {
				return
			}
			if n.mode == NetworkTechtest {
				tip, err := n.peer.CertifiedTipV11()
				if err != nil {
					return
				}
				if time.Since(time.Unix(tip.TimestampUnix, 0)) < interval {
					continue
				}
			}
			err := n.peer.TryProposeV11(func() int64 { return time.Now().Unix() }, fetch)
			if err == nil {
				lastFailure = ""
				continue
			}
			if ctx.Err() != nil {
				return
			}
			if err.Error() != lastFailure {
				lastFailure = err.Error()
				fmt.Fprintf(os.Stderr, "[BFT v11] proposal failed at height %d: %v\n", n.Height()+1, err)
			}
		}
	}
}
func (n *SyncNodeV11) Addr() string              { return n.peer.Addr() }
func (n *SyncNodeV11) Connect(addr string) error { return n.peer.Connect(addr) }
func (n *SyncNodeV11) Height() uint64            { return n.peer.Height() }
func (n *SyncNodeV11) Close() error {
	n.lifecycle.Lock()
	defer n.lifecycle.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	if n.cancelProducer != nil {
		n.cancelProducer()
		<-n.producerDone
	}
	return errors.Join(n.peer.Close(), n.lock.Close())
}

// InitValidatorStateV11 is exclusively for a fresh validator directory. A
// missing WAL after even one uncommitted vote must never be recreated.
func InitValidatorStateV11(dataDir, networkID string, genesis []byte) (err error) {
	_, state, err := LoadNetworkGenesisV11(genesis, networkID)
	if err != nil {
		return err
	}
	lock, err := AcquireDataDirLock(dataDir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != dataDirLockFile {
			return errors.New("node: v11 validator initialization requires a fresh data directory")
		}
	}
	history := &certifiedHistoryV11{dir: filepath.Join(dataDir, "blocks-v11")}
	if _, err := history.restore(state); err != nil {
		return err
	}
	if state.State.Committee.SoloProposer != (ncrypto.Address{}) {
		return newSoloJournalV11(dataDir, state).initialize()
	}
	_, err = p2p.InitSignStateStore(filepath.Join(dataDir, "priv_validator_state.json"), state.GenesisHash(), 0)
	return err
}

// StartReconnect registers persistent peers after binding the listener.
func (n *SyncNodeV11) StartReconnect(peers []string) error {
	n.lifecycle.Lock()
	defer n.lifecycle.Unlock()
	if n.closed || n.peer.Addr() == "" {
		return errors.New("node: reconnect requires an active listener")
	}
	for _, peer := range peers {
		addr, ok := p2p.ValidateDialAddr(peer)
		if !ok || addr == n.peer.Addr() {
			return fmt.Errorf("node: invalid persistent peer %q", peer)
		}
	}
	n.peer.AddPersistentPeers(peers)
	n.peer.StartReconnectLoop(time.Second, 30*time.Second)
	return nil
}

func (n *SyncNodeV11) FatalError() error { return n.peer.FatalError() }

// OpenSyncNodeV11 verifies the local network and every persisted block before
// opening a transport. The evidence pool is validated against the replayed tip.
func OpenSyncNodeV11(dataDir, networkID string, genesis []byte) (*SyncNodeV11, error) {
	_, state, err := LoadNetworkGenesisV11(genesis, networkID)
	if err != nil {
		return nil, err
	}
	lock, err := AcquireDataDirLock(dataDir)
	if err != nil {
		return nil, err
	}
	mode := state.State.Bonding.Network
	if state.IsTechTestnetV11() {
		mode = NetworkTechtest
	}
	node := &SyncNodeV11{
		mode: mode, lock: lock, walPath: filepath.Join(dataDir, "priv_validator_state.json"),
		genesis: state, exportSlot: make(chan struct{}, 1),
		submitSlots: make(chan struct{}, maxHTTPSubmitsV11),
	}
	defer func() {
		if node.peer == nil {
			_ = lock.Close()
		}
	}()
	history := &certifiedHistoryV11{dir: filepath.Join(dataDir, "blocks-v11")}
	history.index = p2p.NewCertifiedIndexV11(state.TipHeader())
	history.genesis = state
	node.history = history
	state, err = history.restore(state)
	if err != nil {
		return nil, err
	}
	if state.State.Committee.SoloProposer != (ncrypto.Address{}) {
		journal := newSoloJournalV11(dataDir, state)
		if _, err := os.Lstat(filepath.Join(dataDir, soloJournalNameV11)); err == nil {
			state, err = journal.recover(state, history)
			if err != nil {
				return nil, err
			}
			node.soloJournal = journal
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	pool, report, err := LoadEvidencePoolV11(dataDir, state)
	if err != nil {
		return nil, err
	}
	if report.TotalInFile != pool.Len() {
		if err := SaveEvidencePoolV11(dataDir, pool); err != nil {
			return nil, err
		}
	}
	identity, err := LoadOrCreateNodeKeyV11(dataDir)
	if err != nil {
		return nil, err
	}
	node.peer, err = p2p.NewSyncPeerV11(networkID, p2p.PeerConfigV11{Identity: identity, ClientVersion: p2p.CurrentClientVersion},
		state, history, NewPersistentEvidencePoolV11(dataDir, pool), history.index)
	history.index = nil
	if err == nil && mode == NetworkTechtest {
		// Allow for the 10s target, 15s collection and phase-boundary scoring.
		// These are local round timers, never block-validity thresholds.
		node.peer.SetDefaultBFTTimeouts(35*time.Second, 15*time.Second, 15*time.Second, 5*time.Second)
	}
	if err != nil {
		return nil, err
	}
	return node, nil
}

type certifiedHistoryV11 struct {
	genesis  *ledger.ExecutionStateV11
	dir      string
	snapshot *ProvenanceSnapshotV11
	index    *p2p.CertifiedIndexV11
	// Only the commit path writes tip. Serving peers read immutable files.
	tip uint64
}

func (s *certifiedHistoryV11) SoloGenesisV11() *ledger.ExecutionStateV11 { return s.genesis }

func blockNameV11(height uint64) string { return fmt.Sprintf("%020d.block", height) }

func (s *certifiedHistoryV11) restore(state *ledger.ExecutionStateV11) (*ledger.ExecutionStateV11, error) {
	parent := filepath.Dir(s.dir)
	if _, err := os.Lstat(filepath.Join(parent, blocksLogFile)); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("node: existing v10 history in v11 data directory")
	}
	if s.snapshot == nil {
		if err := os.Mkdir(s.dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	info, err := os.Lstat(s.dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrCorruptBlocksLog
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	genesis := state.GenesisHash()
	if len(entries) == 0 {
		if _, err := os.Lstat(filepath.Join(parent, "priv_validator_state.json")); !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: validator state without a v11 genesis binding", ErrCorruptBlocksLog)
		}
		if s.snapshot != nil {
			return nil, ErrCorruptBlocksLog
		}
		if err := syncPersistDir(parent); err != nil {
			return nil, err
		}
		if err := s.publish("genesis", genesis[:]); err != nil {
			return nil, err
		}
		return state, nil
	}
	// Check the network binding before replaying any signatures. The marker
	// sorts after the numbered records, so it must be checked separately.
	marker := filepath.Join(s.dir, "genesis")
	info, err = os.Lstat(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: missing v11 genesis binding", ErrCorruptBlocksLog)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != int64(len(genesis)) {
		return nil, ErrCorruptBlocksLog
	}
	raw, err := os.ReadFile(marker)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, genesis[:]) {
		return nil, ErrGenesisFileMismatch
	}
	// ReadDir is sorted. Fixed-width names make any gap or unexpected
	// record observable. An interrupted, unpublished staging file is inert.
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") && strings.Contains(name, ".tmp-") {
			continue
		}
		if !entry.Type().IsRegular() {
			return nil, ErrCorruptBlocksLog
		}
		if name == "genesis" {
			continue
		}
		height := state.Height() + 1
		if name != blockNameV11(height) {
			return nil, fmt.Errorf("%w: expected v11 height %d, found %q", ErrCorruptBlocksLog, height, name)
		}
		frame, err := s.ReadCertifiedV11(height)
		if err != nil {
			return nil, err
		}
		record, err := p2p.ReplayCertifiedRecordV11(state, frame)
		if err != nil {
			return nil, fmt.Errorf("%w: v11 height %d: %w", ErrCorruptBlocksLog, height, err)
		}
		if s.snapshot != nil {
			if err := s.snapshot.appendCertified(state, record); err != nil {
				return nil, fmt.Errorf("%w: v11 height %d: %w", ErrCorruptBlocksLog, height, err)
			}
		}
		if s.index != nil {
			s.index.AppendRecord(record)
		}
		state = record.State
	}
	s.tip = state.Height()
	return state, nil
}

func (s *certifiedHistoryV11) publish(name string, raw []byte) error {
	created, err := publishFileNoReplace(s.dir, name, raw)
	if err != nil {
		return err
	}
	if !created {
		return fmt.Errorf("node: refusing to replace v11 record %s", name)
	}
	return nil
}

func (s *certifiedHistoryV11) SaveCertifiedV11(height uint64, frame []byte) error {
	if height != s.tip+1 || height == 0 || len(frame) > p2p.MaxFrameBytes+4 || len(frame) < 5 {
		return ErrCorruptBlocksLog
	}
	if err := s.publish(blockNameV11(height), frame); err != nil {
		return err
	}
	s.tip = height
	return nil
}

func (s *certifiedHistoryV11) ReadCertifiedV11(height uint64) ([]byte, error) {
	path := filepath.Join(s.dir, blockNameV11(height))
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 5 || info.Size() > p2p.MaxFrameBytes+4 {
		return nil, ErrCorruptBlocksLog
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	frame, err := io.ReadAll(io.LimitReader(f, p2p.MaxFrameBytes+5))
	if err != nil {
		return nil, err
	}
	if int64(len(frame)) != info.Size() {
		return nil, ErrCorruptBlocksLog
	}
	return frame, nil
}
