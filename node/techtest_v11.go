package node

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/miner"
)

func validateTechFeeds(feeds map[string]string) error {
	if len(feeds) == 0 {
		return ErrRealityFeedsRequired
	}
	for name, raw := range feeds {
		u, err := url.ParseRequestURI(raw)
		if !slices.Contains(miner.DefaultAllowedSources(), name) || err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return fmt.Errorf("%w: invalid technical testnet source", ErrRealityFeedsRequired)
		}
	}
	return nil
}

// A shared deadline bounds all attempts. A slow first feed cannot prevent
// collection from the others. Preserve deterministic source order at assembly.
func collectTechExam(ctx context.Context, feeds map[string]string, slot ledger.ExamSlotV11, cutoff int64) (*ledger.BlockExamPayload, error) {
	if err := validateTechFeeds(feeds); err != nil {
		return nil, err
	}
	if cutoff <= 0 || !slot.TechTestnet || slot.FutureBlockHash.IsZero() {
		return nil, ledger.ErrExamPayloadInvalid
	}
	names := make([]string, 0, len(feeds))
	for name := range feeds {
		names = append(names, name)
	}
	sort.Strings(names)
	budget, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	results := make([][]miner.RealityArtifact, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			if arts, err := miner.FetchLiveAtomFeed(budget, name, feeds[name]); err == nil {
				results[i] = arts
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var artifacts []miner.RealityArtifact
	for _, arts := range results {
		artifacts = append(artifacts, arts...)
	}
	policy := liveRealityPolicy(cutoff, len(names), 192, 1536)
	bundle, err := miner.AssembleLayer1RealityBundle(slot.Epoch, slot.FutureBlockHash, artifacts, policy)
	if err != nil {
		return nil, err
	}
	if err := miner.VerifyRealityBundle(bundle, policy); err != nil {
		return nil, fmt.Errorf("%w: bundle verification failed", ledger.ErrExamPayloadInvalid)
	}
	return ledger.ExamPayloadFromExams(fmt.Sprintf("ep%d-layer1-reality", slot.Epoch), bundle.CanaryExam, bundle.FullExam), nil
}

// This worker is independent of proposal timeouts and of the proposer role.
// Keep trying even after reporting: a later full bundle wins on a fresh proposal.
func (n *SyncNodeV11) collectTechSlots(ctx context.Context, feeds map[string]string) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n.peer.FatalError() != nil {
				return
			}
			err := n.peer.CollectExamV11(func(slot ledger.ExamSlotV11, cutoff int64) (*ledger.BlockExamPayload, error) {
				return collectTechExam(ctx, feeds, slot, cutoff)
			})
			if err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "[BFT v11] exam collection failed: %v\n", err)
			}
		}
	}
}
