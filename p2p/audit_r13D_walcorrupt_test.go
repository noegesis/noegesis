package p2p

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/noegesis/noegesis/ledger"
)

// Round-13 auditor D, PR #60: inject REAL on-disk WAL corruption (same validator
// key, valid-hex / correct-length signature bytes that pass the load-path
// structural checks) and require resetHeightLocked's RecoverVoteFromWAL failure
// to become a process-level fatal (not a silently skipped vote recovery).
func TestAuditR13D_OnDiskWALVoteCorruptionIsFatal(t *testing.T) {
	type mut struct {
		name  string
		step  ledger.VoteType
		field string
	}
	cases := []mut{
		{"prevote_sig_bitflip", ledger.VoteTypePrevote, "last_signature_hex"},
		{"prevote_signbytes_bitflip", ledger.VoteTypePrevote, "last_sign_bytes_hex"},
		{"precommit_sig_bitflip", ledger.VoteTypeCommit, "last_signature_hex"},
		{"precommit_prevote_sig_bitflip", ledger.VoteTypeCommit, "last_prevote_signature_hex"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kps, vs, chain := buildR8WALTestChain(t)
			genHash := chain.GenesisHash()
			propKP := auditR10BProposerKP(t, kps, vs, chain)
			cand, err := chain.BuildCandidateBlock(propKP, chain.Tip().Header.TimestampUnix+1)
			if err != nil {
				t.Fatal(err)
			}
			walPath := filepath.Join(t.TempDir(), "pv.json")
			s1, err := InitSignStateStore(walPath, genHash, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s1.SignAndPersistVote(propKP, genHash, 1, 0, ledger.VoteTypePrevote, cand.Hash()); err != nil {
				t.Fatal(err)
			}
			if tc.step == ledger.VoteTypeCommit {
				if _, err := s1.SignAndPersistVote(propKP, genHash, 1, 0, ledger.VoteTypeCommit, cand.Hash()); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := os.ReadFile(walPath)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			s, _ := m[tc.field].(string)
			if len(s) < 40 {
				t.Fatalf("precondition: field %s missing/short: %q", tc.field, s)
			}
			b := []byte(s)
			if b[20] == '0' {
				b[20] = '1'
			} else {
				b[20] = '0'
			}
			m[tc.field] = string(b)
			out, _ := json.Marshal(m)
			if err := os.WriteFile(walPath, out, 0o600); err != nil {
				t.Fatal(err)
			}

			node := NewPeerNode("r13d-"+tc.name, chain)
			node.DisableAutoTimers = true
			node.DisablePBTSClock = true
			var cb atomic.Int32
			node.OnFatalConsensusError = func(error) { cb.Add(1) }
			node.SetValidatorKey(propKP) // SAME key: only the bytes on disk are corrupt
			setErr := node.SetSignStatePath(walPath)
			t.Logf("SetSignStatePath err=%v FatalError=%v cb=%d", setErr, node.FatalError(), cb.Load())
			if setErr == nil {
				t.Fatalf("corrupted WAL vote accepted silently (no load error, no recovery fatal)")
			}
			if !errors.Is(setErr, ErrSignStateCorrupt) {
				t.Fatalf("want ErrSignStateCorrupt, got %v", setErr)
			}
			// Either the load path rejects it (node never runs) or recovery must fatal.
			if node.FatalError() == nil && cb.Load() == 0 {
				node.bftMu.Lock()
				ss := node.bft.signState
				node.bftMu.Unlock()
				t.Logf("rejected at load path (signState attached=%v)", ss != nil)
			} else {
				node.bftMu.Lock()
				halted := node.bft.halted
				votes := node.bft.prevotes
				if tc.step == ledger.VoteTypeCommit && tc.field == "last_signature_hex" {
					votes = node.bft.precommits // the corrupted vote is the precommit; the valid prevote may be recovered first
				}
				_, voted := votes[hrKey{Height: 1, Round: 0}][propKP.Address]
				node.bftMu.Unlock()
				if !halted || voted || cb.Load() != 1 {
					t.Fatalf("recovery fatal incomplete: halted=%v voteRecorded=%v cb=%d", halted, voted, cb.Load())
				}
			}
		})
	}
}
