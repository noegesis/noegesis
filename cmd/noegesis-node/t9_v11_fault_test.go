package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noegesis/noegesis/ledger"
	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
	"github.com/noegesis/noegesis/protocol"
)

func (c *faultNetV11) rejectStart(dir string, want error) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(c.t.Context(), 20*time.Second)
	defer cancel()
	args := append(c.localArgs("run", &t5NodeProc{dataDir: dir}), "-http-addr", "127.0.0.1:0", "-p2p-addr", "127.0.0.1:0")
	out, err := exec.CommandContext(ctx, c.binPath, args...).CombinedOutput()
	if ctx.Err() != nil || err == nil || !bytes.Contains(out, []byte(want.Error())) {
		c.t.Fatalf("second process: want %v, got %v %s", want, err, out)
	}
}

// Run in the regular OS matrix, including Windows. Use independent listener
// addresses so that a bind failure cannot satisfy the lock assertion.
func TestT9_WireV11DataDirLock(t *testing.T) {
	c := newFaultNetV11(t, buildFaultNodeV11(t))
	p := c.vals[0]
	p.peers = nil
	for range 2 {
		c.start(p)
		c.waitForMinHeightAndPeers([]*t5NodeProc{p}, 0, 0, 30*time.Second)
		c.status(p)
		c.rejectStart(p.dataDir, node.ErrDataDirLocked)
		c.status(p)
		c.KillProc(p)
		if p.exitErr == nil {
			t.Fatal("expected forced exit")
		}
	}
}

const tornHeightV11 = 6

func readFaultFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func recordPathV11(p *t5NodeProc, h int) string {
	return filepath.Join(p.dataDir, "blocks-v11", fmt.Sprintf("%020d.block", h))
}

// Instrument only the writers we kill. Freeze inside the real staging
// file write, before publication. Keep the intended certified frame outside
// the node's data directory for independent replay, never for recovery.
func buildPausedWriterV11(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs("../../node/secret_file.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(readFaultFile(t, path))
	const needle = "if _, err := f.Write(data); err != nil {"
	if strings.Count(src, needle) != 1 {
		t.Fatal("publication write site changed")
	}
	pause := fmt.Sprintf(`
 if filepath.Base(dir)=="blocks-v11" && name=="%020d.block" {
    if _,err:=f.Write(data[:len(data)/2]); err!=nil{return false,err}
    if err:=f.Sync();err!=nil{return false,err}
    marker:=filepath.Dir(dir)+".certified"
    if err:=os.WriteFile(marker+".part",data,0600);err!=nil{return false,err}
    if err:=os.Rename(marker+".part",marker);err!=nil{return false,err}
    select{}
 }
 `, tornHeightV11)
	tmp := t.TempDir()
	source, manifest := filepath.Join(tmp, "writer.go"), filepath.Join(tmp, "overlay.json")
	if err := os.WriteFile(source, []byte(strings.Replace(src, needle, pause+needle, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]map[string]string{"Replace": {path: source}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return buildFaultNodeV11(t, "-overlay", manifest)
}

// Re-verify each QC, including the one interrupted before publication.
// Feed pre- and post-crash signatures into the same equivocation detector.
func (c *faultNetV11) replay(p *t5NodeProc, height int, pending []byte) t5BlockCommitment {
	t := c.t
	t.Helper()
	_, state, err := node.LoadNetworkGenesisV11(readFaultFile(t, c.genesisFile), protocol.TechTestnetID)
	if err != nil {
		t.Fatal(err)
	}
	for h := 1; h <= height; h++ {
		frame := pending
		if h != height || frame == nil {
			frame = readFaultFile(t, recordPathV11(p, h))
		}
		record, err := p2p.ReplayCertifiedRecordV11(state, frame)
		if err != nil {
			t.Fatalf("%s replay %d: %v", p.name, h, err)
		}
		state = record.State
		qc := record.QC
		for _, v := range qc.Votes {
			err := c.observer.record(p2p.MsgPrecommit, p2p.BFTVoteMsg{Height: qc.Height, Round: qc.Round, BlockHash: qc.BlockHash, VoteType: ledger.VoteTypeCommit, Vote: v})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	tip := state.TipHeader()
	return t5BlockCommitment{hash: tip.Hash().Hex(), stateRoot: tip.StateRoot.Hex()}
}

func TestT9_WireV11InterruptedPublication(t *testing.T) {
	requireExtendedFaultTests(t)
	normal, paused := buildFaultNodeV11(t), buildPausedWriterV11(t)
	for _, count := range []int{1, 4} {
		t.Run(fmt.Sprintf("writers-%d", count), func(t *testing.T) {
			c := newFaultNetV11(t, normal)
			v := c.vals
			victims := v[:count]
			c.binPath = paused
			c.start(victims...)
			c.binPath = normal
			c.start(v[count:]...)
			c.waitForMinHeightAndPeers(v, 0, 3, 30*time.Second)
			var watches []*t5VoteWatch
			for _, p := range v {
				watches = append(watches, c.watch(p))
			}
			// Require live signed gossip before the crash, independently of QC replay.
			for _, p := range v {
				c.observer.waitForVote(c.t5Cluster, p, 1)
			}
			c.waitForCondition(2*time.Minute, "half-written certified frames", func() (bool, string) {
				for _, p := range victims {
					if err, exited := p.exitedErr(); exited {
						t.Fatalf("%s exited before crash: %v%s", p.name, err, c.dumpLogsOnFailure())
					}
					if _, err := os.Stat(p.dataDir + ".certified"); err != nil {
						return false, p.name + ": " + err.Error()
					}
				}
				return true, ""
			})
			for _, w := range watches[:count] {
				w.killing.Store(true)
			}
			if count == 4 {
				c.KillAllValidatorsSimultaneously()
			} else {
				c.KillProc(v[0])
			}
			for _, w := range watches[:count] {
				w.stop()
			}
			var want t5BlockCommitment
			staged := map[string][]byte{}
			locked := 0
			for _, p := range victims {
				if p.exitErr == nil {
					t.Fatal("expected forced exit")
				}
				frame := readFaultFile(t, p.dataDir+".certified")
				final := recordPathV11(p, tornHeightV11)
				if _, err := os.Lstat(final); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("published before crash: %v", err)
				}
				files, err := filepath.Glob(filepath.Join(filepath.Dir(final), "."+filepath.Base(final)+".tmp-*"))
				if err != nil || len(files) != 1 {
					t.Fatalf("staging files %v: %v", files, err)
				}
				half := readFaultFile(t, files[0])
				if !bytes.Equal(half, frame[:len(frame)/2]) {
					t.Fatal("expected half frame")
				}
				staged[files[0]] = half
				got := c.replay(p, tornHeightV11, frame)
				if want.hash != "" && want != got {
					t.Fatalf("conflicting certified tips: %v %v", want, got)
				}
				want = got
				var wal p2p.ValidatorSignState
				if err := json.Unmarshal(readFaultFile(t, filepath.Join(p.dataDir, "priv_validator_state.json")), &wal); err != nil {
					t.Fatal(err)
				}
				if wal.LockedHeight == tornHeightV11 && wal.LockedBlockHash == want.hash {
					locked++
				}
			}
			t.Logf("interrupted height %d: hash=%s root=%s, %d/%d locked", tornHeightV11, want.hash, want.stateRoot, locked, count)
			if count == 4 && locked < 3 {
				t.Fatal("missing durable quorum lock")
			}
			if count == 1 {
				c.check("survivors", v[1:], tornHeightV11+1, 3)
			}
			c.start(victims...)
			c.waitForMinHeightAndPeers(v, tornHeightV11-1, 3, 45*time.Second)
			for _, p := range victims {
				c.watch(p)
			}
			after := uint64(tornHeightV11)
			for _, p := range v {
				after = max(after, c.status(p).Height)
			}
			c.check("recovered", v, after+2, 4)
			for _, p := range v {
				c.observer.waitForVote(c.t5Cluster, p, after)
			}
			for _, p := range v {
				if got := c.replay(p, tornHeightV11, nil); got != want {
					t.Fatalf("%s changed finalized tip %v => %v", p.name, want, got)
				}
			}
			for file, half := range staged {
				if !bytes.Equal(readFaultFile(t, file), half) {
					t.Fatalf("staging evidence altered: %s", file)
				}
			}
			if count == 4 {
				c.rejectCorruption(v[0])
			}
		})
	}
}

func (c *faultNetV11) rejectCorruption(p *t5NodeProc) {
	t := c.t
	t.Helper()
	for _, fault := range []string{"truncated-tip", "corrupt-middle", "missing-middle"} {
		dir := t.TempDir()
		history := filepath.Join(dir, "blocks-v11")
		if err := os.Mkdir(history, 0700); err != nil {
			t.Fatal(err)
		}
		expected := map[string][]byte{}
		for h := 0; h <= tornHeightV11; h++ {
			file := recordPathV11(p, h)
			if h == 0 {
				file = filepath.Join(filepath.Dir(file), "genesis")
			}
			data := readFaultFile(t, file)
			switch {
			case h == 2 && fault == "missing-middle":
				continue
			case h == 2 && fault == "corrupt-middle":
				data[len(data)/2] ^= 1
			case h == tornHeightV11 && fault == "truncated-tip":
				data = data[:len(data)/2]
			}
			dst := filepath.Join(history, filepath.Base(file))
			if err := os.WriteFile(dst, data, 0600); err != nil {
				t.Fatal(err)
			}
			expected[dst] = data
		}
		c.rejectStart(dir, node.ErrCorruptBlocksLog)
		entries, err := os.ReadDir(history)
		if err != nil || len(entries) != len(expected) {
			t.Fatalf("%s: unexpected history changes %v: %v", fault, entries, err)
		}
		for file, data := range expected {
			if !bytes.Equal(readFaultFile(t, file), data) {
				t.Fatalf("%s: altered %s", fault, file)
			}
		}
		t.Logf("%s: refused startup", fault)
	}
}
