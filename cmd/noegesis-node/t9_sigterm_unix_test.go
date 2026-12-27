//go:build !windows

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/noegesis/noegesis/node"
	"github.com/noegesis/noegesis/p2p"
)

// assertCleanBlocksLog strictly verifies that <dataDir>/blocks.log has zero
// incomplete trailing records, zero trailing unread bytes inside any record,
// sequential heights 1..N, and passes node.DiskStore.LoadBlocks().
func assertCleanBlocksLog(t *testing.T, dataDir string) int {
	t.Helper()
	logPath := filepath.Join(dataDir, "blocks.log")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatalf("read %s: %v", logPath, err)
	}
	r := bytes.NewReader(raw)
	count := 0
	var hdr [4]byte
	for {
		nRead, err := io.ReadFull(r, hdr[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("%s has incomplete trailing header (%d bytes) after %d record(s): %v", logPath, nRead, count, err)
		}
		frameLen := binary.BigEndian.Uint32(hdr[:])
		if frameLen == 0 || frameLen > node.MaxPersistedBlockRecordBytes {
			t.Fatalf("%s invalid frame size %d at record %d", logPath, frameLen, count+1)
		}
		buf := make([]byte, frameLen)
		if _, err := io.ReadFull(r, buf); err != nil {
			t.Fatalf("%s truncated frame body at record %d (declared=%d): %v", logPath, count+1, frameLen, err)
		}
		br := bytes.NewReader(buf)
		var wb p2p.WireBlock
		if err := gob.NewDecoder(br).Decode(&wb); err != nil {
			t.Fatalf("%s gob decode failed at record %d: %v", logPath, count+1, err)
		}
		if br.Len() != 0 {
			t.Fatalf("%s record %d has %d trailing bytes", logPath, count+1, br.Len())
		}
		count++
	}
	ds, err := node.OpenDiskStore(dataDir)
	if err != nil {
		t.Fatalf("OpenDiskStore(%s): %v", dataDir, err)
	}
	blocks, err := ds.LoadBlocks()
	if err != nil {
		t.Fatalf("LoadBlocks(%s) failed: %v", dataDir, err)
	}
	if len(blocks) != count {
		t.Fatalf("LoadBlocks(%s) count=%d != parsed=%d", dataDir, len(blocks), count)
	}
	for i, blk := range blocks {
		if blk.Header.Height != uint64(i+1) {
			t.Fatalf("%s record %d height=%d want %d", logPath, i, blk.Header.Height, i+1)
		}
	}
	return count
}

func sigtermProcAndVerifyCleanExit(t *testing.T, np *t5NodeProc) time.Duration {
	t.Helper()
	if np.cmd == nil || np.cmd.Process == nil {
		t.Fatalf("%s is not running", np.name)
	}
	start := time.Now()
	if err := np.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to %s: %v", np.name, err)
	}
	select {
	case <-np.exitDone:
	case <-time.After(10 * time.Second):
		_ = np.cmd.Process.Kill()
		<-np.exitDone
		t.Fatalf("%s did not exit within 10s after SIGTERM\nlog:\n%s", np.name, readFileTail(np.logPath, 4096))
	}
	elapsed := time.Since(start)
	exitErr := np.exitErr
	np.exitDone = nil
	np.cmd = nil
	if np.logFile != nil {
		_ = np.logFile.Close()
		np.logFile = nil
	}
	if exitErr != nil {
		t.Fatalf("%s exited non-zero on SIGTERM after %s: %v\nlog:\n%s",
			np.name, elapsed, exitErr, readFileTail(np.logPath, 4096))
	}
	logTail := readFileTail(np.logPath, 8192)
	if !strings.Contains(logTail, "[NOEGESIS SHUTDOWN] graceful shutdown complete") {
		t.Fatalf("%s missing graceful shutdown completion log:\n%s", np.name, logTail)
	}
	if strings.Contains(logTail, "fatal consensus stop") {
		t.Fatalf("%s recorded unexpected fatal consensus stop during normal SIGTERM:\n%s", np.name, logTail)
	}
	assertCleanBlocksLog(t, np.dataDir)
	return elapsed
}

func readFileTail(path string, maxBytes int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("<read %s err: %v>", path, err)
	}
	if len(raw) > maxBytes {
		raw = raw[len(raw)-maxBytes:]
	}
	return string(raw)
}

// TestT9_SIGTERM_RollingRestart20x sends real SIGTERM to one validator at a
// time across a 4-process BFT cluster, immediately restarts it on the exact
// same data directory, and repeats 20 times:
//   - every SIGTERM exits with code 0;
//   - every blocks.log remains intact with zero torn tail;
//   - the other 3 validators continue producing blocks;
//   - all 4 validators end at identical hashes and state roots with zero
//     double-sign evidence.
func TestT9_SIGTERM_RollingRestart20x(t *testing.T) {
	binPath := t5BuildNodeBinary(t)
	c := newT5Cluster(t, binPath, "t9-sigterm-rolling20", 300*time.Millisecond)
	c.StartAllValidators()
	c.waitForMinHeightAndPeers(c.vals, 2, 3, 30*time.Second)

	var maxStop time.Duration
	for iter := 0; iter < 20; iter++ {
		victimIdx := iter % len(c.vals)
		victim := c.vals[victimIdx]
		others := make([]*t5NodeProc, 0, len(c.vals)-1)
		var minOtherH uint64
		for i, v := range c.vals {
			if i == victimIdx {
				continue
			}
			others = append(others, v)
			st, err := c.fetchStatus(v.URL())
			if err != nil {
				t.Fatalf("iter %d: fetch status %s: %v", iter, v.name, err)
			}
			if minOtherH == 0 || st.Height < minOtherH {
				minOtherH = st.Height
			}
		}

		stopDur := sigtermProcAndVerifyCleanExit(t, victim)
		if stopDur > maxStop {
			maxStop = stopDur
		}

		// Immediately restart victim on the exact same data directory and confirm
		// the other 3 validators keep advancing and victim catches up cleanly.
		c.startProc(victim)
		targetH := minOtherH + 1
		c.waitForMinHeightAndPeers(others, targetH, 2, 25*time.Second)
		c.waitForMinHeightAndPeers([]*t5NodeProc{victim}, targetH, 3, 25*time.Second)
	}

	minH := c.assertFullClusterHealthyAndIdentical(c.vals, 1)
	c.assertNoDoubleSignEvidence(c.vals)
	// StopAll uses SIGKILL and can tear the next frame between the length
	// and body writes. Inspect the log after a verified graceful exit.
	for _, v := range c.vals {
		sigtermProcAndVerifyCleanExit(t, v)
	}
	c.assertPersistedBlocksZeroEvidence(c.vals)
	t.Logf("T9 rolling SIGTERM 20x PASS: maxStop=%s finalMinHeight=%d (all 4 identical, 0 torn logs, 0 double-sign)", maxStop, minH)
}

// TestT9_SIGTERM_SimultaneousAllFourRestart sends real SIGTERM to all 4
// validators simultaneously, asserts all 4 exit with code 0 and clean
// blocks.log files, restarts all 4 in the same directories, verifies they
// continue producing blocks, and asserts all previously finalized heights
// remain bit-identical across all 4 nodes.
func TestT9_SIGTERM_SimultaneousAllFourRestart(t *testing.T) {
	binPath := t5BuildNodeBinary(t)
	c := newT5Cluster(t, binPath, "t9-sigterm-all4", 300*time.Millisecond)
	c.StartAllValidators()
	c.waitForMinHeightAndPeers(c.vals, 4, 3, 30*time.Second)

	recorded := make(map[uint64]t5BlockCommitment)
	maxBefore := recordPreKillCommitments(c, recorded)
	if maxBefore < 4 {
		t.Fatalf("expected maxBefore >= 4, got %d", maxBefore)
	}

	// Send SIGTERM to all 4 validators back-to-back without waiting between signals.
	start := time.Now()
	for _, v := range c.vals {
		if err := v.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("send SIGTERM to %s: %v", v.name, err)
		}
	}
	for _, v := range c.vals {
		select {
		case <-v.exitDone:
		case <-time.After(10 * time.Second):
			_ = v.cmd.Process.Kill()
			<-v.exitDone
			t.Fatalf("%s did not exit within 10s after simultaneous SIGTERM\nlog:\n%s", v.name, readFileTail(v.logPath, 4096))
		}
		exitErr := v.exitErr
		v.exitDone = nil
		v.cmd = nil
		if v.logFile != nil {
			_ = v.logFile.Close()
			v.logFile = nil
		}
		if exitErr != nil {
			t.Fatalf("%s exited non-zero on simultaneous SIGTERM: %v\nlog:\n%s",
				v.name, exitErr, readFileTail(v.logPath, 4096))
		}
		logTail := readFileTail(v.logPath, 8192)
		if !strings.Contains(logTail, "[NOEGESIS SHUTDOWN] graceful shutdown complete") {
			t.Fatalf("%s missing graceful shutdown completion log:\n%s", v.name, logTail)
		}
		if strings.Contains(logTail, "fatal consensus stop") {
			t.Fatalf("%s recorded unexpected fatal consensus stop:\n%s", v.name, logTail)
		}
		assertCleanBlocksLog(t, v.dataDir)
	}
	allStopDur := time.Since(start)

	// Restart all 4 validators on the exact same data dirs and verify progress + immutability.
	c.StartAllValidators()
	targetH := maxBefore + 3
	c.waitForMinHeightAndPeers(c.vals, targetH, 3, 35*time.Second)

	if err := verifyRecordedCommitmentsUnchanged(c.httpClient, c.ValidatorURLs(), recorded); err != nil {
		t.Fatalf("post-restart immutability check failed: %v%s", err, c.dumpLogsOnFailure())
	}
	finalMinH := c.assertFullClusterHealthyAndIdentical(c.vals, targetH)
	c.assertNoDoubleSignEvidence(c.vals)
	// StopAll uses SIGKILL and can tear the next frame between the length
	// and body writes. Inspect the log after a verified graceful exit.
	for _, v := range c.vals {
		sigtermProcAndVerifyCleanExit(t, v)
	}
	c.assertPersistedBlocksZeroEvidence(c.vals)
	t.Logf("T9 simultaneous all-4 SIGTERM PASS: allStop=%s before=%d finalMinHeight=%d (all %d recorded blocks unchanged)",
		allStopDur, maxBefore, finalMinH, len(recorded))
}
