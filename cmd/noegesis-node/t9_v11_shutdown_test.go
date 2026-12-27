//go:build !windows

package main

import (
	"syscall"
	"testing"
	"time"
)

// Exercise the operator signal handler, not just the in-process Close method.
func TestT9_WireV11GracefulShutdown(t *testing.T) {
	requireExtendedFaultTests(t)
	c := newFaultNetV11(t, buildFaultNodeV11(t))
	c.start(c.vals...)
	c.check("before SIGTERM", c.vals, 3, 3)
	p := c.vals[0]
	h := int(c.status(p).Height)
	want := c.replay(p, h, nil)
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.exitDone:
		if p.exitErr != nil {
			t.Fatalf("SIGTERM: %v%s", p.exitErr, c.dumpLogsOnFailure())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("node did not exit after SIGTERM")
	}
	if err := p.logFile.Close(); err != nil {
		t.Fatal(err)
	}
	p.cmd, p.exitDone, p.logFile = nil, nil, nil
	if got := c.replay(p, h, nil); got != want {
		t.Fatalf("incomplete history on exit: %v => %v", want, got)
	}
	c.start(p)
	c.check("after clean restart", c.vals, uint64(h)+2, 3)
	if got := c.replay(p, h, nil); got != want {
		t.Fatalf("tip changed: %v => %v", want, got)
	}
}
