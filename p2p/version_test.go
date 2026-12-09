package p2p

import "testing"

func TestFormatClientVersionAndShortCommit(t *testing.T) {
	if got := FormatClientVersion("0.9.1-dev", "1234567890abcdef1234"); got != "noegesis-node/0.9.1-dev+1234567890ab" {
		t.Fatalf("unexpected dev version with commit: %q", got)
	}
	if got := FormatClientVersion("v0.9.1", "abcdef012345"); got != "noegesis-node/0.9.1+abcdef012345" {
		t.Fatalf("unexpected tagged version: %q", got)
	}
	if got := FormatClientVersion("0.9.1-dev", "unknown"); got != "noegesis-node/0.9.1-dev" {
		t.Fatalf("unexpected unknown-commit version: %q", got)
	}
	if got := FormatClientVersion("0.9.1-dev", "1234567890abcdef-dirty"); got != "noegesis-node/0.9.1-dev+1234567890ab-dirty" {
		t.Fatalf("unexpected dirty commit version: %q", got)
	}
	if got := FormatClientVersion("", "unknown"); got != "noegesis-node/0.9.1-dev" {
		t.Fatalf("unexpected empty-version fallback: %q", got)
	}
	if CurrentClientVersion == "noegesis-node/0.9.0" {
		t.Fatalf("unstamped source build must not impersonate released v0.9.0: got %q", CurrentClientVersion)
	}
}
