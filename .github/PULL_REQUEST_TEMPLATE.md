## Summary

<!-- One PR, one concern (AGENTS.md §3). Describe what the code does, not what it aspires to do. -->

## Consensus Invariants & Scope

- [ ] Does this PR touch `ledger/`, `protocol/`, `evalvm/`, `crypto/`, `storage/`, or `p2p/bft_*`?
  - If **yes**, list exact invariant-relevant files changed and confirm zero new I/O, wall clock, floats, map-order dependence, or unverified state mutation:
    - Files:
    - Paper / SPEC section cited (required for BFT / protocol changes):
- [ ] Does this PR add a tx type, change wire protocol, or change exam/reward rules?
  - If **yes**, link the updated `spec/SPEC-00x` section (spec-first; no retroactive approval):

## Status Table (`docs/ARCHITECTURE-DIRECTION.md §5`)

- Row(s) affected:
- Evidence column updated (status column label left unchanged for architect acceptance): [ ] Yes / [ ] N/A

## Adversarial Tests

- Attacker-perspective test(s) added/updated (required for `ledger/`, `protocol/`, `evalvm/`, `p2p/bft_*`):
  - Test name(s):

## Verification Checklist (`AGENTS.md §3` & `CONTRIBUTING.md`)

- [ ] `go vet ./...` passed
- [ ] `go test -race -count=1 ./...` passed
- [ ] `go test -v -count=1 -run "TestA4|TestStatusTableAllowedValues" ./ledger/` passed
- [ ] Zero external Go dependencies (`test ! -f go.sum`)
- [ ] No frozen directories modified (`site/`, `worker/`) unless explicit bug fix
