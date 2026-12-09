## Summary

<!-- One PR, one concern (AGENTS.md §3). Describe what the code does, not what it aspires to do. -->

- **Related Issue / Review ID**: <!-- e.g. Closes #123 / Round-5 P1 #7 / Novice Review #2 -->

## Consensus Invariants, Compatibility & Scope

- [ ] **Consensus / Crypto / Storage scope**: Does this PR touch `ledger/`, `protocol/`, `evalvm/`, `crypto/`, `storage/`, or `p2p/bft_*`?
  - If **yes**, list exact invariant-relevant files changed and confirm zero new I/O, wall clock, floats, map-order dependence, or unverified state mutation:
    - Files:
    - Paper / SPEC section cited (required for BFT / protocol changes):
- [ ] **Consensus Rule Changes & Compatibility**: Does this PR change block/transaction validity rules, state root, Merkle proof rules, exam/reward rules, or wire protocol?
  - If **yes**, complete ALL three items (spec-first; no retroactive approval):
    - Updated `spec/SPEC-00x` section link:
    - `CurrentProtocolVersion` bumped? `[ ] Yes (vX -> vY)` / `[ ] No (justify why):`
    - Genesis or testnet reset required? `[ ] Yes` / `[ ] No`
- [ ] **Invariant #8 (HTTP — `node/`)**: If touching `node/` HTTP handlers/middleware, confirms zero custodial signing, zero private keys/seeds accepted over HTTP, no wildcard CORS on state-changing `POST`, and strict `application/json` `Content-Type` enforcement.
- [ ] **Cross-Language Parity**: If touching `WeightRoot`, `Merkle`, or `.noe` codec, confirms Go, `sdk/python/`, and `site/vm.js` are updated in lockstep and cross-language golden vectors pass.
- [ ] **CHANGELOG `[Unreleased]` updated**: If touching consensus, wire protocol, HTTP API, or CLI (`ledger/`, `protocol/`, `evalvm/`, `crypto/`, `storage/`, `p2p/`, `node/`, `cmd/` non-test Go files), confirms `CHANGELOG.md` `## [Unreleased]` is updated (enforced on PRs by `scripts/ci/check_changelog.sh`).

## Breaking Changes & Migration Notes

<!-- Describe any CLI flag, HTTP API, wire format, genesis, or testnet migration impact, or write "None". -->

- None

## Status Table (`docs/ARCHITECTURE-DIRECTION.md §5`)

- Row(s) affected:
- Evidence column updated (status column label left unchanged for architect acceptance; `AGENTS.md` and architect-owned sections untouched): `[ ] Yes` / `[ ] N/A`

## Adversarial Tests

- Attacker-perspective test(s) added/updated (required for `ledger/`, `protocol/`, `evalvm/`, `crypto/`, `storage/`, or `p2p/bft_*`):
  - Test name(s):

## Frozen Scope & Honesty Rules (`AGENTS.md §1 & §4`)

- [ ] **No frozen scope violated** — the following areas are **frozen** (no new features): `site/`, `worker/`, Synapse Pulse SSE (`node/synapse.go`), terminology/branding renames, marketing copy, P2MR ledger extensions, and release-manifest tooling.
  - *Narrow exception*: bug fixes and security/honesty/compliance fixes (e.g. XSS hardening, `/.well-known/security.txt`, or fixing stale/misleading `site/` copy and address formats such as `fdfb19a` / `c49b493` to match the real node UI) are permitted ONLY when no new feature is added and the specific defect is cited in **Summary**.
- [ ] **Honesty discipline (`AGENTS.md §4`)**: No absolute/unproven claims (`"100%"`, `"physically impossible"`, `"uncheatable"`, `"windfall eliminated"`) and no stubs described as implemented.

## Verification Checklist (aligned with `.github/workflows/ci.yml` / `make ci`)

Run `make ci` locally (or every command below):

- [ ] `test -z "$(gofmt -l .)"` (zero unformatted Go files)
- [ ] `test ! -f go.sum` and `go list -m all` has 1 module (zero external Go dependencies)
- [ ] `go vet ./...`
- [ ] `go test -v -count=1 -run "TestA4|TestStatusTableAllowedValues|TestGlossaryAndTerminologyDiscipline" ./ledger/`
- [ ] `go test -race -count=1 ./...`
- [ ] `python3 sdk/python/test_weight_root_v2.py`
- [ ] `node --test worker/synapse_test.mjs`
- [ ] Cross-architecture builds (`GOOS=linux GOARCH={amd64,arm64,riscv64}` & `GOOS=windows GOARCH=amd64 go build ./...`)

## AI Tooling Disclosure (Optional)

<!-- Optional: list any coding agents/models used and how outputs were independently verified. -->
