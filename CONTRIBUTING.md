# Contributing to Noegesis

Before opening a pull request, read [`AGENTS.md`](AGENTS.md) (authoritative process,
consensus invariants, honesty rules, and terminology rules) and
[`docs/ARCHITECTURE-DIRECTION.md`](docs/ARCHITECTURE-DIRECTION.md) (Phase A/B/C/D
priorities and §5 implementation status table).

## Local CI Verification (Matches `.github/workflows/ci.yml`)

Noegesis uses **Go 1.27+** with **zero external Go dependencies** (no `go.sum`). Run the
exact CI checks locally before pushing:

```bash
# 1. Verify zero external Go dependencies
test ! -f go.sum
[ "$(go list -m all | wc -l | tr -d ' ')" = "1" ]

# 2. Static analysis & status-table value gate (AGENTS.md §4)
go vet ./...
go test -v -count=1 -run TestStatusTableAllowedValues ./ledger/

# 3. Consensus invariant AST gate & full race test suite
go test -v -count=1 -run TestA4 ./ledger/
go test -race -count=1 ./...

# 4. Cross-language WeightRootV2 golden vectors & worker tests
python3 sdk/python/test_weight_root_v2.py
node --test worker/synapse_test.mjs

# 5. Cross-architecture builds
GOOS=linux GOARCH=amd64 go build ./...
GOOS=linux GOARCH=arm64 go build ./...
GOOS=linux GOARCH=riscv64 go build ./...
GOOS=windows GOARCH=amd64 go build ./...
```

## Pull Request Rules

See [`AGENTS.md`](AGENTS.md) §3 and fill out
[`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) completely:

1. **One PR, one concern.**
2. **Spec first:** update `spec/SPEC-00x` before changing transaction types, wire
   protocol, exam rules, or reward math. Retroactive spec approval is prohibited by
   default.
3. **Adversarial tests:** any change touching `ledger/`, `protocol/`, `evalvm/`, or
   `p2p/bft_*` MUST include at least one attacker-perspective test.
4. **Status table:** update only the **evidence column** in
   `docs/ARCHITECTURE-DIRECTION.md §5`; status promotions require architect acceptance
   and must use only the 4 canonical labels (`implemented+tested`/`已实现+有测试`,
   `partial`/`部分`, `stub`/`桩`, `design-only`/`仅设计`).
5. **Terminology:** use standard protocol terms in code and specs; consult
   [`docs/GLOSSARY.md`](docs/GLOSSARY.md) before touching any narrative brand term.

## Recommended `main` Branch Protection

To enforce "Keep the build green" automatically on GitHub, repository admins should
enable branch protection on `main` requiring the three CI status checks:

- `linux/amd64`
- `linux/arm64`
- `darwin/arm64`

Example CLI setup (admin token required):

```bash
gh api -X PUT repos/noegesis/noegesis/branches/main/protection \
  -H "Accept: application/vnd.github+json" \
  -f required_status_checks.strict=true \
  -f 'required_status_checks.contexts[]=linux/amd64' \
  -f 'required_status_checks.contexts[]=linux/arm64' \
  -f 'required_status_checks.contexts[]=darwin/arm64' \
  -F enforce_admins=false \
  -F required_pull_request_reviews=null \
  -F restrictions=null
```
