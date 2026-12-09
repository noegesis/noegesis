# Contributing to Noegesis

Before opening a pull request, read [`AGENTS.md`](AGENTS.md) (authoritative process,
consensus invariants, honesty rules, and terminology rules) and
[`docs/ARCHITECTURE-DIRECTION.md`](docs/ARCHITECTURE-DIRECTION.md) (Phase A/B/C/D
priorities and §5 implementation status table).

## Local CI Verification (Shares Scripts with `.github/workflows/ci.yml`)

Noegesis uses **Go 1.27+** with **zero external Go dependencies** (no `go.sum`), plus Python 3.12 and Node.js 22 for cross-language and E2E checks. Both `Makefile` and `.github/workflows/ci.yml` execute the exact same targets and scripts (`scripts/ci/e2e_quickstart.sh` and `scripts/ci/docker_e2e.sh`):

```bash
# List all targets, estimated runtimes, and tool prerequisites (default target):
make

# Build all 7 cmd/* binaries into ./bin/ with release ldflags and -trimpath:
make build

# Core local CI (no Docker required: zero-deps, gofmt, go vet, AST/status/glossary gates, race tests, Python/JS vectors, cross-builds):
make ci

# Closed-loop simulator + README Quick Start end-to-end (runs scripts/ci/e2e_quickstart.sh; also run by release.yml):
make e2e

# Docker scratch image + 3-node PEX & Wire v9 BFT Compose clusters (runs scripts/ci/docker_e2e.sh; requires Docker):
make docker-e2e

# Exact full parity with .github/workflows/ci.yml (linux/amd64):
make ci-full

# Stress-check concurrency-sensitive packages under -race / clean build artifacts:
make stress-race
make clean
```

## Pull Request Rules

See [`AGENTS.md`](AGENTS.md) §3 and fill out
[`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) completely:

1. **One PR, one concern.**
2. **Spec first:** update `spec/SPEC-00x` before changing transaction types, wire
   protocol, exam rules, or reward math. Retroactive spec approval is prohibited by
   default.
3. **Adversarial tests:** any change touching `ledger/`, `protocol/`, `evalvm/`, `crypto/`,
   `storage/`, or `p2p/bft_*` MUST include at least one attacker-perspective test.
4. **Status table:** update only the **evidence column** in
   `docs/ARCHITECTURE-DIRECTION.md §5`; status promotions require architect acceptance
   and must use only the 4 canonical labels (`implemented+tested`/`已实现+有测试`,
   `partial`/`部分`, `stub`/`桩`, `design-only`/`仅设计`).
5. **Terminology:** use standard protocol terms in code and specs; consult
   [`docs/GLOSSARY.md`](docs/GLOSSARY.md) before touching any narrative brand term.

## `main` Branch Protection (Active on GitHub)

Branch protection is enabled on `main` requiring pull requests and the three CI status
checks (`linux/amd64`, `linux/arm64`, `darwin/arm64`), with `allow_force_pushes=false`,
`allow_deletions=false`, and `enforce_admins=false` (allowing single-maintainer admin
self-merge through PRs once CI passes). To inspect or re-apply via admin CLI:

```bash
gh api repos/noegesis/noegesis/branches/main/protection
```
