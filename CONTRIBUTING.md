# Contributing to Noegesis

Before opening a pull request, read [`AGENTS.md`](AGENTS.md) (authoritative process,
consensus invariants, honesty rules, and terminology rules) and
[`docs/ARCHITECTURE-DIRECTION.md`](docs/ARCHITECTURE-DIRECTION.md) (Phase A/B/C/D
priorities and §5 implementation status table).

## Local CI Verification (Shares Scripts with `.github/workflows/ci.yml`)

Noegesis requires **Go `1.27.0+`** with **zero external Go dependencies** (no `go.sum`), pinning **`toolchain go1.27.2`** in [`go.mod`](go.mod) (under default `GOTOOLCHAIN=auto`, lower Go versions automatically download `go1.27.2`; offline or `GOTOOLCHAIN=local` environments need Go `1.27.0+` installed locally, and exact `go1.27.2` to match CI/release checksums), plus Python 3.12 and Node.js 22 for cross-language and E2E checks. Both `Makefile` and `.github/workflows/ci.yml` execute the exact same targets and scripts (`scripts/ci/e2e_quickstart.sh` and `scripts/ci/docker_e2e.sh`):

### Go Version & Toolchain Policy (`go.mod`)

We intentionally separate the **`go`** and **`toolchain`** directives in [`go.mod`](go.mod):

- **`go 1.27.0`** declares the **minimum language and standard-library version** required to compile Noegesis (specifically stdlib `crypto/mldsa`, introduced in Go 1.27). Contributors building offline with `GOTOOLCHAIN=local` can use any Go `1.27.x` patch release.
- **`toolchain go1.27.2`** pins the **exact reproducible build toolchain** consumed by `actions/setup-go` (`go-version-file: go.mod`) in `.github/workflows/ci.yml` and `.github/workflows/release.yml`, by default `GOTOOLCHAIN=auto` local builds, and verified at build time inside [`Dockerfile`](Dockerfile) (`FROM golang:1.27.2-alpine@sha256:...` with `ENV GOTOOLCHAIN=local` and a `go env GOVERSION` assertion).
- **`retract [v0.1.0, v0.9.0]`** retracts all archived/EOL pre-hardening tags (`SECURITY.md`); it becomes active on the Go module proxy once `v0.9.1` is tagged and published.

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

## License & Patent-Grant Policy

- **Repository code (`LICENSE`)**: Noegesis source code is currently licensed under the [MIT License](LICENSE) for maximal simplicity and broad ecosystem compatibility.
- **Patent-grant trade-off**: Unlike `Apache-2.0` (or dual `MIT OR Apache-2.0`), the MIT License does not include an express patent-grant clause. Evaluating a move to `Apache-2.0` or dual `MIT OR Apache-2.0` requires explicit maintainer/author approval and legal review (all contributors would need to agree, so any change should be decided before accepting broad external contributions). Until such a decision is recorded in a dedicated PR, all contributions are accepted under `MIT`.
- **On-chain model weights**: Model weights submitted to the network are governed by [`docs/CONTENT-LICENSE.md`](docs/CONTENT-LICENSE.md) (must permit unrestricted public redistribution).
