# Changelog

All notable releases of Noegesis are documented in this file. Release tags `v*`
triggered via `.github/workflows/release.yml` MUST have a matching `## [vX.Y.Z]`
section declaring the exact `protocol_version` from `p2p/wire.go`.

## [Unreleased] (target `v0.9.1`, `protocol_version = 8`)

- **Consensus & BFT**:
  - Atomic clone-and-swap `ApplyBlock`, non-BFT proposer enforcement, Wire `v8`
    Tendermint Algorithm 1 with POL, CometBFT PBTS timeliness window, CometBFT
    weighted round-robin `ProposerPriority` (Euclidean centering, `H+2` delay),
    full-block WAL persistence (`lockedValue`/`validValue`/`validPOL`),
    CometBFT `PeerState` vote gossip + pre-verify dedup, CometBFT evidence pool
    admission/dedup/caps, and Bitcoin-style `wtxid` mempool rejection cache.
  - Consensus Invariant #8 (zero custodial HTTP signing, strict CSRF/CORS/JSON
    middleware), `go/types` transitive-closure AST invariant gate.
- **Cryptography & Verification**:
  - RFC 6962-style Merkle leaf/node domain separation + odd-node promotion,
    BIP-350 Bech32m checksummed addresses (`noe1...`), offline
    `noegesis-verify-proof` CLI, and WeightRootV2 / `.noe` v2 cross-language
    parity (Go, Python, JS).
- **Release Engineering**:
  - Reproducible pinned-toolchain (`go 1.27.2`, `-trimpath -buildvcs=false
    -ldflags="-s -w -buildid=..."`) tag-only GitHub Release workflow with
    `make ci` gate, SHA-pinned Actions, and `gh attestation verify` provenance.

## [v0.9.0] — 2026-12-08 (`protocol_version = 7`, **ARCHIVED / UNSUPPORTED**)

> [!WARNING]
> **`v0.9.0` is archived and UNSUPPORTED (see [SECURITY.md](SECURITY.md)).**
> It predates all Phase A security fixes on `main` and has **no GitHub Build
> Provenance attestation** (built manually from `6d13e8274fa5` before
> `.github/workflows/release.yml` existed).

- Initial Phase 0 prototype binaries (`noegesis-node`, `noegesis-wallet`,
  `noegesis-import`, `noegesis-eval`) built manually with `go1.27.2`,
  `CGO_ENABLED=0`, `-trimpath`, `-ldflags="-s -w"` prior to tagging `v0.9.0`
  (embedding module pseudo-version `v0.8.2-0.20261208103024-6d13e8274fa5`).
