# Security Policy

## Prototype Disclaimer (`v0.9.x`)

Noegesis is currently an **engineering prototype (`0.9.x`, mainnet not launched)**. There
are no real mainnet funds at risk yet. See [`docs/ARCHITECTURE-DIRECTION.md`](docs/ARCHITECTURE-DIRECTION.md)
§5 for the current status and known gaps of every protocol component.

## Scope

Security reports are especially welcome for:

- **Consensus invariants** (`ledger/`, `protocol/`, `evalvm/`, `crypto/`, `storage/`,
  `p2p/bft_*`): non-determinism, floating-point drift, wall-clock dependence, AST gate
  bypasses, state-root omissions, or consensus-state mutation outside `applyBlock`.
- **Proof-of-Intelligence mechanism**: exam gaming, commit-reveal forgery, scoring
  manipulation, or reward-curve split/inflation attacks.
- **Cryptography & BFT**: ML-DSA-65 verification bugs, Merkle malleability, equivocation
  bypass, WAL double-sign regressions, or Wire v8 DoS.
- **Node HTTP / non-custodial boundary** (`node/`, `cmd/noegesis-node/`): CSRF, DNS
  rebinding, private-key exposure, or wallet file permission bugs.

## Reporting a Vulnerability

**Please do not disclose unpatched vulnerabilities in public GitHub issues.**

1. Use **GitHub Private Vulnerability Reporting** ("Security" → "Advisories" → "Report a
   vulnerability") on `https://github.com/noegesis/noegesis/security/advisories/new`.
2. If Private Vulnerability Reporting is unavailable, open a minimal contact issue tagged
   `security` without exploit details so maintainers can arrange a private channel.

Please include:
- Target commit SHA and affected package/file paths;
- A minimal reproducible PoC (preferably a standalone `go test` or script);
- Impact assessment (which consensus invariant or security property is broken).

We aim to acknowledge reports within 72 hours and publish fixes with regression
adversarial tests once verified.
