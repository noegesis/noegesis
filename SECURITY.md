# Security Policy

## Prototype Disclaimer (`v0.9.x`)

Noegesis is currently an **engineering prototype (`0.9.x`, mainnet not launched)**. There
are no real mainnet funds at risk yet. See [`docs/ARCHITECTURE-DIRECTION.md`](docs/ARCHITECTURE-DIRECTION.md)
§5 for the current implementation status and known gaps of every protocol component.

## Supported Versions

Only the current **`main`** branch receives security fixes during Phase A–C development.
The historical **`v0.9.0`** binary release predates Phase A security hardening and is
**no longer supported**.

| Version / Branch | Supported | Security Notes |
| :--- | :---: | :--- |
| **`main`** (build from source, target `v0.9.1`) | **Yes** | Active security fixes, non-custodial HTTP boundary, Bech32m checksummed addresses (`noe1...`), atomic `ApplyBlock`, P2P handshake & rate-limit guards, Wire `v10` Tendermint POL + PBTS + independent `EvidencePool` + `PolicyHash` v2. |
| **`v0.9.0`** (archived release) | **No (EOL)** | **Known P0 vulnerabilities fixed on `main`**: wildcard CORS & custodial HTTP signing endpoints (cross-origin CSRF), non-atomic `ApplyBlock` state mutation, missing P2P handshake/timeout limits, unchecksummed `noe1_<64hex>` addresses, legacy single-phase BFT without WAL. Do **not** run on exposed networks; build from `main` until `v0.9.1` is published. |
| `< v0.9.0` | **No** | Historical prototypes; unsupported. |

## Scope

Security reports are welcome across the entire stack:

- **Consensus invariants** (`ledger/`, `protocol/`, `evalvm/`, `crypto/`, `storage/`,
  `p2p/bft_*`): non-determinism, floating-point drift, wall-clock dependence, AST gate
  bypasses, state-root omissions, or consensus-state mutation outside `applyBlock`.
- **Proof-of-Intelligence mechanism**: exam gaming, commit-reveal forgery, scoring
  manipulation, or reward-curve split/inflation attacks.
- **Cryptography & BFT**: ML-DSA-65 verification bugs, Merkle malleability, equivocation
  bypass, WAL double-sign regressions, or Wire `v10` DoS.
- **Node HTTP / non-custodial boundary** (`node/`, `cmd/noegesis-node/`): CSRF, DNS
  rebinding, slowloris/timeout DoS, private-key exposure, or validator key file permission bugs.
- **Client wallet, offline verifier & Python SDK** (`cmd/noegesis-wallet/`,
  `cmd/noegesis-verify-proof/`, `sdk/python/`): wallet file corruption/race bugs, Bech32m
  checksum bypasses, or offline QC/provenance verification bypasses.
- **Release signing & supply chain** (`.github/workflows/release.yml`, release manifest
  verification in `noegesis-node check-update`, release signer key custody,
  `site/security.html`, and `/.well-known/noegesis-signer.txt`).
- **Website & Edge Worker** (`site/`, `worker/`): XSS, CSP/CORS bypasses, ingest schema
  allowlist bypasses, or spoofing of `/.well-known/noegesis-signer.txt` /
  `/.well-known/security.txt`.

## Handling of Known Public Gaps

Gaps already publicly tracked in [`docs/ARCHITECTURE-DIRECTION.md §5`](docs/ARCHITECTURE-DIRECTION.md)
(such as Phase A/B/C open items marked `部分` / `桩` / `仅设计`) do **not** require private
reporting—public issues or PRs referencing the corresponding status-table row are welcome.

**However, any newly discovered bypass of an existing mitigation, AST gate, verifier check,
or security boundary MUST still be reported privately first.**

## Reporting a Vulnerability

**Please do not disclose unpatched vulnerabilities in public GitHub issues.**

1. **Primary (Private) Channel — GitHub Private Vulnerability Reporting** *(enabled)*:
   Submit a confidential advisory directly at
   `https://github.com/noegesis/noegesis/security/advisories/new`
   ("Security" → "Advisories" → "Report a vulnerability").
2. **Fallback Coordination Channel**:
   If you cannot use GitHub advisories, open a minimal public issue tagged `security`
   containing **no exploit details** and request a private coordination channel.
3. **Machine-Readable Discovery (RFC 9116)**:
   `https://noegesis.com/.well-known/security.txt`
4. **Dedicated Security Email / PGP**:
   `noegesis.com` MX / email routing is not yet provisioned; we intentionally do not list
   an unmonitored email address until a dedicated mailbox and offline PGP key are active.

Please include:
- Target commit SHA (or release tag) and affected package/file paths;
- A minimal reproducible PoC (preferably a standalone `go test`, Python script, or curl command);
- Impact assessment (which consensus invariant or security property is broken).

## Triage Ownership & Response Expectations

- **Human Maintainer Ownership**: The **Noegesis repository administrator / human
  maintainer** (`@noegesis` / repository owner) monitors GitHub Private Vulnerability
  Reporting notifications and owns vulnerability triage, disclosure coordination, and
  release signing keys. AI architecture and coding agents referenced in
  `docs/ARCHITECTURE-DIRECTION.md` assist with analysis and patching only—they do not
  hold independent pager duty or signing keys.
- **Response Target**: During the `v0.9.x` prototype phase, triage is operated on a
  **best-effort basis** with a target initial acknowledgment within **72 hours** (no 24/7
  commercial SLA). Verified fixes are published together with regression adversarial tests.
