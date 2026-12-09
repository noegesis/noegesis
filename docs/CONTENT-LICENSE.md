# On-Chain Weight & Content License Policy (`SPEC-005` / `SPEC-006`)

> **Disclaimer**: This document is a protocol engineering policy and design proposal—**not legal advice**. Before any public mainnet genesis (`noegesis-mainnet-1`), the project maintainer should have this policy reviewed by qualified legal counsel.

## 1. Why On-Chain Submission Requires Redistribution Rights

In Noegesis, submitting model weights (`TxReveal` inline in `v0.9`, or chunked P2P/DAS reveal under Phase C `SPEC-006`) or exam documents (`TxExamData` under Phase B `SPEC-004`) causes **permanent, irreversible worldwide replication** across independent full nodes and archive peers. Once finalized into a block, weights and committed content **cannot be retracted or deleted** from historical chain state.

Accordingly, `SPEC-005 §1.1` requires that any submitted model's license **permits unrestricted public redistribution of the weights** (and derivative re-quantization into `.noe` v2 format).

## 2. Permitted Weight License Allowlist (SPDX)

Until superseded by formal legal counsel before mainnet, only weights demonstrably licensed under an OSI-approved permissive or open-redistribution license permitting derivative distribution and redistribution of compiled weights are eligible for on-chain submission:

| SPDX Identifier | Redistribution of `.noe` Weights | Key Conditions for Submitters |
|---|---|---|
| `MIT` | Permitted | Preserve copyright & permission notice (via sidecar / model card). |
| `Apache-2.0` | Permitted | Preserve `LICENSE` and `NOTICE` attribution; explicit patent grant included. |
| `BSD-2-Clause` / `BSD-3-Clause` | Permitted | Preserve copyright & disclaimer notices. |
| `ISC` / `0BSD` / `Unlicense` | Permitted | Minimal or no attribution conditions. |
| `CC0-1.0` | Permitted | Public-domain dedication. |
| `CC-BY-4.0` | Permitted | Preserve author attribution and license reference. |
| `CC-BY-SA-4.0` | Permitted (with share-alike caveat) | Downstream fine-tunes/derivatives may inherit ShareAlike obligations; submitters must flag clearly. |

Weights trained from scratch by the submitter on data they have the right to use may be released under any license in the table above (e.g., `MIT` or `Apache-2.0`).

## 3. Restricted, Non-Commercial, and Unknown Licenses (NOT Permitted On-Chain)

The following categories MUST **NOT** be submitted to public testnets or mainnet:

1. **Custom / Field-of-Use / MAU-Capped / Territory-Restricted Community Licenses**:
   - Examples: **Llama Community License** (`llama3`, `llama3.1`, etc. — imposes 700M MAU caps, "Built with Llama" branding requirements, and field-of-use restrictions incompatible with permissionless chain replication), **Qwen Research / Qwen License** (note: *specific* Qwen checkpoints such as `Qwen2.5-0.5B` / `7B` / `14B` / `32B` are published under `Apache-2.0`, whereas certain other sizes such as `3B` / `72B` use the custom Qwen License — **always verify the exact checkpoint's `README.md` / `LICENSE` file** before compiling), and **Gemma Terms of Use** with prohibited-use schedules.
2. **Non-Commercial or No-Derivatives Licenses**:
   - Examples: `CC-BY-NC-*`, `CC-BY-ND-*`, academic/research-only weights. Because block rewards (`NOE`) and downstream commercial inference by arbitrary node operators cannot be prevented on a permissionless network, non-commercial weights are incompatible with on-chain ratification.
3. **Proprietary or Unverified (`unknown`) Weights**:
   - Any model whose upstream license cannot be positively verified defaults to `unknown` in `sdk/python/hf_to_noe.py` and `sdk/python/export_hf_card.py` (never defaulted to `MIT`). Weights with `unknown` license MUST NOT be submitted to public networks.

**Handling rule**: Restricted or `unknown`-license weights may only be compiled and benchmarked **locally offline** (`noegesis-import` + `noegesis-eval` without broadcasting `TxCommit`/`TxReveal`).

## 4. Submitter Responsibility & Consensus Boundary

- **Submitter sole responsibility**: The account signing `TxCommit` / `TxReveal` (or `TxExamData` in Phase B) is solely responsible for verifying that they hold the legal right to publicly and permanently redistribute the compiled weights or text under a permitted license, and for complying with any upstream attribution requirements (`NOTICE`, model card, etc.).
- **No on-chain legal adjudication**: Consensus packages (`ledger/`, `protocol/`, `evalvm/`, `storage/`) perform deterministic pure-integer math only (`AGENTS.md §2`). Consensus nodes cannot verify copyright ownership or interpret legal clauses on-chain.

---

## 5. Proposal: Declarative `LicenseSPDX` Metadata Field in `TxReveal` (Review Required Before Code)

> **Status**: `design-only` proposal — **no wire-format or consensus code changes have been made**. Implementation is deferred until this proposal is reviewed and approved, and until a scheduled `SPEC-003` / `SPEC-006` wire cutover (Phase B/C).

### 5.1 Design Summary

1. **Placement — `TxReveal`, NOT `TxCommit`**:
   - Placing `LicenseSPDX` in `TxCommit` would leak model provenance before `H_exam` (weakening commit-reveal privacy). Placing it in `TxReveal` binds the submitter's license declaration directly alongside the revealed `ArchHash` and `WeightRootV2` after the exam is sealed.
2. **Wire Encoding & Consensus Validation (Syntax-Only)**:
   - Optional length-prefixed ASCII string `LicenseSPDX` in `TxReveal`: `0 <= len(LicenseSPDX) <= 64`, restricted to printable ASCII characters `[0x21..0x7E]` (matching SPDX expression character subset, no control characters or whitespace injection).
   - Empty string canonicalizes to `"unknown"` in telemetry/provenance DTOs.
   - **Consensus performs ZERO legal judgment**: `ledger/` checks only the byte length and printable-ASCII constraint and includes `LicenseSPDX` in `TxReveal` canonical signing bytes so the submitter's ML-DSA-65 signature cryptographically attests to their declaration.
3. **End-to-End Tooling Pipeline (`hf_to_noe.py` → `noegesis_miner.py` → `export_hf_card.py`)**:
   - `sdk/python/hf_to_noe.py` already writes `<brain>.noe.meta.json` containing `"license"` (auto-detected from safetensors metadata / `README.md` / `config.json`, defaulting to `"unknown"`).
   - Once approved and implemented, `sdk/python/noegesis_miner.py --submit-brain <file.noe>` will automatically read `<file.noe>.meta.json` (or `--license <spdx>`), warn or block if the license is `"unknown"` or outside the §2 allowlist (unless overridden on local `devnet`), embed `LicenseSPDX` in the signed `TxReveal`, and surface it in `GET /api/brain/provenance` and `export_hf_card.py`.
4. **Migration Cost**:
   - Adding a field to `TxReveal` changes canonical transaction serialization and signing bytes, requiring a `SPEC-003` / `SPEC-006` update and `CurrentProtocolVersion` bump. Grouping it with the planned Phase B (`SPEC-004`) / Phase C (`SPEC-006` manifest-only `TxReveal`) protocol transition avoids an unnecessary extra pre-genesis wire break.
