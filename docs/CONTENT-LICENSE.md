# On-Chain Weight & Content License Policy (`SPEC-005` / `SPEC-006`)

> **Disclaimer**: This document is a protocol engineering policy and design proposal—**not legal advice**. Before any public mainnet genesis (`noegesis-mainnet-1`), the project maintainer should have this policy reviewed by qualified legal counsel.

## 1. Why On-Chain Submission Requires Redistribution Rights

In Noegesis, submitting model weights (`TxReveal` inline in `v0.9`, or chunked P2P/DAS reveal under Phase C `SPEC-006`) or exam documents (`TxExamData` under Phase B `SPEC-004`) causes **permanent, irreversible worldwide replication** across independent full nodes and archive peers. Once finalized into a block, weights and committed content **cannot be retracted or deleted** from historical chain state.

Accordingly, `SPEC-005 §1.1` requires that any submitted model's license **permits unrestricted public redistribution of the weights** (and derivative re-quantization into `.noe` v2 format).

## 2. Permitted On-Chain Content & Weight License Allowlists (SPDX)

### 2.1 Permitted Weight License Allowlist (`TxReveal`)

Until superseded by formal legal counsel before mainnet, only weights demonstrably licensed under an OSI-approved or Creative Commons open license permitting derivative distribution and redistribution of compiled weights are eligible for on-chain submission:

| SPDX Identifier | Redistribution of `.noe` Weights | Key Conditions for Submitters |
|---|---|---|
| `MIT` | Permitted | Preserve copyright & permission notice (via sidecar / model card). |
| `Apache-2.0` | Permitted | Preserve `LICENSE` and `NOTICE` attribution; explicit patent grant included. |
| `BSD-2-Clause` / `BSD-3-Clause` | Permitted | Preserve copyright & disclaimer notices. |
| `ISC` / `0BSD` / `Unlicense` | Permitted | Minimal or no attribution conditions. |
| `CC0-1.0` | Permitted | Public-domain dedication. |
| `CC-BY-4.0` | Permitted | Preserve author attribution and license reference. |
| `CC-BY-SA-4.0` | Permitted (with share-alike caveat) | Downstream fine-tunes/derivatives may inherit ShareAlike obligations; submitters **MUST** mark ShareAlike (`CC-BY-SA-4.0`) in both `<brain>.noe.meta.json`'s `license` field and the exported Hugging Face model card (`README.md`). |

Weights trained from scratch by the submitter on data they have the right to use may be released under any license in the table above (e.g., `MIT` or `Apache-2.0`).

### 2.2 Permitted Exam Text & Corpus Licenses (`TxExamData`, Phase B `SPEC-004`)

Because Phase B `TxExamData` payloads (`spec/SPEC-004-EXAM-ORACLE.md §3`) are stored inline inside finalized blocks and replicated permanently across archive nodes, exam documents carry the same irreversibility constraint as model weights:

1. **Permitted inline exam text licenses**: Submitters of `TxExamData` payloads SHOULD only include text that is in the **public domain**, released under **`CC0-1.0`** or **`CC-BY-4.0`** (with attribution metadata in `SourceMeta`), or published under a permissive open-source documentation/code license (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `Unlicense`) whose terms permit permanent redistribution.
2. **Restricted / paywalled / all-rights-reserved text**: Paywalled articles, copyrighted books, private logs, personal data (PII), and `CC-BY-NC-*` / `CC-BY-ND-*` works MUST **NOT** be submitted inline in `TxExamData`. Where an upstream source (for example, an arXiv preprint or news feed) carries a non-permissive or ambiguous license, contributors must either omit it, obtain an explicit permissive license, or limit any off-chain reference to non-copyrightable metadata/hashes rather than copying full copyrighted bodies on-chain.
3. **Attribution & metadata**: When submitting `CC-BY-4.0` or permissive-licensed text, contributors SHOULD record the source identifier and SPDX tag in `TxExamData.SourceMeta` (up to 256 bytes, informational only, ignored by consensus per `SPEC-004 §3.1`).
4. **Consensus boundary**: As with model weights (§4), consensus nodes validate only `TxExamData` syntax, byte bounds, `ContentHash`, deduplication, and `DataFee`/`PowTicket` (`SPEC-004 §3.2`) — consensus performs zero legal adjudication on exam text. Legal compliance rests solely with the account signing `TxExamData`.

## 3. Restricted, Non-Commercial, and Unknown Licenses (NOT Permitted On-Chain)

The following categories MUST **NOT** be submitted to public testnets or mainnet:

1. **Custom / Field-of-Use / MAU-Capped / Territory-Restricted Community Licenses**:
   - Examples: **Llama Community License** (`llama3`, `llama3.1`, etc. — imposes 700M MAU caps, "Built with Llama" branding requirements, and field-of-use restrictions incompatible with permissionless chain replication), **Qwen Research / Qwen License** (note: *specific* Qwen checkpoints such as `Qwen2.5-0.5B` / `7B` / `14B` / `32B` are published under `Apache-2.0`, whereas certain other sizes such as `3B` / `72B` use the custom Qwen License — **always verify the exact checkpoint's `README.md` / `LICENSE` file** before compiling), and **Gemma Terms of Use** with prohibited-use schedules.
2. **Non-Commercial or No-Derivatives Licenses**:
   - Examples: `CC-BY-NC-*`, `CC-BY-ND-*`, academic/research-only weights. Because block rewards (`NOE`) and downstream commercial inference by arbitrary node operators cannot be prevented on a permissionless network, non-commercial weights are incompatible with on-chain ratification.
3. **Proprietary or Unverified (`unknown`) Weights**:
   - Any model whose upstream license cannot be positively verified defaults to `unknown` in `sdk/python/hf_to_noe.py` and `sdk/python/export_hf_card.py` (never defaulted to `MIT`). Weights with `unknown` license MUST NOT be submitted to public networks.

**Handling rule**: Restricted or `unknown`-license weights may only be compiled and benchmarked **locally offline** (`noegesis-import` + `noegesis-eval` without broadcasting `TxCommit`/`TxReveal`).

## 4. Submitter Responsibility, Reproducibility & Consensus Boundary

- **Submitter sole responsibility**: The account signing `TxCommit` / `TxReveal` (or `TxExamData` in Phase B) is solely responsible for verifying that they hold the legal right to publicly and permanently redistribute the compiled weights or text under a permitted license, and for complying with any upstream attribution requirements (`NOTICE`, model card, `SourceMeta`, etc.).
- **No on-chain legal adjudication**: Consensus packages (`ledger/`, `protocol/`, `evalvm/`, `storage/`) perform deterministic pure-integer math only (`AGENTS.md §2`). Consensus nodes cannot verify copyright ownership or interpret legal clauses on-chain.
- **Training-corpus reproducibility for official `.noe` artifacts**: Every future project-published / official `.noe` brain artifact (such as files published under `site/brains/` or release bundles) **MUST** record machine-verifiable training-corpus provenance in its `<brain>.noe.meta.json` sidecar:
  - `training_data_commit`: exact Git commit SHA (or immutable dataset snapshot ID/URL) of the training corpus;
  - `training_data_sha256`: hex SHA-256 digest of the exact raw byte stream fed to the trainer;
  - `training_data_bytes`: exact byte length of that training input.
  *(Historical note: `site/brains/gen1.noe.meta.json` and `gen2.noe.meta.json` from the 2026-12-08 `noegesis-testnet-1` engineering run predate this requirement and explicitly note that their raw byte snapshots were not archived separately.)*

---

## 5. Client-Side Enforcement (Implemented) & Declarative `TxReveal.LicenseSPDX` (Proposal)

> **Status**:
> - **Client-side SDK pre-submit gate**: **Implemented** in `sdk/python/noegesis_miner.py`, `sdk/python/train_ssm_miner.py`, and `sdk/python/rsi_agent.py` (plus sidecar emission in `sdk/python/hf_to_noe.py` and `cmd/noegesis-import`). Requires no wire or consensus changes.
> - **On-chain `TxReveal.LicenseSPDX` field**: `design-only` proposal — **no wire-format or consensus code changes have been made**. Implementation is deferred until this proposal is reviewed and approved, and until a scheduled `SPEC-003` / `SPEC-006` wire cutover (Phase B/C).

### 5.1 Design Summary

1. **Placement — `TxReveal`, NOT `TxCommit`**:
   - Placing `LicenseSPDX` in `TxCommit` would leak model provenance before `H_exam` (weakening commit-reveal privacy). Placing it in `TxReveal` binds the submitter's license declaration directly alongside the revealed `ArchHash` and `WeightRootV2` after the exam is sealed.
2. **Wire Encoding & Consensus Validation (Syntax-Only)**:
   - Optional length-prefixed ASCII string `LicenseSPDX` in `TxReveal`: `0 <= len(LicenseSPDX) <= 64`, restricted to printable ASCII characters `[0x21..0x7E]` (matching SPDX expression character subset, no control characters or whitespace injection).
   - Empty string canonicalizes to `"unknown"` in telemetry/provenance DTOs.
   - **Consensus performs ZERO legal judgment**: `ledger/` checks only the byte length and printable-ASCII constraint and includes `LicenseSPDX` in `TxReveal` canonical signing bytes so the submitter's ML-DSA-65 signature cryptographically attests to their declaration.
3. **End-to-End Tooling Pipeline (`hf_to_noe.py` / `noegesis-import` → `noegesis_miner.py` → `export_hf_card.py`)**:
   - **Active now (client-side)**: `sdk/python/hf_to_noe.py` and `cmd/noegesis-import` write `<brain>.noe.meta.json` containing `"license"` (auto-detected from safetensors metadata / `README.md` / `config.json`, defaulting to `"unknown"`). Before broadcasting `TxCommit`/`TxReveal`, `noegesis_miner.py`, `train_ssm_miner.py`, and `rsi_agent.py` read `<brain>.noe.meta.json` (or `--license <spdx>`): if the license is `"unknown"` or outside the §2.1 allowlist, submission is **refused on `testnet`/`mainnet`** (unless the submitter passes `--i-have-redistribution-rights <spdx>` with an explicit non-`unknown` SPDX identifier), and emits a **warning only on `devnet`**.
   - **Planned (Phase B/C wire cutover)**: Once `TxReveal.LicenseSPDX` is approved and implemented in `SPEC-003` / `SPEC-006`, the miner SDK will also embed the resolved `LicenseSPDX` inside the signed `TxReveal` payload, and nodes will surface it in `GET /api/brain/provenance` and `export_hf_card.py`.
4. **Migration Cost**:
   - Adding a field to `TxReveal` changes canonical transaction serialization and signing bytes, requiring a `SPEC-003` / `SPEC-006` update and `CurrentProtocolVersion` bump. Grouping it with the planned Phase B (`SPEC-004`) / Phase C (`SPEC-006` manifest-only `TxReveal`) protocol transition avoids an unnecessary extra pre-genesis wire break.
