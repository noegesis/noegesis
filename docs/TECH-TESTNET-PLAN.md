# Technical testnet plan

**Status — not open.** The technical testnet is a rehearsal for invited operators.
Its tokens have no value and balances can be reset at any time. There are no rewards.
The [opening requirements](#5-opening-requirements) still apply after the software is merged.

On 2026-12-13 the project owner decided to run this network before the Phase D public testnet.
[SPEC-003](../spec/SPEC-003-P2MR-AND-NETWORK.md) and [SPEC-005](../spec/SPEC-005-TOKENOMICS.md)
take precedence over this plan.

## 1. Scope and participation

| | Technical testnet | Phase D public testnet |
| --- | --- | --- |
| Purpose | Test connectivity, block production, committee changes, restarts, synchronization and upgrades across real networks. | Test real exams, scoring and economic incentives on the Edge tier. |
| Participants | Invited independent operators | Anyone |
| Prerequisites | Wire v11 cutover. Phase B is not required to start. | Phase B, [chunked model distribution](BRAIN-DISTRIBUTION-PLAN.md) and the E5-a epoch 0 baseline tournament recorded in genesis. |
| Tokens | No value. Balances may be reset at any time. | Governed by [Architecture Direction §4](ARCHITECTURE-DIRECTION.md). |

Invitations determine the initial committee and the seed addresses we distribute.
Nodes have no allowlist. Anyone with the genesis file and addresses can connect,
so operators must expect unknown peers.

- Never promise or imply points, airdrops, snapshot eligibility, mainnet conversion or any other reward.
- Do not use this rehearsal as evidence of exam fairness, model improvement or economic viability.
  Block proposers can still influence exams until Phase B.
- Time on this network does not count toward the 12 epochs required by mainnet gate 6.

## 2. Why Wire v11 is required

In v10 each operator's local `-dynamic-bft` flag determined whether on-chain stake
changed the committee. Genesis did not record that choice. Nodes with different
settings could derive different committees after a stake transaction.
Wire v11 specifies one rule in SPEC-003 §3.8.2 and provides for the expiry of
bootstrap voting power under SPEC-005 §5.2. It starts from fresh genesis and
does not replay v10 history. A rehearsal on v10 would have to start over.

## 3. Preparation and acceptance

Review and accept each item in a separate PR. Specify T1 before implementing T2.
T3–T6, T8 and T9 may proceed in parallel with Wire v11 provided they preserve
v10 validity rules, encodings, state roots and golden vectors.

| Item | Depends on | Acceptance criteria |
| --- | --- | --- |
| T1 · Network specification | Wire v11 item 07 | Add the technical `network_id` to the SPEC-003 network table and its parameters to the SPEC-005 policy table. Include the PolicyHash v3 golden vector. See §4. |
| T2 · Network implementation | T1 and Wire v11 item 22 | Implement T1. Preserve the policies and golden vectors for existing networks. Nodes on different networks must reject one another. Independent operators must derive the same genesis hash. |
| T3 · Node status | None | Expose the current round, the state root at the latest committed height and each validator's last signing height through `/api/status`. Keep this read-only and outside consensus. Report missing or disabled fields accurately, without fabricated values. |
| T4 · Node comparison | T3 | Given multiple node addresses, compare block hashes and state roots at a common height. Return distinct nonzero exit codes for disagreement, a stalled chain and an unreachable node. A deliberately altered state root on one node must trigger an error. |
| T5 · Multi-process faults | None | Run four validators in separate processes with separate data directories. Kill and restart each in turn. With one down, blocks must continue. With two down, the chain must halt without forking and resume on recovery. Heal a 2–2 partition, introduce network delay and add a late joiner. All nodes must agree on the state root after each case. |
| T6 · Operator runbook | None | Cover key generation, backup and migration, upgrades, resets, log collection and at least one way to start at boot. Never run the same key on two machines at once. Always move the signing state file with the key. A person who did not write the code must follow the instructions and record any issues. |
| T7 · Rehearsal on project machines | T2–T6, T8, T9 and Wire v11 item 22 | Run continuously for 72 hours on at least four machines across at least two distinct networks. Complete a committee change, a planned upgrade and rolling restarts without a fork. |
| T8 · Slow peers | None | Close the connection immediately on a write failure and write no further frames. A stalled peer must not block the read loop or broadcasts. A peer that stops reading after the handshake must not delay proposals, votes or blocks to others. Removing each fix must make its regression test fail. |
| T9 · Data integrity and shutdown | None | Enforce one process per data directory with OS file locks on Linux, macOS and Windows. Allow immediate restart after a forced kill. On `SIGTERM`, stop consensus, flush data and exit with code 0. If only the final `blocks.log` record is incomplete, back up the log, trim the partial record and recover from peers. Refuse startup on any other corruption. If all four validators lose the end of their final record, restart must preserve finalized block hashes without double-signing. |

### Progress through [d109724](https://github.com/noegesis/noegesis/commit/d1097241cf21e942cdb1d9ac338f0b3241d5d86e)

The Wire v11 cutover merged in [#194](https://github.com/noegesis/noegesis/pull/194).
The following records distinguish merged software and local tests from operator acceptance.

| Item | Evidence and remaining work |
| --- | --- |
| T1 | [#137] specified the network and policy in SPEC-003 §§3.1, 3.5, 3.8.1 and 5.3 and the SPEC-005 §3 technical testnet profile. |
| T2 | [#185] specified the no-exam certificate. [#195] implemented Wire v11 admission and settlement with a certificate when exam material is insufficient. |
| T3 | Read-only status accepted in [#102]. |
| T4 | Cross-node comparison accepted in [#105]. |
| T5 | The original suite was accepted in [#107]. [#163] added direct observation of signed votes. [#199] exercises Wire v11 faults with an independent encrypted session to each validator. |
| T6 | The [runbook](OPERATOR-RUNBOOK.md) and templates were accepted in [#103] and [#106]. [#196] and [#201] updated Wire v11 instructions. **Pending** — a person who did not write the code must complete and document the walkthrough. |
| T7 | [#221] fixed Edge tier handling during admission. **Pending** — local trials do not establish a 72-hour run across four machines and two networks. |
| T8 | [#100] covered slow peers. [#148] covered sync under load and [#220] covered reads during vote processing. Verify real slow links across public networks in T7. |
| T9 | Data directory locking [#111], partial log recovery [#118] and graceful shutdown [#119] were accepted. [#200] added Wire v11 process tests. Verify actual systemd, launchd and Docker stops in T7. |

[#197] added HTTP admission limits and recent receipt indexing. Check for remaining
HTTP issues before opening. No merge alone satisfies §5.

## 4. Technical network parameters

The existing `noegesis-testnet-1` uses an interim Desktop policy. Desktop must
remain closed to external users until Phase C is complete. Its 10-block epochs
and combined phase minimum of 9 seconds are unsuitable for operation across regions.

T1 requires an Edge-only profile. The specification PR must justify the phase
minimums, unbonding period, signing window and bootstrap expiry parameters within
all existing bounds. Include measurements showing that a minimum-spec validator
can re-verify the full exam within one epoch. The merged specifications govern.

### T1 profile adopted on 2026-12-18

| Parameter | Value |
| --- | --- |
| Network | Wire v11 only, `network_id = noegesis-techtest-1`, genesis `network = "testnet"`, zero premine |
| Policy | `TechTestnetEdgePolicy()`, Edge only |
| Epoch | 360 blocks in four phases of 144 / 72 / 72 / 72 blocks. Minimum durations are 720 / 360 / 360 / 360 seconds. A 10-second target interval gives about one hour per epoch. |
| Exam | 1,536 B full exam, 192 B canary, significance threshold of 64 B × 16 batches |
| Bootstrap voting power | `K_sunset = 24`, `S_handover = 1,000 NOE`, `N_min = 4`, `D = 12`, `W = 180`, minimum signed share 50%. At the target interval, expiry can finish in about 35 hours, within two days. |
| Unbonding period and maximum evidence age | One epoch each |
| PolicyHash v3 | `662359961253eea214f30c53cacd078efaf96d186cbf81071a2998cd2d294e64` |

Phase A2 stores the exam in a block as 32-bit tokens. The mainnet Edge exam
(128 KiB plus its canary) exceeds the 256 KiB limit after encoding.

**Measured on a developer machine.** On a heavily loaded M5 Max, the slowest
Edge case tested on one thread took 878 ms for the full exam and 162 ms for the
canary. Assuming a 2 vCPU, 4 GiB validator takes ten times as long gives an
estimate of about 340 candidates per nominal epoch. The slowdown is an assumption.
T2 must account for re-verification in BFT timeouts. T7 must measure the cost on
actual minimum-spec hardware and record how long phase-boundary blocks take to apply.

## 5. Opening requirements

All seven conditions must hold before the technical testnet opens.

1. All Wire v11 items 01–22 have passed acceptance and no P0 issue remains open.
2. T1–T9 have all passed acceptance and all remaining node HTTP hardening issues are closed.
3. At least **four independent operators** start with equal voting power. Each party controls
   less than one third in total. Count all validators under the same operator or the same
   cloud account as one party.
4. Different operators maintain at least two seed nodes with resolvable, reachable addresses.
5. Publish genesis following [the genesis procedure](PUBLIC-TESTNET.md) and announce the
   network at least seven days in advance. State in the first paragraph that tokens have
   no value and data will be reset.
6. Release artifacts are signed. Each operator has independently verified the binaries and genesis file.
7. The project owner has explicitly authorized opening the network.

<a name="6-运行目标与停止条件"></a>

## 6. Operating goals and stop conditions

Run continuously for **at least 14 days**. During that period meet all five goals.

- All honest nodes agree on block hashes and state roots at common heights.
- At least one new validator joins and at least one validator leaves. Bootstrap voting power expires according to the rules.
- Every validator restarts at least once. At least one new node syncs from genesis to the tip.
- Operators complete a planned upgrade.
- Every halt has a documented cause, logs and a conclusion.

**Stop immediately and preserve all data** if any of the following occurs.

- Two different blocks commit at the same height.
- State roots disagree at the same height.
- Issuance differs from the rules.
- An honest validator is wrongly slashed.
- Every candidate with remaining voting power has been proven to have double-signed.
  In this case SPEC-003 §3.8.2 rule 4 rejects the block containing the evidence.
  The evidence cannot be included and the old committee can continue producing blocks.

Identify the root cause and add a regression test before restarting with fresh genesis.
Do not patch the existing chain. Publish a postmortem covering each goal and all known issues.

[#100]: https://github.com/noegesis/noegesis/pull/100
[#102]: https://github.com/noegesis/noegesis/pull/102
[#103]: https://github.com/noegesis/noegesis/pull/103
[#105]: https://github.com/noegesis/noegesis/pull/105
[#106]: https://github.com/noegesis/noegesis/pull/106
[#107]: https://github.com/noegesis/noegesis/pull/107
[#111]: https://github.com/noegesis/noegesis/pull/111
[#118]: https://github.com/noegesis/noegesis/pull/118
[#119]: https://github.com/noegesis/noegesis/pull/119
[#137]: https://github.com/noegesis/noegesis/pull/137
[#148]: https://github.com/noegesis/noegesis/pull/148
[#163]: https://github.com/noegesis/noegesis/pull/163
[#185]: https://github.com/noegesis/noegesis/pull/185
[#195]: https://github.com/noegesis/noegesis/pull/195
[#196]: https://github.com/noegesis/noegesis/pull/196
[#197]: https://github.com/noegesis/noegesis/pull/197
[#199]: https://github.com/noegesis/noegesis/pull/199
[#200]: https://github.com/noegesis/noegesis/pull/200
[#201]: https://github.com/noegesis/noegesis/pull/201
[#220]: https://github.com/noegesis/noegesis/pull/220
[#221]: https://github.com/noegesis/noegesis/pull/221
