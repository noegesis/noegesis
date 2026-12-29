# Operator runbook · Wire v11 technical testnet

This is the T6 rehearsal guide for invited operators. **No public launch is
announced here.** Tokens have no value, there are no rewards and data may be
wiped. A reset, deployment or change of network requires separate approval.
Use a local rehearsal environment until the coordinator authorizes a live run.
See the [technical testnet plan](TECH-TESTNET-PLAN.md) for the gates.

**One validator key, at most one running signer, including during migration.**
If a signer might still be running or you cannot prove which signing state is
current, stop. Do not initialize again, edit a height or start from a snapshot.

| Your role | First steps |
| --- | --- |
| Observe only | Get the agreed genesis and hash. Follow sections 1, 2.3, 3 and 4. No validator key, feed or signing state is needed. |
| Sign at genesis | Follow sections 1–4, including the signed registration and one-time initialization. |
| Join as a validator later | Prepare signing state **before** the first observer start. Sync as an observer, then follow section 5. |
| Return after a restart or move | Use the existing directory and key. Go to sections 4 and 6. Skip key generation and initialization. |

### What to obtain before starting

Ask the coordinator for the approved revision, independently trusted release
signer address, peer addresses, and your role. Genesis signers also need the
agreed operator roster, public keys, powers, anchor and timestamp. All roles
need the canonical genesis and an independently confirmed genesis block hash
before startup. Validators need approved feeds and a way to verify an
encrypted offline backup. Arrange a second node for comparison.

For an isolated rehearsal use disposable identities, a synthetic anchor and
local peers only. Keep those files separate from all real installations.
Never use a rehearsal hash, test signer or test wallet to join a live network.

## 1. Prepare an isolated host

Use a trusted Wire v11 build of both tools. From a reviewed source checkout
with the Go toolchain in [go.mod](../go.mod), run:

```bash
make build
./bin/noegesis-node version
```

For a release, verify the signer and artifacts **before** first execution
(section 6). Match the approved revision, platform, file hashes and protocol
11. Do not use an archived release or a pre-v11 directory.

The examples use Bash, one setup shell, an unprivileged account
and a **new**, private working directory outside the checkout. Start in the
checkout. For an existing installation set the variables to its actual paths
instead of creating a second copy. Sections 3 and 7 explain service paths.

For several disposable nodes under one login, choose a different `ROOT`
**here**, before creating any directories or wallets. In each shell replace
the `ROOT` assignment below with a unique path such as
`ROOT="$HOME/.noegesis-rehearsal-val1"` or
`ROOT="$HOME/.noegesis-rehearsal-observer"`. Keep that path for the same
node after any restart. Opening a new shell does not isolate the files.

```bash
umask 077
NODE="$PWD/bin/noegesis-node"
WALLET="$PWD/bin/noegesis-wallet"
ROOT="$HOME/.noegesis"
mkdir -m 700 "$ROOT"
```

If creation failed, **stop** and check for an existing installation. On a
fresh host set these paths, then create the empty data and log directories:

```bash
DATA="$ROOT/data"
KEY="$ROOT/validator-wallet.json"
GENESIS="$ROOT/genesis.json"
mkdir -m 700 "$DATA" "$ROOT/logs"
```

Keep the validator wallet outside the data directory. Protect that directory
as secret too. Use a local filesystem supporting exclusive locks and durable
writes. Keep clocks synchronized. Allow the assigned TCP P2P port only within
the authorized network. HTTP stays on loopback.

| Inside the data directory | Handling |
| --- | --- |
| `LOCK` | OS exclusion for this directory. If locked, find the owner. Never unlink or replace it to get a second process running. It cannot exclude another host. |
| `priv_validator_state.json` | Latest signing decisions, including possibly uncommitted votes. Preserve the live file through every restart and transfer. |
| `node_key.json` | Private Wire v11 peer identity, created on first start. Keep it private and unique. |
| `blocks-v11/` | Certified block history replayed on open. Preserve it and all accompanying files, including evidence. |

## 2. Establish the genesis

### 2.1 Validator key and offline backup

For a **new** validator only, generate a dedicated key once. Never paste seeds
into arguments, shell history, chat, a service file or an HTTP request.

```bash
(
  set -eu
  if [ -e "${KEY:?}" ] || [ -L "$KEY" ]; then
    echo "Existing wallet path. Stop and check the installation." >&2
    exit 1
  fi
  "$WALLET" keygen -out "$KEY"
  "$WALLET" address -wallet "$KEY"
  ls -l "$KEY"
)
```

Require owner-only access (0600). Record the public ML-DSA address for
committee checks. Only public registration files leave the operator during
the ceremony.

Before use, back up the wallet to an encrypted offline volume. For example,
set `BACKUP` to a **new** folder on a mounted, verified encrypted volume.
Run the following on the isolated host. Remount the volume and repeat the
comparison to test recovery, then unmount it and store the unlock material
separately.

```bash
(
  set -eu
  umask 077
  mkdir -m 700 "${BACKUP:?choose a new folder on encrypted storage}"
  cp "$KEY" "$BACKUP/validator-wallet.json"
  cmp "$KEY" "$BACKUP/validator-wallet.json"
  echo "Wallet bytes verified"
)
```

For a restore drill, compare the public address offline:

```bash
"$WALLET" address -wallet "$BACKUP/validator-wallet.json"
```

Do not start a signer in this drill. Keep the backup current after wallet
state changes, especially any use of a one-time hash signature. A key backup
alone cannot recover a signer. **Never roll back signing state.**

### 2.2 Genesis validators only

All parties independently verify the same external Bitcoin anchor, headline,
Unix timestamp in seconds, operator identities and voting powers. The exact
anchor format is `btc:<height>:<64-hex> | <headline>`. Set `ANCHOR` and
`GENESIS_UNIX` to the agreed values. This four-party example uses equal
power of 25,000,000,000 **noets** per signer. Confirm the approved amount
first. It does not fund the wallet.

```bash
ceremony=(-network techtest -anchor "${ANCHOR:?missing anchor}" -unix "${GENESIS_UNIX:?missing timestamp}")
( set -C; "$NODE" gentx "${ceremony[@]}" -validator-key "$KEY" -power 25000000000 > "$ROOT/my.gentx" )
```

Share only the successful command's exact stdout file. Do not reformat it,
append a newline or substitute a public key descriptor. Collect all four
signed entries, including yours, as `1.gentx` through `4.gentx` in `$ROOT`.
Check the roster, powers and your entry with the other operators. Each
operator builds the same canonical document locally:

```bash
( set -C; "$NODE" genesis "${ceremony[@]}" \
  -gentx "$ROOT/1.gentx" -gentx "$ROOT/2.gentx" \
  -gentx "$ROOT/3.gentx" -gentx "$ROOT/4.gentx" > "$GENESIS" )
```

Redirection can leave an empty file on failure. Stop on any error. Preserve
the evidence and resolve the mismatch before proceeding.

### 2.3 Everyone, including observers

If joining an existing network, obtain its canonical file as `$GENESIS`.
Get the agreed **genesis block hash** independently from trusted operators.
It differs from a file checksum or policy hash. Set `GENESIS_HASH` to the
trusted 64-character lowercase hex value. Do not derive trust from a single
download. Verify before initialization and again on each host change:

```bash
"$NODE" verify-genesis -network techtest -genesis-file "$GENESIS"
```

Require exactly `network_id=noegesis-techtest-1 genesis_hash=<trusted hash>`.
Verification checks the document locally. It cannot authenticate the external
event or the operator roster for you. The CLI selector is `techtest` even
though the genesis network field is `testnet`. Selecting `-network testnet`
would address a different network.

## 3. Prepare the signing state once

For a system service, use the final paths and service account from section 7
**before** this step. For the shell examples, keep the paths from section 1.
Recreate this array after any path change or new shell:

```bash
local_flags=(-network techtest -genesis-file "${GENESIS:?}" -genesis-hash "${GENESIS_HASH:?}" -data-dir "${DATA:?}")
```

Only a **never-used** validator on this chain, in a fresh directory, runs:

```bash
"$NODE" init-validator-state "${local_flags[@]}"
```

Check for success and `$DATA/priv_validator_state.json` without printing its
contents. The command rejects a populated directory. Never use it as a repair
tool. If an observer was started without this preparation, keep it unsigned.
A new, never-signing identity can prepare a separate fresh directory and
sync again. If the key might have signed before, recover the exact current
state or stay offline.

## 4. Start and verify

For a **same-host rehearsal**, keep both listeners on loopback. Give each
process its own working directory, HTTP port and P2P port. Give each validator
a distinct wallet and signing state. Here is the first node of a local group
with P2P ports 9090 through 9093 and HTTP ports 8090 through 8093. In each
other shell adjust the local ports and point the two peers to other nodes.
Use only the disposable inputs prepared above.

```bash
listen=(-p2p-addr 127.0.0.1:9090 -http-addr 127.0.0.1:8090 -peer 127.0.0.1:9091 -peer 127.0.0.1:9092)
```

For an **authorized multi-host run only**, the next example replaces the
local array and binds P2P on all IPv4 interfaces. Keep HTTP on loopback.
Set `PEER_1` and `PEER_2` to distinct, reachable **other** peers in
`host:port` form. Use one `-peer` per address. Confirm the listener and
firewall with the coordinator. If required, add `-p2p-advertise` with the
reachable address. Private address discovery is confined to devnet.

```bash
listen=(-p2p-addr 0.0.0.0:9090 -http-addr 127.0.0.1:8090 -peer "${PEER_1:?}" -peer "${PEER_2:?}")
```

Choose **one** command, or use the matching service in section 7. The
foreground process holds the terminal. Use a second terminal for checks. Set the same path variables there
without repeating directory creation or initialization.

**Observer** (including a later entrant while syncing):

```bash
"$NODE" run "${local_flags[@]}" "${listen[@]}"
```

**Validator** with current signing state and verified membership at genesis,
or a synchronized entrant as described in section 5:

```bash
"$NODE" run "${local_flags[@]}" "${listen[@]}" \
  -validator-key "${KEY:?}" -feed "${FEED:?set a supported name=URL}"
```

Use approved, accessible sources, for example `github=<approved URL>`.
Repeat `-feed` for different supported names. No key means no feeds.
Omit `-block-interval` for the techtest default of 10 seconds. This controls
proposal polling. Actual block times can vary. A configured URL
does not prove usable material. A quorum-certified shortage can advance the
chain without an exam, winner or issuance.

```bash
curl -fsS http://127.0.0.1:8090/api/status
```

Check `network_id`, `genesis_hash`, `protocol_version=11`,
`zero_premine=true` and `chain_verified=true`. Look for peers and increasing
height across multiple samples. Check `validator_count` and
`validator_signing` for the expected addresses and advancing
`last_signed_height` where applicable. Missing signatures are not proof of
misbehavior. A listening port alone says nothing about chain progress.

Compare with another running node. For the same-host example use port
8091. For a remote node first arrange an authorized loopback forward and
substitute its local port (for example 18090). The command does not create
the second endpoint. The default observation window is 60 seconds. Two
status snapshots can show different tips while both nodes agree at the
common height. Run from a shell with `NODE` set:

```bash
"$NODE" compare-nodes http://127.0.0.1:8090 http://127.0.0.1:8091
```

Exit codes are 0 for agreement and progress, 2 for usage, 3 for divergence,
4 for stagnation or excessive lag and 5 for an unreachable or invalid
endpoint. For divergence, halt the rehearsal and preserve both histories.
For other failures, check the addresses, peers, height, round and clocks
before retrying. Apply all [plan stop conditions](TECH-TESTNET-PLAN.md#6-运行目标与停止条件).

## 5. Join or leave the committee

For a later entrant, finish syncing the prepared observer first. Confirm
a nonzero height and compare with another node. Stop the observer (section
6). Restart **the same directory** with the validator command and an
approved feed. Check status before submitting anything.

```bash
"$WALLET" balance -wallet "$KEY" -node http://127.0.0.1:8090
```

Genesis has zero premine. If funds are unavailable, stop and ask the
coordinator. Do not assume a faucet or a reward. Staking requires at least
100 NOE plus the fee (default 1,000 noets). Use only valueless test funds
and only during an authorized committee change. The wallet signs locally.

To **request entry**:

```bash
"$WALLET" stake -wallet "$KEY" -node http://127.0.0.1:8090 -amount 100
```

To **request exit** in a separate, later operation, check the actual stake
and liquid fee balance first. This example withdraws 100 NOE:

```bash
"$WALLET" unstake -wallet "$KEY" -node http://127.0.0.1:8090 -amount 100
```

After either action set `TXID` to the returned transaction ID:

```bash
curl -fsS "http://127.0.0.1:8090/api/tx?id=${TXID:?}"
```

Submission does not establish inclusion. The lookup covers the last 128
blocks. Investigate missing results against finalized history before
considering another transaction. Inclusion does not guarantee selection.
Check the effective committee and subsequent signatures on independent
nodes (section 4). Changes can be delayed. Keep signing until duties end.
Verify the available balance separately before spending.

## 6. Stop, move, upgrade or recover

**Stop.** For a foreground process use Ctrl-C or send SIGTERM to the
verified process. For a supervised process use section 7 and prevent
automatic starts. Wait for exit, inspect the exit status and logs, and
verify that no process still owns the directory. A closed HTTP port is
insufficient. If shutdown times out, preserve evidence and investigate
before any restart. Do not force another signer online.

**Move a validator.**

1. Record the trusted genesis hash, revision, public identity and last
   verified height. Stop the source as above. Fence it against future
   starts, including at boot or login. Confirm with a second operator.
2. Transfer the wallet, canonical genesis and **entire stopped data
   directory** over an authenticated encrypted channel. Include
   `priv_validator_state.json`, `node_key.json`, `blocks-v11/` and evidence.
   Never combine another node's signing state with your key.
3. Compare source and destination files byte for byte or by checksums
   over a trusted channel. Verify ownership, private modes and the public
   wallet address. Check the genesis again. If anything is missing or
   stale, stay offline. Never run `init-validator-state` during a move.
4. With the source still fenced, start only the destination. Check replay,
   peers, progress and signing (section 4). To move back, repeat the
   procedure with the **latest stopped destination** as source. A previous
   copy is unsafe even if its height looks current.

**Upgrade.** Use a trusted installed binary to check a signed manifest
against an independently trusted signer and the matching artifact. Set
the following variables to the approved inputs. Keep the published
artifact basename or specify its manifest name with `-artifact`.
`TRUSTED_SIGNER` is the release maintainer's Bech32m `noe1…` address.
Confirm it via an independent trusted channel before checking the download.
Do not take it from the candidate manifest or substitute a validator address.

```bash
"$NODE" check-update -manifest "${MANIFEST:?}" -trusted-signer "${TRUSTED_SIGNER:?}" -verify-file "${CANDIDATE:?}"
```

Check the displayed signer, version, network, protocol, minimum peer version
and artifact digest against the approved release. For the current technical
testnet require `network=noegesis-techtest-1`, protocol v11 and min_peer v11.
A valid signature can cover a different network. The release maintainer must
specify `-network-id noegesis-techtest-1` when signing this network's manifest
because the CLI default targets the older testnet. Stop on any mismatch.
This command does not install anything.
Confirm protocol, genesis and storage compatibility before a rolling
upgrade. Keep more than two thirds of voting power online. Stop one node,
replace the approved binary, verify `version`, then restart with the
current data. Compare mixed-version peers and verify signing before the
next node. Roll back a binary only if compatible with the latest state.
Never restore old signing files to roll back software.

**Reset or recovery.** A new genesis or network reset needs explicit
authorization and new trusted inputs. Preserve the old installation
offline. Use a new directory and fresh validator identities for a new
network. There is no in-place conversion from v10. For a pure observer
with no signing history, a fresh directory can replay the agreed chain
from trusted genesis. For any past signer, missing, corrupt or ambiguous
signing state means **stay offline** and escalate. Never truncate history,
remove locks, lower a signing height or substitute a peer's private files.

## 7. Start automatically on an approved host

Review a private copy of the template. Replace `REPLACE_GENESIS_HASH`
with the trusted hash, `REPLACE_PEER_1` and `REPLACE_PEER_2` with distinct
addresses and `REPLACE_FEED` with a complete approved `name=URL` without
credentials. For observation remove **both** the `-validator-key` and
`-feed` pairs, including their values. Remove any trailing continuation
backslash on the last systemd argument. Check that no placeholders remain.

Use the verified binary at `/usr/local/bin/noegesis-node`. Prepare the
correct paths **before** section 3. Stop any foreground process before
enabling a service. The examples start automatically but do not restart
after an error. Inspect failures first. The 60-second shutdown allowance
is a supervisor setting. Check it on the target hardware.

### Linux boot with systemd

The [unit](examples/noegesis-node.service) runs as the unprivileged
`noegesis:noegesis` account. Give that account a private, writable
`/var/lib/noegesis` data directory (0700). It must be able to read
`/etc/noegesis/genesis.json` and, for a validator, its own
`/etc/noegesis/validator-wallet.json` (0600). Run initialization as the
service account with these paths. Escape literal percent signs as `%%`
in the unit. Have the host administrator place the reviewed file at
`/etc/systemd/system/noegesis-node.service` and verify it before enabling:

```bash
systemd-analyze verify /etc/systemd/system/noegesis-node.service
systemctl daemon-reload
systemctl enable --now noegesis-node.service
systemctl status noegesis-node.service
journalctl -u noegesis-node.service --utc -n 100
```

To stop and disable boot startup, use
`systemctl disable --now noegesis-node.service`. Check the result and
verify exit as in section 6.

### macOS login with launchd

The [LaunchAgent](examples/com.noegesis.node.plist) starts on user login,
not before login. Replace `REPLACE_USER` with the account's short name.
Verify all absolute paths including the existing private log directory.
Escape XML characters such as `&` as `&amp;`. Install the reviewed file
in the user's LaunchAgents directory. In that user's graphical session:

```bash
agent="$HOME/Library/LaunchAgents/com.noegesis.node.plist"
plutil -lint "$agent"
launchctl bootstrap "gui/$(id -u)" "$agent"
launchctl print "gui/$(id -u)/com.noegesis.node"
```

To stop, use `launchctl bootout "gui/$(id -u)" "$agent"`. Move the plist
outside LaunchAgents before the next login to prevent another start.
Check exit and the two log files under `$ROOT/logs`.

For either manager, verify section 4 after startup and after an authorized
reboot or login. A service manager's running status alone is insufficient.

## 8. Incident report and rehearsal record

Record UTC start and end times, platform, tool versions and revision,
network ID, trusted genesis hash, affected heights, last agreement,
peer counts, committee and signing observations, comparison results,
recent changes and process exit codes. Preserve original logs privately.
Share only reviewed excerpts of foreground output, journal or LaunchAgent
logs and status responses. Redact hostnames, addresses, paths, source
URLs and credentials. Never attach a wallet, private key, signing state
or data directory. Record who decided to stop and how recovery was checked.

T6 requires someone who has never written code to follow the guide and
record problems. Use a disposable, isolated environment with test keys.
Record help needed, errors and retest results even when a step eventually
succeeds. Mark skipped rows explicitly.

| Step | Operator and UTC | Expected and observed result | Issue, help and retest |
| --- | --- | --- | --- |
| Prepare paths, generate key and check offline recovery | | | |
| Verify registration, genesis and signing state | | | |
| Start, observe progress and compare nodes | | | |
| Stop, migrate once and confirm one signer | | | |
| Verify upgrade and demonstrate automatic startup | | | |
| Explain reset limits and collect a redacted report | | | |

Automated checks cannot complete this human trial or the separate T7
exercise across four machines and two networks for 72 hours.

## Appendix. Archived pre-v11 diagnostics

For interpreting old `blocks.log` incident reports only. The legacy
recovery writer cleans up a stale backup `.tmp` on a subsequent recovery
attempt. These messages do not describe Wire v11 storage or authorize
repair of a running node:

`[NOEGESIS RECOVERY] blocks.log incomplete trailing record recovered: height=<H> offset=<OFF> bytes=<N> backup=<PATH>`

`[NOEGESIS WARNING] priv_validator_state.json last_height=<W> > recovered blocks.log torn height=<H>: this validator will NOT sign until it catches up past height <W> (signing protection is never automatically skipped). If validators holding one-third or more of voting power show this warning, disk lost already-committed data and operators must restore blocks.log from another node.`
