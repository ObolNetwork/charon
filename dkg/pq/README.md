# dkg/pq: experimental post-quantum key ceremony

`charon alpha pq dkg` runs a dealerless threshold leanXMSS key ceremony for the operators, threshold and validators of
an existing cluster definition or cluster lock, over charon's own p2p stack.

The ceremony is implemented by [**tlxmss**](https://github.com/ObolNetwork/tlxmss), an experimental, open-source threshold
leanXMSS library (Rust). Production may use Project Eleven's upcoming Strongpoint MPC library or another implementation instead. It is an experimental proof of concept without a security audit: do not use it with real funds.

## Build

The package links the tlxmss static library through cgo behind the `pq` build tag. Without the tag, charon builds and
tests as usual and the command returns "charon built without PQ support".

```sh
# git clone https://github.com/ObolNetwork/tlxmss && cd tlxmss
# main from edc54be (tlxmss #7) matches tlxmss.h
# builds target/release/libtlxmss.a
cargo build --release

# In charon: point the linker at the library and build with the tag.
export TLXMSS_LIB_DIR=/path/to/tlxmss/target/release
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go build -tags pq -o charon .
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go test -tags pq ./dkg/pq/
```

`tlxmss.h` is vendored from the tlxmss repository (`include/tlxmss.h`); keep it in step with the library version. It is
the header of leanXMSS at leanVM bindings-v0.26.0 (5693a0f, the ethereum/lean-xmss format: context `leanXMSS:160-v1`,
cache parameter set `leanXMSS:160-v1:h32w4T160`, `N = 20`, `V = 80`): 40-byte public keys (`P ‖ root`), messages and
VRF roots, 20-byte shares and ρ, 2,264-byte signatures (a 4-byte big-endian leaf index, then 2,260 bytes), and the v0 keystore and cache scheme `leanxmss-threshold-prawns-v0`,
which the lock's `scheme` names too. The keystore follows the threshold keystore ERC (a nested `cache` of `sha256`
and `size`, and `vrf` of `root` and `slots`), and a key of a leaf layout names it in `layout` (`gasper-v0` or
`orbit-v0`). The formats change without migration until a key runs on a public devnet.

## Leaves

By default a key covers the first `--pq-leaves` leaves. With `--pq-layout gasper-v0` (the consensus-specs `pq` branch)
or `--pq-layout orbit-v0 --pq-role core|orbit` (Izar, consensus-specs v1.7.3) it covers the leaves of a deterministic leaf layout
(`eth2util/dvlayout`, a port of tlxmss `src/layout.rs`):

- the one-off leaves: the proof of possession at 0 and the counted one-offs after it, 0..255 in `gasper-v0` and
  0..15 in `orbit-v0`. Leaves 1 (deposit binding) and 2 (exit) stay reserved but are dormant: at consensus-specs
  v1.7.3 Izar deposits are unsigned and exits are EL withdrawal requests, so nothing signs them unless dormant
  one-offs are enabled explicitly (`dvlayout.OneOffKind.Dormant`);
- the attestation leaves `2^24 + (epoch - anchor_epoch)` of `--pq-lifetime-epochs` epochs from `--pq-start-epoch`
  (when not given: the epoch of the definition timestamp, which the definition hash covers; a given 0 is epoch 0, for
  a PQ fork at genesis), except for an orbit validator;
- `--pq-class-leaves` leaves of each class from `2^30 + k·2^16`: proposer (0), proposer preferences (1), PTC (2), and
  aggregate (3) in `gasper-v0` only, or the planned orbit attestations (4) of an orbit validator in `orbit-v0`. The
  default scales with the lifetime, as in tlxmss `src/layout.rs`: the next power of two of
  `ceil(lifetime_epochs × 2^14 / 246,544)`, at least 256 and at most 2^16. That is 16,384 for 3 years and 1,024 for the
  devnet lifetime, the same margin at the same validator count.

The anchor epoch is the network's PQ fork epoch. It comes from charon's network table once a network schedules
its PQ fork, and is otherwise required as `--pq-fork-epoch` with `--pq-layout`. There is no default, and a value that
differs from the table is refused. `--pq-lifetime-epochs` defaults to 246,544 epochs (about 3
years); `--pq-devnet-lifetime` sets 12,600 (about 8 weeks). The lock records the ranges (`leaves`), the `layout`, the
`role` and the `anchor_epoch`.

### Ceremony size

The ceremony cost is per leaf, wherever the leaves are. At leanVM bindings-v0.24.0-beta.1 (`N = 20`, `V = 80`; 0.26.0 changes no size) an
operator sends about 1.42 MB per leaf at 3-of-4 (1,423,845 B measured by the tlxmss bench, 1.11 times bindings-v0.23.0)
and about 1.13 MB at 2-of-3 (scaled by 80/72, not re-measured), so a ceremony sends about leaves × 1.42 MB per operator
at 3-of-4. The public cache and the staged tree are 4,820 B per leaf. At the default class leaves of each lifetime:

| Key | Leaves | Sent per operator at 3-of-4 |
| --- | ---: | ---: |
| `gasper-v0`, 3 years | 256 + 246,544 + 4 × 16,384 = 312,336 | about 445 GB |
| `gasper-v0`, devnet (12,600 epochs) | 256 + 12,600 + 4 × 1,024 = 16,952 | about 24.1 GB |
| `orbit-v0` (core or orbit), 3 years | 16 + 246,544 + 2 × 16,384 + 32,768 = 312,096 | about 444 GB |
| `orbit-v0` (core or orbit), devnet | 16 + 12,600 + 2 × 1,024 + 2,048 = 16,712 | about 23.8 GB, an 80.6 MB cache |

Every `orbit-v0` key has the epoch window whatever its role; PTC has its own default size (2,048 for the devnet
lifetime), as Izar caps the attesters of an epoch at 8,192 (`CORE_SIZE` 7,168 and `ORBIT_SIZE` 1,024 at
v1.7.3). A devnet of few validators has more rare duties per validator than the default assumes, so size its
classes for its validator count: `--pq-class-leaves 16384` gives a devnet `gasper-v0` key of 78,392 leaves, about
112 GB.

`--pq-batches-in-flight` (default 96) bounds the tlxmss batches in flight per ceremony; more batches hide more
round-trip latency.

## Protocol

The ceremony follows charon's DKG conventions:

1. **Sync.** `dkg/sync` (`/charon/dkg/sync/1.0.0/`) connects all operators. Each operator signs a session hash,
   `sha256` over the protocol ID, the definition hash and a digest of the PQ parameters (lock version, scheme, t, n,
   validators, leaves, layout, role, anchor epoch, VRF slots, batch size). A peer with another definition or other
   `--pq-*` flags is refused before any frame: "peer runs another PQ DKG: the definition and the --pq-* flags must match at all operators".
   The sync wire format is unchanged. Sync steps: 1 connected, 2 all listen on the frame protocol, 3 all ceremonies
   done, 4 shutdown.
2. **Frames.** `/charon/dkg/tlxmss/0.1.0` is one long-lived, ordered, outbound stream per peer, as per-message
   streams would not scale to millions of frames. It carries varint length-delimited `dkg.dkgpb.v1.TlxmssFrame`
   messages (pbio framing): `validator`, `tag`, `payload` (the opaque tlxmss words, little endian) and, on the last
   message, `done`. A stream that ends without `done` means the peer is gone and fails the run. Frames are capped at
   256 MiB, the outbound queue per peer at 64 MiB (backpressure), and frames of validators that have not started here
   at 256 MiB.
3. **Lock signatures.** `dkg/bcast` (`/charon/dkg/bcast/2.0.0`, message ID `/charon/dkg/tlxmss/lock_sig`) broadcasts
   `TlxmssLockSig{lock_hash, signature, peer_index}`: the k1 (ENR key) signature of each operator over the v2 lock hash.
   A different lock hash fails the run (`lock_mismatch`, and a diagnostic `cluster-lock-mismatch-report.json` that is not a lock and cannot be imported); otherwise the signatures go
   into the lock's `node_signatures` in operator order, and loading a lock verifies them.

## Transport security

The ceremony's confidentiality needs post-quantum key exchange. Its libp2p host is a hybrid host, as every charon host
is, even under a test config with `p2p` `Config.MainlineSecurity`: TLS 1.3 under `/tls/1.0.0` with X25519MLKEM768 as the only
group, no Noise, no QUIC, also for relay circuits, which the host upgrades with the same transport. A peer that cannot
negotiate the group does not connect. Each frame stream, in both directions, passes `p2p.RequireHybrid` before any
frame; a stream that fails it fails the run. The report and `alpha pq test` give the result per peer (`security`,
`hybrid_pq`); a non-hybrid link is a no-go.

Gaps: the evidence is the host, not the stream. libp2p exposes neither the TLS state of a connection
(`network.Conn.As` stops at the muxer) nor the security of a relay circuit, so the per-stream check is "this host only
has the hybrid transport". Authentication stays classical (secp256k1 peer IDs, ENRs and TLS certificates): an attacker
with a quantum computer during the handshake could impersonate a peer. Post-quantum identities are a later change.

## Key material on disk

The unencrypted key shares, VRF seeds and MPC keys live only in a staging directory, `--pq-staging-dir` (default
`/dev/shm`), refused inside the data dir; a run uses its own `charon-pq-dkg-*` subdirectory, mode 0700, and warns if it
is not on tmpfs. tlxmss writes each ceremony's share to `<staging>/validator_<i>/share` and the keystore and cache to
`<data-dir>/pq/validator_<i>` (the keystore moves to `pq-validator-keys/` once the lock is agreed, see
[Output trees](#output-trees)). After each export, `tlxmss_dkg_cleanup_staging` wipes the share; when the run ends,
successful or not, the run's staging dir is overwritten and removed. Both outcomes are logged and reported
(`staging`, `staging_wiped`). If tlxmss cannot erase the MPC keys (`TLXMSS_ERASURE`) the key is exported only from
RAM-backed staging, else abandoned (`erasure`). The ceremony is not resumable: there is no private state that outlives
the run. Passwords are byte buffers, zeroed after use. A crash or SIGKILL skips the wipe: a `charon-pq-dkg-*` directory
then stays in the staging dir until reboot (tmpfs) and must be deleted by hand. tlxmss stages the tree of a key
there too, 4,820 B per leaf: about 81 MB for a devnet key (`tlxmss_dkg_sizes`), more than Docker's default 64 MiB
`/dev/shm`, so set `--shm-size` or `--pq-staging-dir`.

## Pre-check

`charon alpha pq test` runs with all operators at the same time, before a long ceremony, and needs no `pq` build tag.
It syncs as above (its own session domain), tries to upgrade each peer link to a direct connection, samples the RTT
(libp2p ping), then sends `--transfer-bytes` to all peers at once over `/charon/dkg/tlxmss-test/0.1.0`, with the
frames and the bounded queue of the ceremony. The receiver times the transfer and answers with a `TlxmssTestResult`.
It then estimates the ceremony time (see `estimate.go`) and gives a go or no-go for `--max-hours`. Each peer row shows
whether the link has the hybrid key exchange; a link without it is a no-go.

## One-off files

A key of a layout (`gasper-v0` or `orbit-v0`) leaves the files of tlxmss's trusted dealer in
`<data-dir>/pq-validator-keys/validator_<i>`, so a fresh key's first one-off (the EIP-8483 proof of possession at leaf 0, or the
dormant EIP-8394 deposit binding at leaf 1) needs no override and only round 2:

- `one_off_records/<operator>/`: the share's leaf records, provisioned once the ceremonies are over (one record per
  guard partition; `leafguard-0` is the one-off region). They belong to one-off signing, apart from any duty signer's
  records;
- `one_off_rho.json`: ρ of every one-off leaf, `{"0x<pubkey>": {"<leaf>": "0x<rho>"}}`. The first t operators
  broadcast their round-1 parts of every one-off leaf of every key (`/charon/dkg/tlxmss/one_off_round1`, a fixed
  quorum, a round-1 context of the definition hash, key and leaf), and every operator combines and writes them through
  `tlxmss_signer_write_one_off_rho`, which checks each value against its commitment. ρ is no key material, but with it
  a quorum's round 2 signs, so only the one-off region gets it;
- `one_off_records/<operator>/charon-one-off.json`: the sidecar that binds the records to the lock hash and fork
  version (the tlxmss record has no chain field) and keeps the message signed at each one-off leaf. It is written once
  the lock is signed.

A lock records who made each key in `origin`: empty for a ceremony, `dealer` for a trusted dealer's keys. `ReadLock`
takes the expected mode (`ImportDKG` or `ImportDealer`) and refuses the other origin, and `LockValidator.Pin` passes
the origin to tlxmss, which refuses a dealer's keystore under a ceremony's pin and the other way round.

## Trusted dealer

`Deal` (`dealer.go`, used by `charon create cluster --pq --dealer`) makes each validator key alone with tlxmss
`tlxmss_deal` and writes, for every operator, the trees of this command (see [Output trees](#output-trees)): keystores
with random passwords (`keystore.txt`), the caches, `one_off_records/<operator>` (tlxmss provisions the records, charon
moves them under the operator index), `one_off_rho.json`, tlxmss's public manifest `deal.json`, and a lock whose keys are
of origin `dealer`, signed by every operator key (`NewDealerLock`), with the one-off sidecars. The dealer sees every
secret: use it for disposable keys. `ReadLock(…, ImportDealer)` and `--dealer` take its lock, nothing else does.

## Output trees

The command writes two sibling trees in the data directory, so the validator client's secrets never enter charon's
container (mount each only where it's needed):

| Tree | Contents | Read by |
|---|---|---|
| `<data-dir>/pq/` | `cluster-lock.json`; per `validator_<i>/`: `keystore-public.json` (the keystore without its `crypto`), `cache.ssz`, and for a dealer `deal.json` | charon |
| `<data-dir>/pq-validator-keys/` | `lock_hash` (a deployment identifier to compare with the operator's configuration); per `validator_<i>/`: `keystore.json`, `keystore.txt` (when generated), `one_off_records/<operator>/`, `one_off_rho.json` | the validator client, and the cold one-off tooling |

- **Published only after agreement.** While the ceremonies run, everything is written under `pq/`. Once every
  operator signed the same lock, the secret files move into `.pq-validator-keys.staging/`, which becomes
  `pq-validator-keys/` in one rename (`publishValidatorKeys`). A failed ceremony leaves no `pq-validator-keys/`, so a VC
  that loads every keystore in that directory can't activate the keys of an unsuccessful ceremony.
- **charon refuses secrets in its tree.** `CheckNoSecrets` fails if `pq/` holds a `keystore.json`, `keystore.txt` or a
  leaf record, as after a failed ceremony; `charon run` calls it once it runs PQ duties.
- **Why a sibling, not `validator_keys/pq/`:** `validator_keys/` is mounted into BLS validator clients today, and
  nesting the PQ shares there would expose them to a BLS VC's container. A sibling mounts on its own.
- **Tools.** `charon alpha pq deposit` and `charon create registration` find the keystores and `one_off_rho.json` in
  `pq-validator-keys/` next to the lock's `pq/`, and a keystore's cache next to it or in `pq/` (`pq.CachePath`).

## Files

- `dealer.go`: the trusted dealer.
- `oneoffs.go`: the one-off records, the precomputed round 1 and the sidecar.
- `config.go`, `run.go`: the command, definition/lock loading, p2p setup and the ceremony loop (one ceremony per
  validator, sequentially).
- `sync.go`: the dkg/sync session of the run.
- `transport.go`: the `/charon/dkg/tlxmss/0.1.0` libp2p protocol carrying the opaque tlxmss frames.
- `locksig.go`, `lock.go`: the lock signature broadcast and the experimental v2.0.0 PQ cluster lock.
- `check.go`, `estimate.go`: `charon alpha pq test` and its ceremony time model.
- `metrics.go`, `report.go`: Prometheus metrics and the JSON reports.
- `staging.go`: the staging dir of the unencrypted key shares.
- `tlxmss.go`, `signer.go` (tag `pq`): the cgo bindings; `stub.go` (no tag): the unsupported build.

The signing path of the keys (attester duty only, experimental) is `core/pqdv`: round-1 shares on QBFT COMMITs, the
`Eth-DV-Selections` header and PQ partials in the normal attestation submit endpoint.

Deployment requirements of the signing path:

- **The validator API reaches only its VC.** The PQ routes (`validatorapi.WithPQ`) ride the normal validator API
  listener, and don't scope selections or randomness per caller: any client that reaches the validator API gets every
  validator's. As for BLS, don't expose it beyond the VC. The router marks every response `Cache-Control: no-store`,
  and refuses SSZ, unknown media types and non-PQ attestations instead of passing them to the BLS handler.
- **A participation fence file** (`pqdv.Config.FencePath`) in the node's own data directory. charon syncs the slot of
  each PQ duty to it before its first consensus message in the duty; after a restart it only observes duties up to
  the recorded slot. A node that restarts after its peers decided and stopped misses that duty.
- **Duty deadlines** (`pqdv.Config.Deadline`): attestation randomness is released until 6000 ms into the slot (the
  6600 ms usefulness deadline minus the 600 ms sign budget), partials are accepted and signatures published until
  6600 ms.
