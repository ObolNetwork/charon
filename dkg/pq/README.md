# dkg/pq: the leanXMSS key ceremony

`charon dkg` runs a dealerless threshold leanXMSS key ceremony for a v2 cluster definition (made by `charon create dkg`),
over charon's own p2p stack. The definition gives the operators, the threshold, the validators, the layout and the keys'
lifetime; the network gives the anchor (its Izar fork epoch) and, with the definition timestamp, the keys' start
(`KeyPlan`). Charon v2 makes only leanXMSS keys; a BLS definition needs charon v1.x.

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
and `size`, and `vrf` of `root` and `slots`), and a key names its leaf layout, `orbit-v0`, in `layout`. The formats change without migration until a key runs on a public devnet.

## Leaves

A key covers the leaves of its definition's layout (`eth2util/dvlayout`, a port of tlxmss `src/layout.rs`). In v2.0
the layout is `orbit-v0` (Izar, consensus-specs v1.7.3), and `KeyPlan` derives the ranges from the definition and the
network, with no overrides:

- the one-off leaves 0..15: the proof of possession at 0; the others are reserved and nothing signs them;
- the attestation leaves `2^24 + (epoch - anchor)` of `lifetime_epochs` epochs from the start. The anchor is the
  network's Izar fork epoch (charon's network table; a custom network has Izar at genesis); the start is the later of the
  anchor and the epoch of the definition timestamp, which the definition hash covers. Until Izar is scheduled the
  anchor is the definition's epoch, and when Izar is later than the definition the start is the anchor: either way the
  window starts at leaf `2^24`, so keys for a migration can be made before the fork has an epoch;
- the rare-duty class ranges (`dvlayout.ClassRanges`), so the same keys can later propose and vote in the PTC: the
  proposer class from `2^30` (4,096 leaves for 8 weeks), proposer preferences from `2^30 + 2^16` (2,048), and a PTC
  window of one leaf per epoch of the key from `2^30 + 2·2^16`, present up to 2^16 epochs. Sizes follow the lifetime
  alone (from 8 weeks on the larger of tlxmss's default and that pace, 2^14 each for 3 years; shorter keys keep the
  8-week pace per epoch), so there is nothing to override.

The lock stores neither the anchor, the start nor the ranges: loading a lock derives them again, and tlxmss checks them
against each cache's header when charon opens it. A lock made before Izar was scheduled derives the same ranges once
it is, if the fork is no earlier than the definition: the window starts at `2^24` both ways and covers the first
`lifetime_epochs` epochs from the fork. The keystore's layout manifest keeps the anchor it was made with, which nothing
reads; charon and signers take the anchor from the network. A fork scheduled before the definition's epoch changes the
ranges, and tlxmss then refuses the cache at the open (design log 32).

### VRF

The ceremony (and the dealer) also makes one group VRF seed per key, held by every operator's keystore, and a VRF tree
over slots 0 to `(definition epoch + 2 × lifetime_epochs) × 32 − 1` (`VRFSlots`). The range depends only on the
definition, so every operator builds the same root; it starts at slot 0 because tlxmss's ceremony ABI does. The root is
in the lock (`vrf_root`), the keystore (`vrf.root`) and the registration's `pq_data`. Building it costs about 0.56 µs a
slot per operator: 4.4 s for a 3-year key made at genesis, about 18 s on mainnet today (31M slots). No duty signs with
it yet.
`--key-lifetime` of `charon create dkg` and `charon create cluster` takes an integer and a unit (`y` years of 365 days,
`m` months of 30 days, `d` days, `h` hours for tests) and defaults to `3y` (246,375 epochs, rounded up). Izar has no key
rotation, which is expected in a following fork, so three years leaves a wide margin. The definition keeps
`lifetime_epochs`.

### Ceremony size

The ceremony cost is per leaf, wherever the leaves are. A v2.0 key has the 16 one-off leaves and one attestation leaf
per epoch of its lifetime. An operator sends about 1.42 MB per leaf at 3-of-4 (1,423,845 B measured by the tlxmss
bench) and about 1.13 MB at 2-of-3 (scaled by 80/72, not re-measured), so a ceremony sends about leaves × 1.42 MB per
operator at 3-of-4. The public cache is 4,820 B per leaf.

| Lifetime | Network | Keys | Leaves | Sent per operator | Ceremony | Share: attestation / PTC / proposer / preferences |
| --- | --- | --- | ---: | ---: | ---: | --- |
| 8 weeks | mainnet-class | full | 25,972 | 37.1 GB | 14 min | 49 % / 49 % / 1.5 % / 1.5 % |
| 8 weeks | mainnet-class | minimal | 13,372 | 19.1 GB | 7 min | 94 % / 0 / 2.8 % / 2.8 % |
| 8 weeks | devnet | full | 31,360 | 44.8 GB | 17 min | 40 % / 40 % / 13.1 % / 6.5 % |
| 8 weeks | devnet | minimal | 18,760 | 26.8 GB | 10 min | 67 % / 0 / 21.8 % / 10.9 % |
| 1 year | mainnet-class | full | 169,304 | 241.6 GB | 1.6 h | 49 % / 49 % / 1.5 % / 1.5 % |
| 1 year | mainnet-class | minimal | 87,123 | 124.3 GB | 48 min | 94 % / 0 / 2.8 % / 2.8 % |
| 1 year | devnet | full | 180,762 | 258.0 GB | 1.7 h | 45 % / 45 % / 4.5 % / 4.5 % |
| 1 year | devnet | minimal | 98,581 | 140.7 GB | 55 min | 83 % / 0 / 8.3 % / 8.3 % |
| 3 years | mainnet-class | full | 507,878 | 724.8 GB | 4.7 h | 49 % / 49 % / 1.5 % / 1.5 % |
| 3 years | mainnet-class | minimal | 261,334 | 372.9 GB | 2.4 h | 94 % / 0 / 2.8 % / 2.8 % |
| 3 years | devnet | full | 525,872 | 750.4 GB | 4.9 h | 47 % / 47 % / 3.1 % / 3.1 % |
| 3 years | devnet | minimal | 279,328 | 398.6 GB | 2.6 h | 88 % / 0 / 5.9 % / 5.9 % |

Sent per operator at 3-of-4 and 1,427,053 B a leaf; ceremony time projected from the host Stage D rate (500 Mbps, 35 ms
RTT, one host for all operators, about 33 ms a leaf). The one-offs (16 leaves) round to 0 %. The attestation and PTC
windows, one leaf per epoch each, dominate; the mainnet-class proposer and preferences classes are small.

Every key has the epoch window whatever its Izar role (core or orbit).

`--batches-in-flight` (default 96) bounds the tlxmss batches in flight per ceremony; more batches hide more
round-trip latency.

## Protocol

The ceremony follows charon's DKG conventions:

1. **Sync.** `dkg/sync` (`/charon/dkg/sync/1.0.0/`) connects all operators. Each operator signs a session hash,
   `sha256` over the protocol ID, the definition hash and a digest of the ceremony parameters (lock version, scheme, t, n,
   validators, leaves, layout, batch size). A peer with another definition or other parameters is refused before any
   frame: "peer runs another key ceremony: the definition and the charon version must match at all operators".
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
frame; a stream that fails it fails the run. The report and `alpha test dkg` give the result per peer (`security`,
`hybrid_pq`); a non-hybrid link is a no-go.

Gaps: the evidence is the host, not the stream. libp2p exposes neither the TLS state of a connection
(`network.Conn.As` stops at the muxer) nor the security of a relay circuit, so the per-stream check is "this host only
has the hybrid transport". Authentication stays classical (secp256k1 peer IDs, ENRs and TLS certificates): an attacker
with a quantum computer during the handshake could impersonate a peer. Post-quantum identities are a later change.

## Key material on disk

The unencrypted key shares, VRF seeds and MPC keys live only in a staging directory, `--staging-dir` (default
`/dev/shm`), refused inside the data dir; a run uses its own `charon-pq-dkg-*` subdirectory, mode 0700, and warns if it
is not on tmpfs. tlxmss writes each ceremony's share to `<staging>/validator_<i>/share` and the keystore and cache to
`<data-dir>/.keygen/validator_<i>` (published once the lock is agreed, see [Output](#output)). After each export, `tlxmss_dkg_cleanup_staging` wipes the share; when the run ends,
successful or not, the run's staging dir is overwritten and removed. Both outcomes are logged and reported
(`staging`, `staging_wiped`). If tlxmss cannot erase the MPC keys (`TLXMSS_ERASURE`) the key is exported only from
RAM-backed staging, else abandoned (`erasure`). The ceremony is not resumable: there is no private state that outlives
the run. Passwords are byte buffers, zeroed after use. A crash or SIGKILL skips the wipe: a `charon-pq-dkg-*` directory
then stays in the staging dir until reboot (tmpfs) and must be deleted by hand. tlxmss stages the tree of a key
there too, 4,820 B per leaf: about 81 MB for a devnet key (`tlxmss_dkg_sizes`), more than Docker's default 64 MiB
`/dev/shm`, so set `--shm-size` or `--staging-dir`.

## Pre-check

`charon alpha test dkg` runs with all operators at the same time, before a long ceremony, and needs no `pq` build tag.
It syncs as above (its own session domain), tries to upgrade each peer link to a direct connection, samples the RTT
(libp2p ping), then sends `--transfer-bytes` to all peers at once over `/charon/dkg/tlxmss-test/0.1.0`, with the
frames and the bounded queue of the ceremony. The receiver times the transfer and answers with a `TlxmssTestResult`.
It then estimates the ceremony time (see `estimate.go`) and gives a go or no-go for `--max-hours`. Each peer row shows
whether the link has the hybrid key exchange; a link without it is a no-go.

## Key origin and the trusted dealer

`dkg_algorithm` records who made the keys: `leanxmss-dkg/1` for the ceremony, `dealer/1` for a trusted dealer. `ReadLock`
takes the expected mode (`ImportDKG` or `ImportDealer`) and refuses the other origin, and `LockValidator.Pin` passes
the origin to tlxmss, which refuses a dealer's keystore under a ceremony's pin and the other way round.

`Deal` (`dealer.go`, used by `charon create cluster --dealer`) makes each validator key alone with tlxmss `tlxmss_deal`
and writes every operator's [output](#output), with random passwords and a lock signed by every operator key
(`NewDealerLock`). The dealer sees every secret: use it for disposable keys. `ReadLock(…, ImportDealer)` and `--dealer`
take its lock, nothing else does.

## Output

The ceremony and the dealer write the data directory as for BLS, with two parts that mount separately, so the
validator client's secrets never enter charon's container:

| Path | Contents | Read by |
|---|---|---|
| `cluster-lock.json` | the v2.0.0 lock (`cluster` package): the definition, each validator's 40-byte key and its cache's root, SHA-256 and size, every node's signature | charon |
| `caches/<0xkey>.ssz` | each validator's public cache | charon |
| `participation.json` | a fresh restart-barrier mark: a new cluster's first start needs no recovery wait | charon |
| `validator_keys/keystore-<i>.json`, `keystore-<i>.txt` | validator i's encrypted share and its password | the validator client only |

- **Published only after agreement.** The ceremonies write into `.keygen/`. Once every operator signed the same lock,
  `publishOutput` moves the caches, writes the lock and the mark, and publishes the keystores through
  `.validator_keys.staging/` in one rename, then removes `.keygen/`. A failed ceremony leaves no `validator_keys/`, so
  a VC that loads every keystore in that directory can't activate the keys of an unsuccessful ceremony.
- **charon derives its combiner from the lock** (`OpenCombiner`): the key, the shape, the ranges of the key plan and
  the cache digests. tlxmss checks the cache's header against them, so a lock whose plan differs from the cache is
  refused at the open, not later as failing proofs.
- **Secrets outside charon's files.** `CheckNoSecrets` fails if a keystore, a password or a leaf record is readable
  under a directory. `charon run` doesn't call it yet (step 5): on the whole data dir it would refuse the default
  layout, where `validator_keys/` sits in `.charon/` readable by the same user, so where it applies is still open.
- **Leaf 0's one-off files.** The ceremony and the dealer provision each share's one-off record, bound to the lock by
  its sidecar, and the precomputed round 1 of the one-off region, in `validator_keys/one_off/keystore-<i>/`, for the
  EIP-8483 proof of possession of a migrating BLS validator at leaf 0 (`charon create registration`).

## Files

- `dealer.go`: the trusted dealer.
- `oneoffs.go`: the one-off records, the precomputed round 1 and the sidecar.
- `config.go`, `run.go`: the command, definition/lock loading, p2p setup and the ceremony loop (one ceremony per
  validator, sequentially).
- `sync.go`: the dkg/sync session of the run.
- `transport.go`: the `/charon/dkg/tlxmss/0.1.0` libp2p protocol carrying the opaque tlxmss frames.
- `locksig.go`, `lock.go`: the lock signature broadcast and the experimental v2.0.0 PQ cluster lock.
- `check.go`, `estimate.go`: `charon alpha test dkg` and its ceremony time model.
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
