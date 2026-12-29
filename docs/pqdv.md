# Post-quantum distributed validators (branch `oisin/pqdv`)

This branch makes charon a distributed validator middleware for **leanXMSS**, the hash-based signature of
post-quantum Ethereum (Izar). Four operators jointly produce a **standard leanXMSS
signature**, which the unmodified verifier accepts. Each validator client holds one key share. charon combines only
public data and never holds a share at runtime.

It is research code with no security audit. Don't use it with real funds.

## Is charon ready for post-quantum Ethereum?

Yes: distributed validators carry over, and charon's duty path already runs with leanXMSS. The shape doesn't change.
QBFT agrees on the duty data as it does for BLS. Each operator's validator client holds one key share. charon combines
the partials into one standard leanXMSS signature, which clients verify like a solo validator's.

What runs on this branch today:
- **Keys without a dealer.** `charon alpha pq dkg` makes threshold leanXMSS keys over charon's own p2p. Every link
  uses hybrid post-quantum TLS (X25519MLKEM768).
- **Signing within the slot.** Round 1 of the two-round PRAWNS scheme rides on the QBFT COMMIT messages, so a PQ duty
  needs one partial-signature exchange after agreement, as a BLS duty does.
- **A real PQ validator client.** `silver-vc --distributed`, on our fork of Silver (an Izar client), attests through
  charon's validator API in the [readiness test](pqdv-readiness.md). charon and Silver compute the same signing roots.
- **Faults.** In the same test, a node restarting mid-duty and a node offline for an epoch cost no attestation, and
  no leaf is opened for two roots. If one operator's VC sends bad round-1 shares, charon forms the randomness from the other operators'
  COMMITs and reports that operator, so the duty stays on the fast path (design log 25).
- **Around the duties:**
  - registration and deposit tooling for EIP-8483 and Izar;
  - the signer interface, proposed upstream as
    [remote-signing-api#40](https://github.com/ethereum/remote-signing-api/pull/40) and
    [keymanager-APIs#101](https://github.com/ethereum/keymanager-APIs/pull/101).

**Performance fits the slot, with seconds to spare.** Sources are in [Measured performance](#measured-performance).
- **With real PQ validator clients, the signature is combined a few hundred milliseconds into the slot.** All four
  nodes ran `silver-vc --distributed` in the [readiness test](pqdv-readiness.md#with-a-real-silver-vc-acceptance-1)
  (3-of-4, 8 s slots, a mid-duty restart and an epoch with a node offline). Results:
  - every attestation was combined;
  - the combined signature landed at 835 ms from slot start at the median, about 0.1 s after the decision, because
    Silver signs when the block arrives.
- **The worst case is a round-1 leader that's offline,** for PQ and BLS alike. QBFT then decides about a second later
  in round 2. Even then the signature lands far inside the deadline:
  - at 8 s slots, 3.20 s against 4.4 s;
  - at 12 s slots, with mock VCs that wait for the attestation due time, 4.26 s against 6.6 s (median 3.10 s).
- **Against BLS: about 30 ms more on the hot path, which is indistinguishable at slot scale.** It isn't faster end to
  end. Once the VC has the data:
  - a PQ DV attestation takes about 53 ms at 35 ms RTT, against about 22 ms for a BLS DV;
  - at 140 ms RTT it's about 105 ms against 74 ms.
  - Verification is lighter for PQ (0.04 ms against 1.16 ms); signing and combining are heavier.
  - Measured on one AMD Ryzen 5 3600 on 12-29, medians of 3 runs, from pqdv's
    [costs](https://github.com/ObolNetwork/pqdv/blob/main/docs/costs.md#signing-in-a-slot).

  ![An attestation's hot path: solo BLS, a BLS DV and a PQ DV](fig/hot-path-pq-vs-bls.svg)
- **CPU per signature:**
  - about 24 ms for a validator client's first quorum (randomizer search and durable leaf record), and 0.15 ms for
    each further quorum at the same leaf;
  - about 10 ms for charon to combine;
  - 0.04 ms to verify.
  - These are from a loaded desktop CPU; quieter runs gave 16–18 ms and 8–9 ms.
- **Bandwidth:** a partial is 2,264 B, against 96 B for BLS. A duty sends one or two partials to each peer, a few KB.
- **The work is bounded.** Izar caps the attesting set at 8,192 validators an epoch, so the whole network makes about
  256 attestations a slot, and a node signs for each of its validators at most once an epoch.
- **At 12 s slots and 140 ms RTT** (*derived*): 140 ms is the slow tail of Obol's mainnet clusters; most large ones
  have median peer RTTs of 14–38 ms. A duty finishes about 0.1 s after the VC asks:
  - the VC signs (about 24 ms);
  - the partials take one hop (about 70 ms);
  - charon combines (about 10 ms).
- **At 1,000 validators on one node** (*derived*): about 31 duties a slot. That's about 0.8 s of CPU at the VC and
  0.3 s in charon per 12 s slot, spread over cores.
- **Memory and disk**, per 3-year key at 3-of-4. These are computed from the structure sizes in
  [costs](https://github.com/ObolNetwork/pqdv/blob/main/docs/costs.md), not measured on a running node.

  | | Today (unoptimised) | Planned | Further option |
  |---|---|---|---|
  | charon RAM | ~29 MB: tree levels 12.5 MB, commitments 6.2 MB, proof tree 10 MB | ~6 MB, with the tree levels and proof tree memory-mapped | KBs, with the commitments on disk too |
  | charon disk (public cache) | ~1.5 GB, read in order at 4.8 KB an epoch | shrinks over the key's life as records behind the current epoch are pruned: ~0.75 GB on average | an epoch-ahead window on local disk (a week is ~8 MB), the rest fetched from peers or cold storage and checked against the cache's SSZ root |
  | VC or signer | no cache; 20 B commitments with proofs | the same | the same |
  | 100 keys on one charon | ~2.9 GB RAM, ~150 GB disk | ~0.6 GB RAM, ~75 GB disk on average | under 0.1 GB RAM, ~1 GB disk |

  Shorter key lifetimes scale all of these down; an 8-week devnet key's cache is 80.6 MB. Only keys with live
  validators need to be loaded.

**The heavy cost is key generation,** once per key and before the key signs anything. A 3-year key sends about
440 GB per operator at 3-of-4, roughly 31 minutes at 1 Gbps on low-latency links. Three things cut it:
- shorter key lifetimes;
- consolidation entries, so one key covers many validators of one withdrawal address;
- key rotation (EIP-8581, Draft).

**What remains:**
- `charon run` wiring: the PQ scheduler, deadlines and broadcast. The duty path itself is built.
- A multi-host devnet, over real links and against a real beacon node.
- Proposals and PTC.
- Round timers that scale with the slot, in case slots shorten.
- Shapes beyond 3-of-4, which are limited by key generation's security bound, not by performance.
- A security audit.

## How it works

Threshold signing uses the hash-only instantiation of
[PRAWNS](https://eprint.iacr.org/2026/2142) (Boneh et al., 2026). The work happens in a dealerless key ceremony that
computes every hash-chain value jointly and publishes it masked. Signing then takes two cheap steps:

1. **Randomness.** Each VC posts randomness shares for next epoch's duties. The shares ride on charon's consensus
   COMMIT messages, so the combined randomness ρ only exists once the cluster has locked the duty data.
2. **Opening.** Each VC checks ρ, records the leaf durably, and submits a partial through the usual submit endpoint.
   charon combines the partials with the public cache, verifies the result and publishes a standard signature.

The threshold leanXMSS library behind it, [**tlxmss**](https://github.com/ObolNetwork/tlxmss) (Rust), is an experimental
research implementation, open source under MIT or Apache-2.0. For production we may adopt Project Eleven's upcoming
[Strongpoint MPC](https://research.projecteleven.com/articles/introducing-strongpoint-mpc) library, which we're
exploring, or another implementation. Design write-ups, costs and figures are in [ObolNetwork/pqdv](https://github.com/ObolNetwork/pqdv).
The design is explained for a wider audience in
[Distributed validator middlewares and post-quantum signatures](https://ethresear.ch/t/distributed-validator-middlewares-and-post-quantum-signatures/26391)
on ethresear.ch.

## Status

| Area | State |
|---|---|
| `charon alpha pq dkg`: dealerless ceremony over charon's p2p, from a cluster definition or lock | works |
| `charon alpha pq test`: per-peer connectivity, RTT, throughput, hybrid transport, ceremony time estimate | works |
| Deterministic leaf layouts `gasper-v0` and `orbit-v0` (core or orbit role) in `eth2util/dvlayout`, `--pq-layout`, `--pq-role` | works; signing uses the epoch-indexed attestation leaves (gasper-v0, orbit-v0 core) |
| leanXMSS at leanVM bindings-v0.26.0, the ethereum/lean-xmss format (`P ‖ root` keys, big-endian leaf index, context `leanXMSS:160-v1`): 40 B keys, messages and VRF roots, 20 B shares and ρ, 2,264 B signatures; v0 key formats | works |
| Hybrid post-quantum transport: TLS 1.3 with X25519MLKEM768 on all p2p (always, no flag: no Noise, no QUIC, no classical fallback). Released charon already negotiates X25519MLKEM768 on TCP and QUIC through Go's TLS defaults, with Noise as a fallback | works; peer identities are still secp256k1 |
| Attester signing path, 3-of-4, in an in-process cluster test | works |
| Readiness test: 32-slot epochs on the wall clock with gloas timing, a restart and an offline node ([readiness](pqdv-readiness.md)) | works, in process, with mock VCs or real `silver-vc --distributed` clients (`-pq-silver-vc`): all four nodes on Silver passed on a 6-core host (12-29), and at 12 s slots with mock VCs |
| Combining from public data only: charon opens the cache and the keystore's clear fields, never a password or share | works |
| Randomness released only for validators in the decided value; rho from the decided round's COMMITs (also those outside the certificate), else no selection and the duty is missed: no post-decision round 0 (design log 27) | works |
| One deadline per duty; late signatures are never published | works |
| Restart safety: persisted participation fence and observer mode for PQ duties | works |
| One-off files at key generation: each share's one-off records provisioned (`one_off_records/<operator>/`), the round 1 of every one-off leaf precomputed among the first t operators (`one_off_rho.json`, tlxmss's dealer format), and a sidecar binding the records to the lock and its chain (`charon-one-off.json`) | works |
| Key origin in the lock: `origin: dealer` for a trusted dealer's keys, inside the lock hash; import paths state the origin they expect (`ImportDealer`, `--dealer`) and tlxmss gets it in the pin | works |
| Trusted dealer: `charon create cluster --pq --dealer`, keys unbound by default (`--pq-deposit-contract` with `--pq-enable-dormant-one-offs` signs bindings) | works, for disposable keys |
| One-off signing: `charon alpha pq deposit sign`, `fetch`, `prepare`, `combine`, `charon create registration`; files and stubbed API, no override for keys of the ceremony or the dealer | works; the p2p ceremony is a stub; deposit bindings (leaf 1) are dormant and need `--enable-dormant-one-offs` |
| `charon alpha test registration`: checks a registration or deposit before anyone sends it (`--request registration`, `consolidation`, `izar-deposit`, `deposit`), and a `keygen` group that runs one operator's ceremony work, measures the link and estimates a key's time | works; never sends anything |
| Leaf-record interchange as EIP-8559 files | tlxmss exports and imports them (`tlxmss signing-protection`); charon's tools don't write them yet |
| Carrier hardening: `no-store` on every response, explicit rejection of malformed PQ submissions. The PQ routes ride the normal validator API listener, which, as for BLS, must not be exposed beyond the VC (selections aren't scoped per caller) | works |
| Validator lookups and attester, proposer and PTC duties for the VC with 40-byte keys (`validatorapi.WithPQ` with a `PQDutySource`): the cluster's validators only, entries as the beacon node wrote them, no proposer or PTC duty (charon doesn't run them as PQ DV duties yet); a replay of silver-vc's requests passes | works, asking the beacon node per call (`NewPQBeaconDuties`) until the PQ scheduler exists |
| Izar beacon API shapes: Silver's answers as fixtures (`testutil/beaconmock/testdata/izar`), `eth2util/pqapi` (validators by 40 B key or index, attester, proposer and PTC duties, the leanXMSS attestation submit; `Eth-Consensus-Version` from the spec), and the beaconmock's Izar routes and event stream (`WithIzarHTTP`) | works; tested against the fixtures, which host captures of a running node will confirm |
| charon's startup against an Izar beacon node (`TestIzarStartup`): Heze and Izar in the fork schedule (`ForkAt`, `ConsensusVersion` "izar"; go-eth2-client objects stay Gloas-shaped), an active fork unknown to charon is an error, and the event subscription drops topics the beacon node refuses (Silver serves no `chain_reorg` or `block_gossip`) and keeps `head` mandatory | works against the fixtures and the Izar beaconmock; `charon run` itself isn't wired for PQ yet |
| `charon run` wiring, a devnet | not yet; real VCs (Silver, on all four nodes) run against charon in the readiness test |
| Proposer, PTC, proposer preferences, aggregation | not yet |
| VC test vectors and conformance harness | planned |

The supported shapes are 3-of-4 (one fault) and 2-of-3 (testing). 5-of-7 is refused for now. The limit is key
generation's security: with 3 corrupt operators of 7, one signing term's holders can all be corrupt. Signing cost
barely grows with n, since QBFT is the same as for BLS and charon combines t partials.

## Measured performance

Measured unless marked *derived*. Here, "one host" means one 12-core machine running every node in process.

| What | Number | How and where |
|---|---|---|
| VC request → combined signature | ~110 ms (p50) | readiness test, 3-of-4, 32 validators, 8 s slots, one host, 2026-12-21 ([readiness](pqdv-readiness.md#measured)) |
| Combined signature, from slot start | 2.11 s p50, 3.22 s max; deadline 4.4 s | same run, including a mid-duty restart and an offline node |
| Same, with real `silver-vc` clients on all 4 nodes | 835 ms p50, 3.15 s p95, 3.20 s max; 0 VC duty failures | readiness test with `-pq-silver-vc -pq-silver-nodes=4`, AMD Ryzen 5 3600 (6 cores), 2026-12-29. Silver signs when the block arrives |
| Same, with a real `silver-vc` on node 0 only | 2.12 s p50, 3.34 s max | same host and date (control) |
| Combined signature from slot start, 12 s slots (mock VCs) | 3.10 s p50, 4.16 s p95, 4.26 s max; deadline 6.6 s. Decided 1.07 s p50, 4.03 s max | readiness test with `-pq-slot-duration=12s`, AMD Ryzen 5 3600, 2026-12-29 |
| QBFT decision, from slot start | 739 ms p50 (head event at 667 ms) | readiness test, 2026-12-21 |
| VC round 2, first quorum, with the durable leaf record | 24.3 ms p50 (16–18 ms on quieter runs: 46 ms p95, 81 ms max) | tlxmss `signing_step_timings` (`cargo test --release --lib signing_step_timings -- --ignored --nocapture`), 3-of-4, 64 leaves, AMD Ryzen 5 3600 shared with other jobs, NVMe, 2026-12-29, medians of 3 runs |
| Each further quorum at the same leaf | 0.15 ms p50 (no second leaf-record write) | same |
| charon combine from public data | 10.5 ms p50 (8–9 ms on quieter runs: 37 ms p95, 71 ms max) | same |
| Round-1 share; combining ρ | ~2 µs; ~1 µs | same |
| Verify (leanVM verifier) | 0.04 ms (BLS: 1.16 ms) | same; BLS from charon's `tbls` (herumi) benchmark on the same CPU |
| Hot path once the VC has the data, PQ DV against BLS DV | ~53 ms against ~22 ms at 35 ms RTT; ~105 ms against ~74 ms at 140 ms (*derived* from the rows above and one network hop) | [pqdv costs](https://github.com/ObolNetwork/pqdv/blob/main/docs/costs.md#signing-in-a-slot) |
| Partial, signature | 2,264 B each (BLS: 96 B) | leanVM bindings-v0.26.0 |
| charon RAM per loaded key | ~29 MB for a 3-year key; ~6 MB planned | sizes of its tree levels, commitments and proof tree ([costs](https://github.com/ObolNetwork/pqdv/blob/main/docs/costs.md)) |
| Public cache on disk | 4,820 B per leaf: 80.6 MB for an 8-week devnet key, ~1.5 GB for a 3-year key | same |
| Key generation traffic | 1.42 MB per leaf per operator at 3-of-4 | tlxmss bench ([costs](https://github.com/ObolNetwork/pqdv/blob/main/docs/costs.md)) |
| Key generation time, 3-year key | ~31 min at 1 Gbps and 3–15 ms RTT, ~1 h at 35 ms (*derived* from measured runs) | same |
| PQ DKG of the test's 32 keys | 34 s | readiness test |
| Duty at 12 s slots, 140 ms RTT, after the VC asks | ~0.1 s (*derived* from the rows above) | [above](#is-charon-ready-for-post-quantum-ethereum) |

Not yet measured: multiple hosts, real network links, a real beacon node, all four nodes on Silver at 12 s slots,
mainnet-sized keys loaded in charon, and proposals.

## Roadmap

The consensus target is moving. Orbit (EIP-8558: a capped attesting set of a core and an orbit, Gasper with
leanXMSS, no aggregation) is now part of Izar in consensus-specs v1.7.3 (f6c55716, 12-23), which supersedes the
`pq-orbit` branch; orb-devnet-1 runs it from genesis. The gasper `pq` branch this work started from is unchanged. See
[consensus-specs v1.7.3](#consensus-specs-v173) for what changed for us. We'll follow whichever runs first, in roughly
this order:

1. **Layouts named after their consensus.** Done: `dv-v1` is now `gasper-v0`, and `orbit-v0` is ported from tlxmss:
   - fixed one-off leaves: the proof of possession at 0, the deposit binding at 1 and the exit at 2 (both dormant at
     v1.7.3), spares to 15 (255 in `gasper-v0`);
   - epoch-indexed attestations for core validators;
   - a planned attestation class (class 4) for orbit validators, whose set is fixed one epoch ahead: at the start of
     epoch E for E + 1. At the fork the upgrade epoch and the next are drawn late, so round 1 for them runs just in
     time or the duty is skipped;
   - no aggregation class.

   Each class covers a default count of leaves that scales with the key's lifetime: 16,384 for 3 years, 1,024 for the
   devnet lifetime of 12,600 epochs. A devnet `orbit-v0` key is then 16,712 leaves (a `gasper-v0` one 16,952), and its
   ceremony sends about leaves × 1.42 MB = 23.8 GB per operator at 3-of-4
   ([sizes](../dkg/pq/README.md#ceremony-size)). Izar at v1.7.3 has `CORE_SIZE` 7,168 and `ORBIT_SIZE` 1,024, 8,192
   attesters an epoch, which sizes the PTC class.

   Still to do: charon signing the orbit role's planned attestations, and wiring the counters of the planned and
   just-in-time classes (`Layout.Plan`, `Layout.Allocate`) into the duties that QBFT decides.
2. **Signature parameters.** Done for leanVM bindings-v0.26.0 (5693a0f, spec pin lean-xmss 3b90ffe, 160-bit
   leanXMSS, `N = 20`, `V = 80`, keystore and cache scheme `leanxmss-threshold-prawns-v0`): the format of
   ethereum/lean-xmss and of the EIP-8483 contracts of sys-asm#62 (merged at f5e68060). The key is `P ‖ root`, the
   leaf index is 4 bytes big-endian at the start of the signature, the signed context is `leanXMSS:160-v1`, and the
   cache's parameter set is `leanXMSS:160-v1:h32w4T160` (cache header `105 + 16r` bytes), so a cache of the 0.24
   format is refused. Sizes are unchanged since 0.24. Registration tooling passes a signature through as produced. The formats stay v0,
   without migrations, until a key runs on a public devnet; a later pin changes them again.
3. **The fork's types and duties in charon:** blocks, attestations and PTC with XMSS signatures; a scheduler that
   follows the attesting set; round timers checked against the new slot timing.
4. **Registration tooling before the fork.** For each cluster:
   - the EIP-8483 proof of possession (the deposit binding and a pre-signed exit are dormant at v1.7.3);
   - consolidation entries, so that validators sharing a withdrawal address need one key ceremony between them. A
     consolidating source needs no leanXMSS proof of possession and burns no leaf of the target's key
     (consensus-specs #5987, EIP-8483 PR #12927), so the only fan-in limit is EIP-8483's per-target cap.

   Built on this branch (experimental, `pq` build tag): one request and partial format for one-off signing,
   as files carried between cold machines or through the Obol API (stubbed until it has endpoints); the synchronous
   p2p ceremony is a stub. `charon alpha pq deposit sign|fetch|prepare|combine` sign the EIP-8394 deposit binding at
   leaf 1, as ethereum/EIPs#12968 revises EIP-8394 (EIP-8205 was declined and is gone). Leaf 1 is dormant at
   consensus-specs v1.7.3 (Izar deposits are unsigned), so they refuse a binding without `--enable-dormant-one-offs`; `charon create registration`
   signs the EIP-8483 proof of possession at leaf 0:
   - all shares on one cold machine: `charon alpha pq deposit sign --offline --validator-private-keys ks0,ks1,ks2`
     signs with each share and combines locally;
   - separate cold machines, one round trip: `prepare` writes `request.json` (with each key's ρ from its
     `one_off_rho.json`), each machine runs `sign --offline --request` and writes `partial-N.json`, and `combine`
     checks everything against the lock.

   Output files follow ethstaker-deposit-cli's names and contents (`pq_registrations/pq_registration_data-<timestamp>.json`
   for EIP-8483, `deposits/deposit_data-<timestamp>.json` for EIP-8394). By default `deposit sign` requires each
   share's one-off record next to its key, bound to the lock's chain, and refuses while a running duty signer holds
   the records directory; `--unsafe-risk-key-leakage` lifts these checks, for keys made by neither the key ceremony
   nor the dealer. The EIP-8559 file per share is still to do.

   `charon create cluster --pq --dealer` is a trusted dealer for disposable keys: it calls tlxmss `tlxmss_deal` per
   validator and writes every operator's node directory (p2p key, keystores, caches, the one-off files below and a PQ
   lock whose keys say `origin: dealer`, signed by every node key). The keys are unbound by default;
   `--pq-deposit-contract` with `--pq-enable-dormant-one-offs` signs each binding at creation. Every command that loads a dealer's lock needs `--dealer`,
   and refuses a ceremony's lock with it.

   The one-off files: the key ceremony leaves the same ones as tlxmss's trusted dealer. After the
   ceremonies each operator provisions its share's leaf records in `validator_N/one_off_records/<operator>/` (in the
   VC's `pq-validator-keys/` tree once the lock is agreed), the
   first t operators broadcast their round-1 parts of every one-off leaf (a fixed quorum, under a context of the
   definition, key and leaf), and every operator combines and writes `validator_N/one_off_rho.json` through tlxmss,
   which checks each ρ against its commitment. Once the lock is signed, a sidecar `charon-one-off.json` binds the
   records to the lock hash and fork version. A fresh key's first one-off then needs no override, and cold signing is
   a single pass. This needs tlxmss #6 (`tlxmss_signer_one_off_leaves`,
   `tlxmss_signer_write_one_off_rho`), merged.
   
   Unregistered validators are exited at the fork, and a ceremony takes hours, so this has a deadline.
5. **`charon run` wiring and a devnet,** with a PQ-capable validator client and kurtosis configs.

## consensus-specs v1.7.3

v1.7.3 (f6c55716) is the base of orb-devnet-1. What changed for this branch, against the `pq-orbit` eda0e51e it
followed:

- **Orbit is in Izar.** The attesting set (`get_attesting_set`, `CORE_SIZE` 7,168, `ORBIT_SIZE` 1,024,
  `ATTESTING_SET_EPOCHS` 3), the PTC, the signing root padding and the signing functions are unchanged, so
  `orbit-v0` keeps its name and leaves; only the spec it cites changes. `MAX_EFFECTIVE_BALANCE_IZAR` is 8,192 ETH.
- **No EIP-8205 preregistrations** (#6056) and **no voluntary exits** (#6069): a validator exits with a full-exit EL
  withdrawal request from its execution address, which needs no validator signature. The Izar validator record keeps
  an `execution_address` and a `max_effective_balance`, not withdrawal credentials.
- **Izar deposits are unsigned.** The deposit's 48 B `pubkey` is `0x00×8 ‖ XMSS key`, its 96 B `signature` field holds
  the VRF root and 56 zero bytes, and the CL checks no signature. The last 20 bytes of the withdrawal credentials
  become the execution address; bytes 1 and 2 can set the sweep threshold in whole ETH, little-endian (below 32 or
  above 8,192 it is 8,192). A `0x00` prefix creates no validator, and a deposit to a key already in the registry tops
  it up. Beacon APIs may show the key as 40 B or as the padded 48 B; tooling accepts both.
- **One-off leaves 1 and 2 are dormant.** Leaf 1 (the deposit binding, now EIP-8394 as ethereum/EIPs#12968 revises it)
  has no CL consumer; its only consumer would be that draft's EL key registry, which is open and may fall outside
  Hegotá. Leaf 2 (exit) has no consumer on the Izar line. Both stay reserved, and the key ceremony still precomputes
  their round 1, but nothing signs them unless dormant one-offs are enabled with an explicit flag marked "no
  consensus consumer yet" (`dvlayout.OneOffKind.Dormant`, `ErrDormantOneOff`). Leaf 0, the EIP-8483 proof of
  possession, stays live. The gasper `pq` line is unchanged.
- **Unsigned deposits bring back front-running and reorg risk.** With no signature and no preregistration, nothing
  binds a key to its withdrawal credentials before the first deposit lands. Anyone who sees a deposit for a key in the
  mempool can send a cheaper one with their own credentials first, and the victim's deposit then tops up the
  attacker's validator; a reorg that drops the first deposit opens the same race again. Our tooling mitigates this:
  - **private submission:** send deposits through a private transaction RPC or builder, never the public mempool
    (charon never sends a transaction; its checks say so);
  - **wait for finality:** fund a new key with a small first deposit, and send the rest only once that deposit is
    finalized and the beacon node shows the key with our execution address;
  - **refuse to deposit to keys we didn't fund:** `charon alpha test registration --request izar-deposit` fails a key
    that the beacon node already knows, or has pending, with another execution address, so a top-up never lands on
    someone else's validator, and warns while the key's first deposit is not finalized. It also builds and writes the
    unsigned deposits (`--write`).

  The "blank keys now, addresses later" flow is safe only once a binding exists again (EIP-8394-rev or similar).
- **sys-asm.** charon's EIP-8483 constants (proof-of-possession domain, fee, verifier address and ABI length,
  little-endian sweep threshold) follow sys-asm 38c6ece0, the orb-devnet-1 pin. sys-asm#64 (hegota-devnet-2) changes
  them: split validator and builder PoP domains, no fee, a big-endian sweep threshold in calldata and new addresses.
  We follow it when a devnet pins it.

## Wishlist

- **Keys made by a dealer from an existing key:** `charon create cluster --pq --dealer` deals fresh keys today; an
  owner moving an existing validator into a DV is still to do. The artifacts and VC code are the same as after a DKG.
- **More duties:** proposals and payload envelopes, PTC, proposer preferences.
- **VC test vectors and a conformance harness,** so a validator client team can check its DV mode without running a
  cluster.
- **A second threshold scheme** behind an `Eth-DV-Scheme` header, if it fits the same two phases: a part prepared ahead,
  and partials that combine from public data.
- **A decision witness:** the VC checks the cluster's signed COMMITs itself, so even a compromised charon can't make it
  sign a different root.
- **Post-quantum peer identities,** to go with the post-quantum transport.
- **Liveness polish:** charon fetching a missing quorum's partials itself, and packing the quorums most likely to
  complete.

## VC interface (draft)

- `POST /eth/v1/validator/distributed_validator_selections`: the VC posts randomness shares for next epoch's duties:
  20 B per quorum containing the operator, for each QBFT round 1..K (round r at index r-1; the round-1 contexts keep
  their round numbers). At 3-of-4 with K = 3 that is 20 × 3 × 3 = 180 B per attestation, 489 B of JSON per entry. The reply (200, or 400 next to the failures) has `data`, one result per
  entry in request order with the leaf's commitment `c_e` and its SSZ proof against the cache's `hash_tree_root`,
  which every node signs in the lock (`cache_root`). It is filled whenever the leaf is the agreed one and in the key's
  ranges, including duplicates, late entries and a refetch (the same entry posted again, identical: a duplicate, never a
  late share stored), and is 532 B per
  entry for an eight-week key, 660 B for three years. The VC opens its keystore without the cache, verifies each proof
  before round 2, and refetches a missing one at most twice per (key, leaf). Proofs never travel in headers.
- An `Eth-DV-Selections` response header on duty data, such as `attestation_data`, carries the leaf, ρ (20 B) and the
  signing quorums. An entry is about 130 B at 3-of-4 (a 7-digit validator index, an 8-digit leaf, three quorums), so a
  4 KiB header, with the 40 B signing root it also carries, holds the selections of 30 validators of a slot and an
  8 KiB header 61.
- Partials go through the existing submit endpoints, marked so charon routes them to the PQ path. A partial
  (`PQ_PARTIAL_V1`) fills the 2,264 B of a leanXMSS signature: a 16 B header with the marker, then per quorum a 2 B
  bitmask and 20 B for each of the m opened chains. That fits 3 quorums for m ≤ 37, 2 for m ≤ 56 and 1 above; m is
  about 46 on average (27 to 80), so a partial usually carries 2 of the 3 quorums of a 3-of-4 operator.
- Each round-1 share is masked under a context the signer derives itself: `SHA-256("threshold-leanxmss/v1" ‖ group
  key (40 B) ‖ u8(type code, 1 = attestation) ‖ u64le(slot) ‖ u32le(QBFT round))`, the generic tag of the
  remote-signing-api and distributed-validator-specs drafts (`eth-dv/prawns/round1/v1` before 2026-12-26, so shares of
  the two tags don't combine).
- The signed message is the 32 B signing root padded with 8 zero bytes, as the Izar specs'
  `compute_signing_root` returns it (consensus-specs v1.7.3).

The keystore for one operator's share is a draft ERC:
[ObolNetwork/ERCs#1](https://github.com/ObolNetwork/ERCs/pull/1). The signer side is drafted upstream:
[remote-signing-api#40](https://github.com/ethereum/remote-signing-api/pull/40) (leanXMSS types and the two threshold
phases), [keymanager-APIs#101](https://github.com/ethereum/keymanager-APIs/pull/101) (leanXMSS keystores, leaf history
in `slashing_protection`) and the DV profile in
[distributed-validator-specs#17](https://github.com/ObolNetwork/distributed-validator-specs/pull/17).

## Code map

| Path | What |
|---|---|
| `dkg/pq/` | the key ceremony, lock output and preflight ([README](../dkg/pq/README.md)) |
| `core/pqdv/` | the signing component: shares, ρ, partials, combining, fences |
| `core/consensus/qbft/` | randomness shares on COMMIT, observer mode after restart |
| `core/consensus/timer/` | round-timer lead times used by the restart fence |
| `core/validatorapi/` | the selections endpoint, header and PQ submit routing |
| `eth2util/dvlayout/` | the `gasper-v0` and `orbit-v0` leaf layouts |
| `p2p/hybrid.go` | the hybrid post-quantum TLS transport |
| `testutil/validatormock/pqattest.go`, `testutil/beaconmock/pqorbit.go` | the mock PQ VC and Izar (core and orbit) duties for the readiness test |

## Build and test

The PQ code links the tlxmss static library through cgo behind the `pq` build tag. Without the tag, charon builds and
behaves as usual. Build tlxmss from `main` (edc54be or later, which has the dry run that `charon alpha test registration
--groups keygen` uses); its `include/tlxmss.h` must match `dkg/pq/tlxmss.h`.

```sh
export TLXMSS_LIB_DIR=/path/to/tlxmss/target/release
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go build -tags pq -o charon .
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go test -tags pq ./dkg/pq/ ./core/pqdv/ ./eth2util/dvlayout/
```
