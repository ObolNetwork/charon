# Post-quantum distributed validators (branch `oisin/pqdv`)

This branch makes charon a distributed validator middleware for **leanXMSS**, the hash-based signature of
post-quantum Ethereum (Izar). Four operators jointly produce a **standard leanXMSS
signature**, which the unmodified verifier accepts. Each validator client holds one key share. charon combines only
public data and never holds a share at runtime.

It is research code with no security audit. Don't use it with real funds.

## What works today

charon demonstrates threshold leanXMSS attestations under an experimental Izar profile, in process and against mock
and real validator clients; not yet on a devnet. Distributed validators carry over, and the shape doesn't change.
QBFT agrees on the duty data as it does for BLS. Each operator's validator client holds one key share. charon combines
the partials into one standard leanXMSS signature, which clients verify like a solo validator's.

What runs on this branch today:
- **Keys without a dealer.** `charon create dkg` and `charon dkg` make threshold leanXMSS keys over charon's own p2p, into a v2 cluster lock. Every link
  uses hybrid post-quantum TLS (X25519MLKEM768).
- **Signing within the slot.** Round 1 of the two-round PRAWNS scheme rides on the QBFT COMMIT messages a node sends
  for a prepared value; ρ forms from the decided round's COMMITs, and the VC is served its selection only after the
  decision. A PQ duty then needs one partial-signature exchange, as a BLS duty does.
- **A real PQ validator client.** `silver-vc --distributed`, on our fork of Silver (an Izar client), attests through
  charon's validator API in the [readiness test](pqdv-readiness.md). charon and Silver compute the same signing roots.
- **Faults, in the tested scenarios.** In the same test, a node restarting mid-duty and a different node offline the
  next epoch cost no attestation, and no leaf is opened for two roots. Overlapping faults aren't tested yet. If one
  operator's VC sends bad round-1 shares, extra matching COMMITs can still complete a quorum when enough contributions
  arrive in time, and charon reports that operator (design log 25).
- **Around the duties:**
  - registration and deposit tooling for EIP-8483 and Izar;
  - the signer interface, proposed upstream as
    [remote-signing-api#40](https://github.com/ethereum/remote-signing-api/pull/40) and
    [keymanager-APIs#101](https://github.com/ethereum/keymanager-APIs/pull/101).

**Performance fits the slot, with seconds to spare.** Latency is quoted after the attestation kickoff, the due time
when a normal VC signs (3 s into a 12 s slot, 2 s into an 8 s one). Sources are in
[Measured performance](#measured-performance).
- **At 12 s slots (mock VCs), the combined signature lands about 0.1 s after the kickoff** at the median (97 ms), and
  1.24 s after it at worst, against a deadline 3.6 s after it (host run, 2027-01-01).
- **With real PQ validator clients, the signature is combined a few hundred milliseconds into the slot.** All four
  nodes ran `silver-vc --distributed` in the [readiness test](pqdv-readiness.md#with-a-real-silver-vc-acceptance-1)
  (3-of-4, 8 s slots, a mid-duty restart and an epoch with a node offline). Results:
  - every attestation was combined;
  - the combined signature landed at 835 ms from slot start at the median, about 0.1 s after the decision, because
    Silver signs when the block arrives.
- **In the tested scenarios, the tail is a round-1 leader that's offline,** for PQ and BLS alike. QBFT then decides
  about a second later in round 2. Even then the signature lands inside the deadline: about 1.2 s after the kickoff
  at 8 s and at 12 s slots, against 2.4 s and 3.6 s. Other failures aren't bounded by these runs.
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
- **Memory and disk**, per 3-year v2.0 key (246,560 leaves) at 3-of-4. These are computed from the structure sizes in
  [costs](https://github.com/ObolNetwork/pqdv/blob/main/docs/costs.md), not measured on a running node.

  | | Today (unoptimised) | Planned | Further option |
  |---|---|---|---|
  | charon RAM | ~23 MB: tree levels, commitments and proof tree | ~5 MB, with the tree levels and proof tree memory-mapped | KBs, with the commitments on disk too |
  | charon disk (public cache) | ~1.2 GB, read in order at 4.8 KB an epoch | shrinks over the key's life as records behind the current epoch are pruned: ~0.6 GB on average | an epoch-ahead window on local disk (a week is ~8 MB), the rest fetched from peers or cold storage and checked against the cache's SSZ root |
  | VC or signer | no cache; 20 B commitments with proofs | the same | the same |
  | 100 keys on one charon | ~2.3 GB RAM, ~120 GB disk | ~0.5 GB RAM, ~60 GB disk on average | under 0.1 GB RAM, ~1 GB disk |

  Shorter key lifetimes scale all of these down; an 8-week devnet key (31,360 leaves with its proposer, preferences
  and PTC ranges) has a 151 MB cache, and a 3-year mainnet-class key 2.45 GB (507,878 leaves) or 1.26 GB minimal. charon opens every lock validator's combiner at startup today; loading only
  live validators is planned.

**The heavy cost is key generation,** once per key and before the key signs anything. A 3-year key sends about
352 GB per operator at 3-of-4: the upload alone takes at least 47 minutes at 1 Gbps, and a host run with every
operator on one 6-core machine projects about 1.7 hours at 1 Gbps and 35 ms RTT (linear in leaves; a 16,384-leaf run
matched the projection within 6%). An 8-week devnet key sends about 18 GB, about 7 minutes at 500 Mbps. 100
three-year keys take days per cluster, and the ceremony runs validators one after another and can't resume yet.
Three things cut it:
- shorter key lifetimes;
- consolidation entries, so one key covers many validators of one withdrawal address;
- key rotation (EIP-8581, Draft).

**What remains:**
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
| `charon create dkg` / `charon dkg`: a v2 definition (`scheme: leanxmss`, `layout: orbit-v0`, `lifetime_epochs`) and its dealerless key ceremony over charon's p2p; charon v2 makes only leanXMSS keys (a BLS definition needs charon v1.x) | works |
| `charon alpha test dkg`: per-peer connectivity, RTT, throughput, hybrid transport, ceremony time estimate | works |
| Key plan from the definition and its network: `orbit-v0` anchored at the network's Izar fork epoch, the one-off leaves and an attestation window of `lifetime_epochs` from max(Izar epoch, epoch of the definition timestamp); before Izar is scheduled (or when it is later than the definition) the window starts at leaf 2^24; a custom network (the `--testnet-*` flags) has Izar at genesis, and charon run refuses a beacon node that schedules it elsewhere; the class ranges so the same keys can later propose and vote in the PTC: proposer and preferences sized by the network (mainnet-class for a pre-defined network, 378 each for 8 weeks; devnet for a custom one, 4,096 and 2,048) and a PTC window of one leaf per epoch from 2^31, unless the cluster chose `--minimal` (layout `orbit-v0-minimal`, no PTC); no overrides; charon run warns if a key's proposer class looks small for the live stake | works (`dkg/pq.KeyPlan`, `dvlayout.ClassRanges`, design logs 32, 42, 47 and 49) |
| Key lifetime and expiry: `charon create --key-lifetime` in y/m/d/h (default `3y`, stored as `lifetime_epochs`); `charon run` logs the keys' remaining lifetime at startup, exports `core_pqdv_key_remaining_epochs`, warns once at 90, 30, 7 and 1 days and at expiry (remedy: a new cluster and consolidation, or rotation once the spec adds it), and logs an error at most once per epoch per key when a key has no leaf left for a duty, which it skips (`core_pqdv_key_exhausted_total`) | works (design log 49) |
| One group VRF seed per key from the ceremony or the dealer, its tree over slots 0 to the end of epoch (definition epoch + 2 × `lifetime_epochs`) − 1; the root in the lock (`vrf_root`), the keystore and the registration's `pq_data`. No proposal signing yet | works (design log 32) |
| leanXMSS at leanVM bindings-v0.26.0, the ethereum/lean-xmss format (`P ‖ root` keys, big-endian leaf index, context `leanXMSS:160-v1`): 40 B keys, messages and VRF roots, 20 B shares and ρ, 2,264 B signatures; v0 key formats | works |
| Hybrid post-quantum transport: TLS 1.3 with X25519MLKEM768 on all p2p (always, no flag: no Noise, no QUIC, no classical fallback). Released charon already negotiates X25519MLKEM768 on TCP and QUIC through Go's TLS defaults, with Noise as a fallback | works; peer identities are still secp256k1 |
| Attester signing path, 3-of-4, in an in-process cluster test | works |
| Readiness test: 32-slot epochs on the wall clock with gloas timing, a restart and an offline node ([readiness](pqdv-readiness.md)) | works, in process, with mock VCs or real `silver-vc --distributed` clients (`-pq-silver-vc`): all four nodes on Silver passed on a 6-core host (12-29), and at 12 s slots with mock VCs |
| Combining from public data only: charon opens the cache and the keystore's clear fields, never a password or share | works |
| Randomness released only for validators in the decided value; rho from the decided round's COMMITs (also those outside the certificate), else no selection and the duty is missed: no post-decision round 0 (design log 27) | works |
| One deadline per duty; late signatures are never published | works |
| Restart safety: persisted participation fence and observer mode for PQ duties. A missing or unreadable mark waits until C + 3; a fresh mark found after the cluster's first possible duty waits out the epoch, once; a node started before genesis resumes at once (design logs 36, 40) | works for charon's own mark states. A stale but readable mark (a restored backup) resumes as normal, so the signer's rollback protection and exclusive ownership of each share need their own controls (DVTEE recovers on every start) |
| Output: charon's `cluster-lock.json`, `caches/<0xkey>.ssz` and a fresh `participation.json`; the VC's `validator_keys/keystore-<i>.json` and `.txt`, published in one rename after lock agreement, with each share's one-off record and leaf-0 round 1 in `validator_keys/one_off/`. charon derives its combiner's metadata from the lock, with no public keystore file | works (design logs 29, 31) |
| Cluster lock v2.0.0 (`cluster` package): the definition carries the scheme, layout and lifetime; each validator its 40-byte key, its VRF root and its cache's root, SHA-256 and size; every node signs the lock hash; `dkg_algorithm` (`leanxmss-dkg/1` or `dealer/1`) names the type of key ceremony, pinned into tlxmss so a keystore and its lock agree; the operators' signatures attest the terms and the completed ceremony (design log 41) | works (design log 29) |
| Trusted dealer: `charon create cluster` writes every node's v2 output, as in v1 | works |
| Migration registration: `charon create registration` pairs the v2 lock's validators with the v1 BLS lock's by order (`--bls-lock-file`) and signs each proof of possession at leaf 0; `sign`, `combine` and `fetch` under it carry a `--prepare` request between cold machines, as files or through the stubbed API; no override for keys of the ceremony or the dealer | works (design log 32); the p2p ceremony is a stub |
| `charon alpha test registration`: checks a registration or consolidation before anyone sends it (`--request registration`, `consolidation`), and a `keygen` group that runs one operator's ceremony work, measures the link and estimates a key's time | works; never sends anything |
| Leaf-record interchange as EIP-8559 files | tlxmss exports and imports them (`tlxmss signing-protection`); charon's tools don't write them yet |
| Carrier hardening: `no-store` on every response, explicit rejection of malformed PQ submissions. The PQ routes ride the normal validator API listener, which, as for BLS, must not be exposed beyond the VC (selections aren't scoped per caller) | works |
| Validator lookups and attester, proposer and PTC duties for the VC with 40-byte keys (`validatorapi.WithPQ` with a `PQDutySource`): the cluster's validators only, entries as the beacon node wrote them, no proposer or PTC duty (charon doesn't run them as PQ DV duties yet); a replay of silver-vc's requests passes | works, from the scheduler's cached view (`NewPQSchedulerDuties`) |
| Izar beacon API shapes: Silver's answers as fixtures (`testutil/beaconmock/testdata/izar`), the typed Izar client in our go-eth2-client fork (`spec/izar`, `api/v1/izar`: validators by 40 B key or index, attester, proposer (v2) and PTC duties, the leanXMSS attestation submit), served to the VC re-encoded from the typed answers, and the beaconmock's Izar routes and event stream (`WithIzarHTTP`) | works; tested against the fixtures, which host captures of a running node will confirm |
| charon's startup against an Izar beacon node (`TestIzarStartup`): Heze and Izar in the fork schedule (`ForkAt`, `ConsensusVersion` "izar"; go-eth2-client objects stay Gloas-shaped), an active fork unknown to charon is an error, and the event subscription drops topics the beacon node refuses (Silver serves no `chain_reorg` or `block_gossip`) and keeps `head` mandatory | works against the fixtures and the Izar beaconmock |
| `charon run` with a v2 lock: one assembly (`app/leanxmss`) of the scheduler, fetcher, QBFT with the commit attachment, dutydb, the validator API with the selections routes, parsigex, the combining component and bcast, which submits Izar single attestations | works; the readiness test assembles every node with it (design log 39) |
| A devnet | not yet; real VCs (Silver, on all four nodes) run against charon in the readiness test |
| Proposer, PTC, proposer preferences, aggregation | not yet |
| VC test vectors and conformance harness | planned |

Cluster shapes are listed in one table in pqdv:
[cluster shapes and security](https://github.com/ObolNetwork/pqdv/blob/main/docs/dv-architecture.md#cluster-shapes-and-security).
charon admits:
- 3-of-4: one Byzantine fault, with capacity for one unavailable operator (the budgets overlap). Demonstrated in the
  readiness test;
- 4-of-6: one Byzantine fault, capacity for two unavailable. The library's tests sign with every quorum; no
  integrated six-node run yet;
- 5-of-7: a target for two Byzantine faults, conditional on its restricted key-generation model, which needs a
  separate cryptographic sign-off. The library admits it from tlxmss `main`; no integrated seven-node run yet;
- 2-of-3, for tests.

Signing computation barely grows with n, since QBFT is the same as for BLS and charon combines t partials. Bytes do
grow: an operator is in 3 quorums at 3-of-4, 10 at 4-of-6 and 15 at 5-of-7, which scales its round-1 shares, partials
and the selections header.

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
| charon RAM per loaded key | ~23 MB for a 3-year key; ~5 MB planned | sizes of its tree levels, commitments and proof tree ([costs](https://github.com/ObolNetwork/pqdv/blob/main/docs/costs.md)) |
| Public cache on disk | 4,820 B per leaf: 151 MB for an 8-week devnet key (31,360 leaves), 2.45 GB for a 3-year mainnet-class key (507,878), 1.26 GB minimal (261,334) | same |
| Key generation traffic | 1.42 MB per leaf per operator at 3-of-4 | tlxmss bench ([costs](https://github.com/ObolNetwork/pqdv/blob/main/docs/costs.md)) |
| Key generation time, 3-year key | ≥47 min at 1 Gbps from the upload alone; ~1.7 h at 1 Gbps and 35 ms RTT (*derived*) | linear projection from host runs with every operator on one 6-core AMD Ryzen 5 3600, 2026-12-30: 4,096 leaves in 136 s at 500 Mbps, 16,384 leaves in 378 s at 1 Gbps (within 6% of the projection) |
| PQ DKG of the test's 32 keys | 34 s | readiness test |
| Combined signature after the attestation kickoff, 12 s slots (mock VCs) | 97 ms p50, 1.13 s p95, 1.24 s max; deadline 3.6 s after kickoff | readiness test with `-pq-slot-duration=12s`, AMD Ryzen 5 3600, 2027-01-01 |
| Duty at 12 s slots, 140 ms RTT, after the VC asks | ~0.1 s (*derived* from the rows above) | [above](#what-works-today) |

Not yet measured: multiple hosts, real network links, a real beacon node, all four nodes on Silver at 12 s slots,
mainnet-sized keys loaded in charon, and proposals.

## Roadmap

The consensus target is moving. Orbit (EIP-8558: a capped attesting set of a core and an orbit, Gasper with
leanXMSS, no aggregation) is now part of Izar in consensus-specs v1.7.3 (f6c55716, 12-23), which supersedes the
`pq-orbit` branch; orb-devnet-1 runs it from genesis. See
[consensus-specs v1.7.3](#consensus-specs-v173) for what changed for us. We'll follow whichever runs first, in roughly
this order:

1. **Leaf layout.** Done: `orbit-v0`, ported from tlxmss, is the only layout:
   - a one-off region, 0 to 15: the proof of possession at 0, the rest reserved with no signer;
   - epoch-indexed attestations for every key, core or orbit role: a validator signs its epoch's leaf only when it is
     selected. Orbit membership is fixed one epoch ahead, at the start of epoch E for E + 1. At the fork the upgrade
     epoch and the next are drawn late, so round 1 for them runs just in time or the duty is skipped.

   - the rare-duty ranges, so the same keys can later propose and vote in the PTC (only attestations are signed today):
     the proposer class (block and envelope) and proposer preferences, sized by the network (mainnet-class: 378 each
     for 8 weeks, 7,387 for 3 years; devnet: 4,096 and 2,048 for 8 weeks), and a PTC window of one leaf per epoch of
     the key, `2^31 + (e − start)`, for a key of any lifetime. A validator holds at most one PTC seat per epoch
     whatever `PTC_SIZE` (64 at v1.7.5) and the core size, so the window never runs out. `--minimal` leaves the PTC
     window out (layout `orbit-v0-minimal`): these validators won't take part in the PTC, which earns no rewards.

   An 8-week mainnet-class key is 25,972 leaves (13,372 minimal), a devnet key 31,360 (18,760 minimal); the attestation
   and PTC windows dominate ([sizes](../dkg/pq/README.md#ceremony-size)).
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
   - the EIP-8483 proof of possession, and `pq_data` = the key ‖ its VRF root;
   - consolidation entries, so that validators sharing a withdrawal address need one key ceremony between them. A
     consolidating source needs no leanXMSS proof of possession and burns no leaf of the target's key
     (consensus-specs #5987, EIP-8483 PR #12927), so the only fan-in limit is EIP-8483's per-target cap.

   Built on this branch (experimental, `pq` build tag): `charon create registration` takes the v2 lock (`--lock-file`)
   and the cluster's v1 BLS lock (`--bls-lock-file`), pairs their validators by order (the locks need as many
   validators and no repeated BLS key; nothing else links them), and writes ethstaker-deposit-cli's
   `pq_registrations/pq_registration_data-<timestamp>.json` for the withdrawal addresses to send. One request and
   partial format serves every transport; the synchronous p2p ceremony is a stub:
   - all shares on one cold machine: `charon create registration --validator-private-keys ks0,ks1,ks2` signs with
     each share and combines locally;
   - separate cold machines, one round trip: `charon create registration --prepare request.json` writes the request
     (with each key's ρ from its `one_off_rho.json`), each machine runs `charon create registration sign --offline
     --request request.json` and writes `partial-N.json`, and `charon create registration combine` checks everything
     against the lock (`fetch` does the same through the Obol API, stubbed until it has endpoints).

   By default signing requires each share's one-off record next to its key, bound to the lock's chain, and refuses
   while a running duty signer holds the records directory; `--unsafe-risk-key-leakage` lifts these checks, for keys
   made by neither the key ceremony nor the dealer. A custom network takes the `--testnet-*` flags. The EIP-8559 file
   per share is still to do.

   `charon create cluster` is a trusted dealer, as in v1: it calls tlxmss `tlxmss_deal` per validator and writes
   every operator's node directory in the v2 layout (design log 29), with a lock whose `dkg_algorithm` is `dealer/1`,
   signed by every node key. Commands read that field and print it; none refuses a lock for it (design log 41). Its
   output, like the ceremony's, carries each share's one-off record and the
   precomputed round 1 for leaf 0 in `validator_keys/one_off/keystore-<i>/` (design log 31).

   Unregistered validators are exited at the fork, and a ceremony takes hours, so this has a deadline.
5. **A devnet,** with a PQ-capable validator client and kurtosis configs. `charon run` serves a v2 lock (design log 39).

## consensus-specs v1.7.5 (orb-devnet-2)

orb-devnet-2 (genesis 2027-01-01, every fork including Izar at epoch 0) runs v1.7.5 plus one orbit-measurements
commit (`3da78e0f`) that sweeps the core size. Clients: Lighthouse, Prysm, Teku and Lodestar; Silver isn't on it.
What changed for this branch against v1.7.3:

- **Presets:** `CORE_SIZE` 5,120 (7,168 at v1.7.3; the devnet sweeps it between 4,096 and 19,456),
  `MAX_ATTESTATION_SIGNATURES_PER_BLOCK` 576 (1,024), orbit signatures per block 96 (128), PTC 64
  (`PTC_SIZE_IZAR`; Prysm's spec calls it `PTC_SIZE`). charon takes duties from the beacon node, so nothing here is
  computed by charon; the beacon mock and tests use the v1.7.5 numbers.
- **Unchanged for attestations:** the domains, `compute_signing_root`, `SingleAttestation`, `AttestationData`, the
  40-byte key (P ‖ root) and the VRF. A block's attestation signatures are ordered by attester index.
- **leanVM 0.27 keys are the same scheme.** All 317 signatures of a live orb-devnet-2 attestation verify with tlxmss's
  leanVM 0.26 verifier, and the block's randao VRF proof with the spec's check (tlxmss `tests/orb_devnet_2.rs`).
- **Prysm's validator records** omit `version` and carry `withdrawal_credentials`; our go-eth2-client fork decodes
  them (`izar` a9b8d8b).
- **Deposits:** v1.7.5 refunds the v1.7.3 unsigned deposit, and EIP-8394's signed deposit differs from charon's proof
  (above).

## consensus-specs v1.7.3

v1.7.3 (f6c55716) is the base of orb-devnet-1. What changed for this branch, against the `pq-orbit` eda0e51e it
followed:

- **Orbit is in Izar.** The attesting set (`get_attesting_set`, `CORE_SIZE` 7,168 at v1.7.3, `ORBIT_SIZE` 1,024,
  `ATTESTING_SET_EPOCHS` 3), the PTC, the signing root padding and the signing functions are unchanged, so
  `orbit-v0` keeps its name and leaves; only the spec it cites changes. `MAX_EFFECTIVE_BALANCE_IZAR` is 8,192 ETH.
- **No EIP-8205 preregistrations** (#6056) and **no voluntary exits** (#6069): a validator exits with a full-exit EL
  withdrawal request from its execution address, which needs no validator signature. The Izar validator record keeps
  an `execution_address` and a `max_effective_balance`, not withdrawal credentials.
- **Izar deposits were unsigned at v1.7.3, and v1.7.5 refunds them.** The v1.7.3 deposit (`0x00×8 ‖ XMSS key`, the VRF
  root in the signature field) is gone: consensus-specs #6128 and #6117 refund a legacy deposit to the execution
  address of `0x01`/`0x02`/`0xB0` credentials and discard it otherwise. charon no longer builds or checks it (the
  `--request izar-deposit` check and its writer are removed). Beacon APIs may show a key as 40 B (Prysm) or zero-padded
  to 48 B (Silver); tooling accepts both.
- **Signed deposits are back (EIP-8394, #6117 in v1.7.5), but charon's proof is an older draft.** `charon create
  deposit` signs, once at leaf 1, the 12-30 draft's proof over the chain id and the 108-byte configuration (key, VRF
  root, execution address, maximum effective balance) under the deposit domain, and writes
  `deposits/deposit_data-<timestamp>.json` with no calldata (design log 38). The merged EIP-8394 differs: a direct
  deposit signs the full 116-byte record including the amount, and a preregistration signs the configuration under its
  own domain. v1.7.5 still cites an older EIP commit and no orb devnet has the deposit contract, so the proof isn't
  realigned yet; use it only on disposable keys. Leaf 0 is the EIP-8483 proof of possession; leaf 2 (the exit) signs
  nothing.
- **Keystores name their chain.** A keystore carries `chain_id` and `role` under its checksum (ERC-8519). The key
  ceremony and the dealer write the lock network's chain id, and every signer open refuses a keystore for another
  chain than the lock's.
- **sys-asm.** charon's EIP-8483 constants (proof-of-possession domain, fee, verifier address and ABI length,
  little-endian sweep threshold) follow sys-asm 38c6ece0, the orb-devnet-1 pin. sys-asm#64 (hegota-devnet-2) changes
  them: split validator and builder PoP domains, no fee, a big-endian sweep threshold in calldata and new addresses.
  We follow it when a devnet pins it.

## Wishlist

- **Keys made by a dealer from an existing key:** `charon create cluster` deals fresh keys today; an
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
  late share stored), and is 500 B per
  entry for an eight-week key, 628 B for three years (52 + 32 × ⌈log₂ leaves⌉). The VC opens its keystore without the cache, verifies each proof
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
| `eth2util/dvlayout/` | the `orbit-v0` leaf layout |
| `p2p/hybrid.go` | the hybrid post-quantum TLS transport |
| `testutil/validatormock/pqattest.go`, `testutil/beaconmock/pqorbit.go` | the mock PQ VC and Izar (core and orbit) duties for the readiness test |

## Build and test

The PQ code links the tlxmss static library through cgo behind the `pq` build tag. Without the tag, charon builds and
behaves as usual. Build tlxmss from `main` (5a10139 or later, which adds key plans by network, minimal keys and the PTC window from 2^31; keystore `chain_id`, the deposit proof at leaf 1,
`check_rho`, 4-of-6 and 5-of-7, the orbit-v0 class sizes and the PTC window); its `include/tlxmss.h` must match `dkg/pq/tlxmss.h`. An older library links but takes
the export arguments in another order, so rebuild it.

```sh
export TLXMSS_LIB_DIR=/path/to/tlxmss/target/release
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go build -tags pq -o charon .
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go test -tags pq ./dkg/pq/ ./core/pqdv/ ./eth2util/dvlayout/
```
