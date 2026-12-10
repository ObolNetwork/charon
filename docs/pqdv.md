# Post-quantum distributed validators (branch `oisin/pqdv`)

This branch is an experimental proof of concept: charon as a distributed validator middleware for **leanXMSS**, the
hash-based signature planned for post-quantum Ethereum. Four operators jointly produce a **standard leanXMSS
signature**, which the unmodified verifier accepts. Each validator client holds one key share. charon combines only
public data and never holds a share at runtime.

It is research code with no security audit. Don't use it with real funds.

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
| Deterministic leaf layout `dv-v1` (`eth2util/dvlayout`; to be renamed `gasper-v0`) | works |
| Hybrid post-quantum transport: TLS 1.3 with X25519MLKEM768 on all p2p (`--p2p-hybrid-pq`, on by default here) | works; peer identities are still secp256k1 |
| Attester signing path, 3-of-4, in an in-process cluster test | works |
| Combining from public data only: charon opens the cache and the keystore's clear fields, never a password or share | works |
| Randomness released only for validators in the decided value; a post-decision round 0 as a fallback | works |
| One deadline per duty; late signatures are never published | works |
| Restart safety: persisted participation fence and observer mode for PQ duties | works |
| Carrier hardening: `no-store`, explicit rejection of malformed PQ submissions, loopback or unix-socket listener only | works |
| `charon run` wiring, a real VC, a devnet | not yet |
| Proposer, PTC, proposer preferences, aggregation | not yet |
| VC test vectors and conformance harness | planned |

The supported shapes are 3-of-4 (one fault) and 2-of-3 (testing). 5-of-7 is refused.

## Roadmap

The consensus target is moving. The [pq-orbit](https://github.com/ethereum/consensus-specs/tree/pq-orbit) spec (a
capped attesting set of a core and an orbit, Gasper with leanXMSS, no aggregation) may land on devnets before the
`pq` branch this work started from. We'll follow whichever runs first, in roughly this order:

1. **Layouts named after their consensus.** `dv-v1` becomes `gasper-v0`, and `orbit-v0` adds:
   - one-off leaves exactly at the spec's fixed leaves: proof of possession 0, exit 1, preregistration 2;
   - epoch-indexed attestations for core validators;
   - planned-counter attestations for orbit validators, whose set is known two epochs ahead;
   - no aggregation class.
2. **Signature parameters,** once the fork settles them: a new leanVM pin in tlxmss, and the cache and keystore
   format bump that goes with it.
3. **The fork's types and duties in charon:** blocks, attestations and PTC with XMSS signatures; a scheduler that
   follows the attesting set; round timers checked against the new slot timing.
4. **Registration tooling before the fork.** For each cluster:
   - the proof of possession, preregistration and a pre-signed exit;
   - consolidation entries, so that validators sharing a withdrawal address need one key ceremony between them.
   
   Unregistered validators are exited at the fork, and a ceremony takes hours, so this has a deadline.
5. **`charon run` wiring and a devnet,** with a PQ-capable validator client and kurtosis configs.

## Wishlist

- **Keys made by a dealer:** `charon create cluster` as the dealer, for an owner moving an existing validator into a
  DV. The artifacts and VC code are the same as after a DKG.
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

- `POST /eth/v1/validator/distributed_validator_selections`: the VC posts randomness shares for next epoch's duties.
- An `Eth-DV-Selections` response header on duty data, such as `attestation_data`, carries the leaf, ρ and the
  signing quorums.
- Partials go through the existing submit endpoints, marked so charon routes them to the PQ path.

The keystore for one operator's share is a draft ERC:
[ObolNetwork/ERCs#1](https://github.com/ObolNetwork/ERCs/pull/1).

## Code map

| Path | What |
|---|---|
| `dkg/pq/` | the key ceremony, lock output and preflight ([README](../dkg/pq/README.md)) |
| `core/pqdv/` | the signing component: shares, ρ, round-0 fallback, partials, combining, fences |
| `core/consensus/qbft/` | randomness shares on COMMIT, observer mode after restart |
| `core/consensus/timer/` | round-timer lead times used by the restart fence |
| `core/validatorapi/` | the selections endpoint, header and PQ submit routing |
| `eth2util/dvlayout/` | the `dv-v1` leaf layout |
| `p2p/hybrid.go` | the hybrid post-quantum TLS transport |

## Build and test

The PQ code links the tlxmss static library through cgo behind the `pq` build tag. Without the tag, charon builds and
behaves as usual.

```sh
export TLXMSS_LIB_DIR=/path/to/tlxmss/target/release
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go build -tags pq -o charon .
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go test -tags pq ./dkg/pq/ ./core/pqdv/ ./eth2util/dvlayout/
```
