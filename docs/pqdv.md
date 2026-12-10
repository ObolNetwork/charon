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

## Status

| Area | State |
|---|---|
| `charon alpha pq dkg`: dealerless ceremony over charon's p2p, from a cluster definition or lock | works |
| `charon alpha pq test`: per-peer connectivity, RTT, throughput, hybrid transport, ceremony time estimate | works |
| Deterministic leaf layout `dv-v1` (`eth2util/dvlayout`) | works |
| Hybrid post-quantum transport: TLS 1.3 with X25519MLKEM768 on all p2p (`--p2p-hybrid-pq`, on by default here) | works; peer identities are still secp256k1 |
| Attester signing path, 3-of-4, in an in-process cluster test | works |
| Restart safety: persisted participation fence and observer mode for PQ duties | works |
| `charon run` wiring, a real VC, a devnet | not yet |
| Proposer, PTC, proposer preferences, aggregation | not yet |
| VC test vectors and conformance harness | planned |

The supported shapes are 3-of-4 (one fault) and 2-of-3 (testing). 5-of-7 is refused.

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
