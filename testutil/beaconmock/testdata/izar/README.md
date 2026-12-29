# Izar beacon API fixtures (Silver)

These are the response bodies an Izar beacon node returns for every call `silver-vc` makes, plus the calls in charon's
startup. There are two sets:

- **This directory** comes from the code of Silver's beacon node (ObolNetwork/pq-silver `distributed-mode-devnet1`
  7787fdcc, crate `crates/beacon_api`). Its Izar starts at epoch 5, so the fork transition is covered. Tests that need
  exact values use this set.
- **`orb-devnet-1/`** was captured on 2026-12-29 from a running orb-devnet-1 beacon node: Silver
  `v0.1.0-alpha.27`, launched by the `kurtosis/orb-devnet-1` launcher of the same pq-silver commit (consensus-specs
  v1.7.3, every fork up to Izar at genesis, mainnet preset, 12 s slots, 256 validators). The capture ran at epoch 2.
  - The bodies are the beacon node's as served, pretty-printed.
  - Duty lists are trimmed to validators 0 to 3, the ones the validators fixtures ask for.
  - `events.txt` is a raw 2-slot stream of the topics `silver-vc` subscribes to.

## The captures confirm the code-derived set

Every captured body has the same fields, nesting and byte widths as this directory's
(`TestIzarHTTPShapes` checks the beaconmock against the captures). The rules below were also confirmed against them:
the key widths by route, the dependent roots, the event framing, and the refusal of an unknown topic.

The captures found one gap. Silver serves proposer duties on `/eth/v1/validator/duties/proposer/{epoch}` too, with
the current duty dependent root, and the beaconmock didn't serve that route. It does now.

## How the code-derived set was made

**Dumped** (`.json` files whose source column says "dumped"): rendered by Silver's own router. A scratch test was added
to `validator/attester_duties.rs`'s test module, in a copy of the crate, not in the branch. It reuses that module's
`orbit_at(5)` state and dispatches each request through `ROUTES`. The state has:
- the mainnet preset;
- Gloas at epoch 0, Heze at 1 and Izar at 5, with the head state at the first slot of epoch 5;
- 4 validators with XMSS keys `0x01…`–`0x04…` (40 bytes each) and VRF roots `0x05…`–`0x08…`;
- attesting sets for epoch 5 (core 1, orbit 2) and epoch 6 (core 2, orbit 0).

The HTTP status, header and envelope were stripped, and the bodies pretty-printed.

**From the writer code** (`attestation_data.json`, `events.txt`): handwritten from Silver's JSON writers, with values
consistent with the dumped state: the head at slot 175 and the dependent roots of the duties.

| File | Request | Source |
|---|---|---|
| `genesis.json` | `GET /eth/v1/beacon/genesis` | dumped; `beacon/states.rs:15`, `http/json.rs:338` |
| `spec.json` | `GET /eth/v1/config/spec` | dumped; `config.rs:428` (keys include `HEZE_*`, `IZAR_*`, `DOMAIN_ORBIT`, `LEGACY_*_DOMAIN`) |
| `fork_schedule.json` | `GET /eth/v1/config/fork_schedule` | dumped; `config.rs:432` (no fork names, as the beacon API has it) |
| `node_version.json` | `GET /eth/v1/node/version` | dumped; `node/status.rs:111` |
| `node_syncing.json` | `GET /eth/v1/node/syncing` | dumped; `node/status.rs:106`, `http/json.rs:552` |
| `state_fork.json` | `GET /eth/v1/beacon/states/head/fork` | dumped; `beacon/states.rs:24` |
| `validators_by_index.json` | `POST /eth/v1/beacon/states/head/validators` `{"ids":["1"]}` | dumped; `beacon/validators.rs:43`, writer `http/json.rs:1319` |
| `validators_by_xmss40.json` | the same with a 40 B key id | dumped |
| `validators_by_padded48.json` | the same with the 48 B id `0x00×8 ‖ key` (what `silver-vc` sends: `vc/src/beacon_link/requests.rs:330-340`) | dumped |
| `attester_duties_e5.json`, `_e6.json` | `POST /eth/v1/validator/duties/attester/{5,6}` `["0","1","2","3"]` | dumped; `validator/attester_duties.rs:15`, writer `http/json.rs:1200` |
| `proposer_duties_v1.json`, `_v2.json` | `GET /eth/v{1,2}/validator/duties/proposer/5` | dumped; `validator/proposer_duties.rs:11,18`, writer `http/json.rs:1187` |
| `ptc_duties_e5.json` | `POST /eth/v1/validator/duties/ptc/5` | dumped; `validator/ptc_duties.rs:16`, writer `http/json.rs:1224` |
| `attestation_data.json` | `GET /eth/v1/validator/attestation_data?slot=175&committee_index=0` | writer; `validator/attestation_data.rs:60`, `http/json.rs:442`, checkpoint `http/json.rs:409` |
| `events.txt` | `GET /eth/v1/events?topics=head&topics=execution_payload_available` | writer; frame `server.rs:1721`, `head` `http/json.rs:583`, `execution_payload_available` `http/json.rs:705`, keep-alive `events/mod.rs:17` |

## Shapes that matter

- **Key widths differ by route.** A validator record's `pubkey` is **48 bytes**, `0x00×8 ‖ XMSS key`. Duty `pubkey`s
  (attester, proposer, PTC) are **40 bytes**.
  - Validator ids are accepted as an index, a 40 B key or the 48 B padded key.
  - `silver-vc` sends the padded form and accepts either width in answers (`vc/src/pq_variant/mod.rs:45`). It refuses
    a 48 B key whose first 8 bytes aren't zero, as a BLS key.
- **The Izar validator record:**
  - `version`, `pubkey`, `vrf_root` (40 B), `execution_address`, `max_effective_balance`;
  - then the phase0 lifecycle fields;
  - no `withdrawal_credentials`.
- **Dependent roots.**
  - Attester duties for E and proposer v2 duties for E carry the root at `start(E-1) - 1`.
  - Proposer v1 duties for E carry the root at `start(E) - 1`.
  - A head event in E carries the first as `previous_duty_dependent_root` and the second as
    `current_duty_dependent_root`.
- **Proposer duties** list every slot of the epoch except slot 0 of the chain.
- **`Eth-Consensus-Version`** is the fork name `izar`, both on Silver's side (`config/chain_spec/src/lib.rs:110`) and
  as `silver-vc` sends it on submits (`vc/src/beacon_link/requests.rs:117`). A missing or unknown value is accepted.
  A known fork name of the other signature scheme is refused (`http/router.rs:84`).
- **Event topics:** an unknown topic in the request fails the whole subscription with 400 (`events/mod.rs:72-111`).
  Silver serves `head`, `head_v2`, `block`, `block_gossip`, `execution_payload_available` and others, but not
  `chain_reorg`.

## `orb-devnet-1/`

| File | Request | Captured as |
|---|---|---|
| `genesis.json`, `spec.json`, `fork_schedule.json`, `node_version.json`, `node_syncing.json`, `state_fork.json` | charon's startup calls | as served |
| `validators_by_index.json` | `POST …/states/head/validators` `{"ids":["0","1","2","3"]}` | as served |
| `validators_by_padded48.json` | the same with the four 48 B padded keys | as served |
| `validators_by_xmss40.json` | the same with one 40 B key | as served |
| `attester_duties_e2.json`, `_e3.json` | `POST …/duties/attester/{2,3}` for validators 0 to 255 | trimmed to validators 0 to 3 |
| `ptc_duties_e2.json` | `POST …/duties/ptc/2` for validators 0 to 255 | trimmed to validators 0 to 3 |
| `proposer_duties_v1_e2.json`, `proposer_duties_v2_e2.json` | `GET /eth/v{1,2}/validator/duties/proposer/2` | as served |
| `attestation_data_s68.json` | `GET …/attestation_data?slot=68&committee_index=0` | as served |
| `events.txt` | `GET /eth/v1/events?topics=head&topics=execution_payload_available` | 2 slots, raw |
