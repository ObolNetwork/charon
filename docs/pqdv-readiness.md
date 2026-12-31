# PQ DV readiness test

`TestPQDVReadiness` (`testutil/integration/pqdv_readiness_test.go`, behind `-tags pq`) runs a 3-of-4 PQ DV cluster
through full 32-slot epochs on the wall clock with gloas timing, and checks that every attestation is signed and
combined before its deadline, across a restart and with one node offline.

```sh
export TLXMSS_LIB_DIR=/path/to/tlxmss/target/release   # the tlxmss build matching dkg/pq/tlxmss.h (leanVM bindings-v0.26.0)
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go test -tags pq ./testutil/integration/ -run TestPQDVReadiness -integration -v -timeout 25m
# -pq-slot-duration=12s for mainnet timing (about 16 minutes)
```

## What runs

- **Keys.** The key ceremony (`charon dkg`'s, in process, of a v2 definition) makes `orbit-v0` keys for 32 validators:
  the one-off leaves and 8 attestation epochs (24 leaves each), into the v2 lock and layout (design log 29).
- **Beacon node.** The beaconmock has 32-slot epochs, gloas from genesis (attestations due at 2500 bps), Izar from the
  anchor epoch (consensus-specs v1.7.3, orbit included, as on orb-devnet-1) and its attesting set
  (`beaconmock.WithPQOrbitAttesterDuties`, with `CORE_SIZE` and `ORBIT_SIZE` scaled down in the spec):
  - 16 core validators attest every epoch;
  - 8 of 16 orbit candidates are drawn per epoch, so 24 attestations an epoch;
  - duties are served up to the next epoch only, since that epoch's set is fixed from the start of the current one;
  - attestation data comes with a configurable latency (`beaconmock.WithAttestationDataLatency`).
- **Charon nodes.** Each of the 4 nodes runs charon's fetcher, QBFT consensus with randomness shares on COMMIT, the PQ
  component with its persisted participation fence (resumed from the key ceremony's mark), dutydb, parsigex, the PQ
  validator API router, charon's scheduler and charon's deadliners:
  - the scheduler resolves the cluster's leanXMSS attester duties from the Izar routes and triggers them at slot
    start, as charon does from gloas, and the validator API serves the VC the same view;
  - the deadliners expire an attester duty at its leanXMSS publication deadline (11/20 of the slot);
  - a timed head event stands in for the beacon node's event stream, 1/12 of a slot in.

  Deadlines, the restart fence (`EarliestStartFunc` with the gloas round timer's lead) and the epoch checks all run
  on the wall clock.
- **Validator clients.** Each operator has a mock PQ VC (`validatormock.RunPQAttester`) holding its tlxmss shares of
  all 32 keys, opened without the cache (commitments come by proof). The VC:
  - looks up its validators' indices by 40-byte key and fetches its duties at its node's Izar routes, through
    go-eth2-client's typed Izar client. charon's PQ router answers them from the beaconmock's Izar routes (`beaconmock.WithIzarHTTP`)
    for the cluster's validators only. The VC keeps a duty only if its key and index both match, as Silver's VC does;
  - posts next epoch's round-1 shares for QBFT rounds 1..3 at slot 20;
  - verifies the commitment proofs of the reply;
  - at 2500 bps, fetches `attestation_data` and checks the `Eth-DV-Selections` signing root; a validator without a
    selection (no rho after charon's wait) misses the duty, and nothing is signed or posted for it;
  - runs round 2 for every listed quorum and submits `PQ_PARTIAL_V1` partials.
- **Scenario.**
  1. The tail of the anchor epoch warms up.
  2. In the next epoch, one node crashes 50 ms after its first message in a duty slot and restarts 0.5 s later with
     the same data directory. By then it has sent its PREPARE and its round-1 COMMIT, and its fence is on disk. The
     peers hold their COMMITs of that slot until the restarted process runs the slot's instance, so the instance is
     still in flight when the node returns.
  3. In the epoch after, another node is offline. It is the round-1 leader of some of that epoch's duty slots, so
     those slots decide in round 2.
- **Assertions.** For every duty of those two epochs:
  - every node up for the whole duty combines a signature before the deadline (11/20 of the slot);
  - the signature verifies with tlxmss at the epoch's leaf;
  - all nodes hold the same bytes.

  Across the run, every (key, leaf) is opened for one signing root, across all VCs. In the restart slot:
  - the crashed process sent messages;
  - the peers' instances received from that node no more messages than the crashed process sent;
  - all four nodes decided after the restart, the restarted one as an observer.

  The slot is covered by both fences: the persisted participation mark, and the clock (its instance can start 1 s
  before the slot). `TestAttesterRestart` in `core/pqdv` isolates the persisted one.

## With a real silver-vc (acceptance 1)

`-pq-silver-vc` runs one real `silver-vc --distributed` per node, in place of the mock VC, against the node's
validator API (the normal listener). Everything the VC calls goes through charon's router: genesis, syncing, the event
stream, validators and duties (charon answers them for PQ keys), `attestation_data` with `Eth-DV-Selections`, the
selections POST and the partial submissions.

```sh
# silver-vc from ObolNetwork/pq-silver distributed-mode-devnet1, and the signing-root check tool
cargo build -p silver_vc --bin silver-vc            # in the pq-silver checkout (a dev build is fast enough)
cargo build --release                               # in the silver-signing-root tool (see below)
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go test -tags pq ./testutil/integration/ -run TestPQDVReadiness -integration -v \
  -timeout 25m -pq-silver-vc=/path/to/silver-vc -pq-silver-signing-root=/path/to/silver-signing-root
```

What changes in this mode:
- **Izar at genesis.** `silver-vc --distributed` requires it, so the anchor epoch is 0 and the scenario runs in
  epochs 1 and 2 (the mock VC's run uses anchor 1, epochs 2 and 3).
- **A devnet metadata directory** for `--network`: `config.yaml` with the beaconmock's fork versions (all forks to
  Gloas at genesis, Izar at 0) and slot time, and a 40-byte `genesis.ssz` (genesis time and genesis validators root,
  the only fields Silver reads from it).
- **`-pq-silver-nodes`** sets how many nodes (the first ones) run silver-vc; the others run the mock VC. Each
  silver-vc maps about 40 MiB of `/dev/shm` for its spine, under its own `XDG_DATA_HOME` (two clients sharing one
  would share queues). A container with the default 64 MiB `/dev/shm` fits one; a host with more runs all four
  (`-pq-silver-nodes=4`).
- **The keys** are each node's published VC tree (`--keystores-dir <node>/validator_keys`), opened without the cache
  (silver-vc is proof-only), with leaf records created on first start (`--init-leaf-records`). A silver-vc that
  exits early fails the test.
- **Each node keeps one validator API address** across its restart, since a VC's beacon node URL is fixed.
- **Checks before the scenario:**
  - the attestation signing root that charon computes equals the one Silver computes for the same data, with
    Silver's own chain-spec loading and domain functions (`-pq-silver-signing-root`; without it, silver-vc's own
    refusal of a mismatched root shows up in its log);
  - a head event reaches a VC through charon's validator API within 500 ms of the beacon node sending it.
- **Logs:** each silver-vc logs to files in the test's temp dir (`-pq-silver-logs=<dir>` keeps copies). On failure
  the test prints the first warnings and errors of each.
- **Not checked in this mode:** the VC-side latency columns and the "one root per (key, leaf) across VCs" check use
  the mock VC's reports. The charon-side checks (every attestation combined and verified at its leaf, one signature
  per leaf and root at every node) still run, and Silver's leaf guard refuses a second root at a leaf.

**All four nodes on silver-vc** (`-pq-silver-nodes=4`), 8 s slots, on an AMD Ryzen 5 3600 (6 cores, 12 threads,
31 GiB) on 2026-12-29, at charon 5323d4034 and pq-silver f8509b8b:
- **Result:** passed. All 48 attestations over epochs 1 and 2 were combined and verified, with 0 VC duty failures.
  - Node 0 was restarted in slot 37 and node 2 was offline in epoch 2.
- **Latency from slot start**, p50/p95/max:
  - decided 749 ms / 3.024 s / 3.025 s;
  - combined 835 ms / 3.15 s / 3.20 s, against the 4.4 s deadline.
  - Silver signs when the block arrives, not at the attestation due time, so most slots combine about 0.1 s after the
    decision. The tail is the 6 slots led by the offline node, which decide in round 2.
  - The VC-side columns come only from the mock VC, so this run has none.
- **Round 0** (before it was dropped, design log 27): 59 fallbacks, against 52 in the one-node control. Both come
  from the restarted node losing its round-1 shares for the rest of the epoch.
- **Silver's logs** have no errors. Their warnings match the injected faults: event streams dropped at the restart and
  while node 2 was offline.
- A control on the same host with Silver on node 0 only gave combined 2.119 s / 3.243 s / 3.337 s.

Measured at 8 s slots (2026-12-29), with silver-vc on node 0 and the mock VC on nodes 1 to 3 (`-pq-silver-nodes=1`),
in the development container:
- **Result:** passed. 48 attestations expected over epochs 1 and 2, all combined and verified in time.
  - Node 0, the Silver node, was the one restarted, in slot 37. Node 2 was offline in epoch 2.
  - Latency from slot start, p50/p95/max: decided 742 ms / 3.024 s / 3.026 s, combined 2.095 s / 3.124 s / 3.168 s.
- **Round 0** (before it was dropped, design log 27): 52 duties fell back to it ("no complete quorum in the decided
  commits"). That's the restart's expected cost: node 0 lost silver-vc's round-1 shares for the rest of epoch 1.
  - Before the fix in design log 25, Silver's old-tag shares sent every duty that node committed to into round 0, even
    with three good shares present. The certificate holds exactly t COMMITs. charon now also uses the COMMITs outside
    it and reports the failing operator.
- **Found by the real VC, and fixed:**
  - the beaconmock's fork schedule disagreed with its spec, so charon signed Izar attestations under a pre-Gloas
    domain;
  - `--pq-start-epoch 0` meant "derive";
  - epoch 0's source checkpoint underflowed;
  - Silver used the old round-1 tag.

The signing-root tool is a scratch Rust bin outside any repo (path dependencies on the pq-silver checkout's
`silver_config`, `silver_common` and `silver_beacon_state_data`): it prints `SigningDomains::signing_root` of
silver-vc for a network directory, a slot and an object root.

## Measured

**Without round 0** (design log 27; mock VCs, 8 s slots, 2026-12-29, the same scenario): passed. 48 of 48 combined at
every node up for the duty; 0 duties missed for lack of a selection (the restarted node formed rho from the other
nodes' COMMITs). Combined 2.103 s / 3.142 s / 3.242 s (p50/p95/max) against 4.4 s; decided 738 ms at p50. The VC duty
failures are the 24 of the offline and restarting nodes, as before.

At 8 s slots, without `-race`, on one 12-core host (2026-12-21), over epochs 2 and 3. An AMD Ryzen 5 3600 (6 cores)
gave the same numbers on 2026-12-29; 12 s slots are below.

- **Coverage.** 48 attestations, all combined and verified in time at every node that was up for the duty. Five slots
  were led by the offline node, so they decided in round 2.
- **Latency from slot start**, p50 / p95 / max:

  | Step | Latency |
  |---|---|
  | decided | 739 ms / 3.02 s / 3.03 s |
  | VC served (data and selections) | 2.00 s / 3.03 s / 3.03 s |
  | VC submitted | 2.08 s / 3.12 s / 3.20 s |
  | combined | 2.11 s / 3.12 s / 3.22 s |

  The deadline is 4.4 s and the release cutoff 3.8 s.
  - The head event comes at 667 ms, so the round-1 decision takes about 70 ms with the beacon node's 20–60 ms.
  - On the happy path, the VC asks at 2.0 s (2500 bps) and its attestation combines about 110 ms later.
  - Round-2 slots decide 25 ms after round 1 times out at 3.0 s, and combine by 3.22 s.
- **At 12 s slots** (`-pq-slot-duration=12s`, AMD Ryzen 5 3600, 2026-12-29, 997 s): all 48 attestations combined.
  Latency from slot start, p50 / p95 / max:
  - decided 1.07 s / 4.03 s / 4.03 s;
  - VC served 3.00 s / 4.03 s / 4.03 s;
  - combined 3.10 s / 4.16 s / 4.26 s, against a 6.6 s deadline.
  - The 5 slots led by the offline node decided at 4.03 s, 1 s after round 1 timed out at the 3 s due time, as
    expected.
- **The restart.** The crashed node had sent its 2 messages (PREPARE and COMMIT) in the restart slot. The peers got
  nothing more from it. Released once the restarted process ran the slot's instance, all four nodes decided after the
  restart. The restarted node, as an observer, even combined that slot's signature in time, and it signed every later
  slot.
- **Cost.** The DKG of 32 keys takes 34 s, and the whole test 11 minutes.
- **Under `-race`.** It passes with no data race. The DKG takes 70 s, decisions 783 ms at p50 and 3.11 s at most, and
  the last combine lands at 3.24 s.

## What was stale

- **validatormock** had no PQ path:
  - no selections POST, `Eth-DV-Selections` header or PQ partial submission, and no core or orbit lookahead;
  - it goes through `eth2wrap`, which drops response headers;
  - it takes duties by 48-byte BLS keys from `ActiveValidators`;
  - it signs with `SignFunc`;
  - it runs aggregation and sync committee duties, which Izar drops.

  Its intra-slot times were already fork-aware (`core.NewSlotOffsetFunc`, 2500 bps at gloas).
- **beaconmock** had defaults that don't match a PQ devnet (fixed, for the PQ path, by the options above and
  `WithIzarHTTP`):
  - 16 slots per epoch, and gloas inactive unless overridden (pre-gloas 3333 bps);
  - committee-style attester duties served for any epoch, with no attesting set or lookahead limit;
  - no latency control;
  - `WithSlotDuration` truncates to whole seconds;
  - `AttesterDuty` has no field for a 40-byte leanXMSS key, and the HTTP server served no Izar shapes: validator records
    with 48-byte padded keys, duties with 40-byte keys, the leanXMSS attestation submit, the
    `execution_payload_available` topic, and head events whose dependent roots match the duties (the BLS head producer
    draws them at random per slot). `WithIzarHTTP` serves them as Silver's beacon node does.
- **simnet** can't run PQ yet: `charon run` isn't wired for it (step 5).
- **The `core/pqdv` cluster tests** use:
  - 16-slot epochs and a hand-set clock, with the deadline an hour away;
  - a nil fork schedule, so pre-gloas round timers;
  - one validator, with consensus proposed by hand.

  - partial broadcasts with the synchronous `p2p.Send`. `ParSigEx.Broadcast` stops at its first unreachable peer,
    so with peer 0 down no partial left a node. `charon run` uses `Sender.SendAsync`, and so does this test; the
    first version of this test failed on it.

  They test logic, not timing. This test complements them.

## Gaps

- **Keys come from the DKG.** A trusted dealer now exists (`charon create cluster --dealer`, `tlxmss deal`), but
  the test exercises the ceremony, which is the default.
- **All keys are core-role.** The orbit shape comes only from the duties; every key has the same epoch window.
- **The gloas attester round timer is fixed in seconds, not scaled to the slot.** It anchors 3 s before the due time
  and ends round 1 1 s after it. A slot whose round-1 leader is offline decides at 25% of the slot plus 1 s: measured
  3.03 s at 8 s slots, against a 3.8 s cutoff. Derived, not measured: at 6 s it lands about 0.2 s before the
  cutoff, and below that after it. At 12 s it decides 4.03 s in, against a 6.0 s cutoff (measured 2026-12-29).
- **Still stood in:** the head-event stream (a timed `HandleHeadEvent`), and the node assembly itself, which the
  harness wires as `charon run` will (step 5).
- **A restarted node loses its VC's in-memory round-1 shares** for the rest of the epoch. The VC posts once per
  epoch and doesn't know charon restarted. That node's COMMITs carry no shares, and rho forms from the others' COMMITs,
  or the duty is missed at nodes whose COMMITs hold no complete quorum. A restart after slot 20 also loses the next epoch's shares, so the node contributes none for two
  epochs. A VC could re-post the current and next epoch when its charon's process changes.
- **Not covered:** proposals, PTC, sync committees, the fork-boundary just-in-time round 1, latency between nodes, and
  a VC restart.
- **Seen upstream:** in a local orb-devnet-1 run on 2026-12-29, Silver's beacon node logged `checkpoint persist failed`
  with `code: 95` (EOPNOTSUPP) for its finalized checkpoints on the Kurtosis Docker volume. That's Silver's storage,
  not charon's, and the chain still finalized.

## Kurtosis (once PQ client images exist)

The same scenario on [kurtosis-charon](https://github.com/ObolNetwork/kurtosis-charon), as a new args-file
`deployments/izar-<cl>-<vc>.yaml`:

1. **Network.** An Izar-capable EL and CL pair (consensus-specs v1.7.3, the orb-devnet-1 images) on the
   `ethereum-package` fork:
   - `network_params`: Izar at genesis as on orb-devnet-1 (`izar_fork_epoch: 0`, or the package's name for it),
     `seconds_per_slot: 12`, 32-slot epochs;
   - a small attesting set (`CORE_SIZE`, `ORBIT_SIZE` overrides) so the cluster's validators are drawn.
2. **Keys.** Run `charon dkg` of a v2 definition (devnet lifetime) in a one-shot Kurtosis service before the charon
   nodes, and mount each node's lock, caches and participation mark into charon, and `validator_keys/` into its VC. Put the keys in genesis: with Izar
   at genesis, the generator needs each validator's XMSS key and VRF root (a PQ counterpart of
   `preregistered_validator_keys_mnemonic`). After genesis a key joins with an unsigned Izar deposit
   (`0x00×8 ‖ key`, the VRF root in the signature field), with the front-running guards of
   [pqdv.md](pqdv.md#consensus-specs-v173).
3. **Charon.** `vc_type: charon` with `charon_node_count: 4` and a PQ image. `charon run` would take the lock and the caches,
   which isn't wired yet, the PQ routes on the normal validator API listener as for BLS, and a
   persistent volume for `participation.json`.
4. **VC.** A PQ-capable VC per node, with its keystore share and leaf-record directory on a persistent volume. Until a
   client team ships one, the mock VC of this test can run as a small binary against charon's validator API.
5. **Faults.** A `kurtosis service stop` or `start` of one charon node in the middle of an epoch, then a stop of another
   for an epoch, from a script next to the args-file.
6. **Checks.** Prometheus remote-write is already wired. Add assertions on:
   - per-slot PQ duty success and the combine latency (new charon metrics needed);
   - inclusion of every cluster attestation, from the CL's block attestations;
   - no fence violation (a restart-observer counter).

   Charon's tracker and inclusion checker would need PQ duty support first.
