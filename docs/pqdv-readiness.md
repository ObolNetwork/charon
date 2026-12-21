# PQ DV readiness test

`TestPQDVReadiness` (`testutil/integration/pqdv_readiness_test.go`, behind `-tags pq`) runs a 3-of-4 PQ DV cluster
through full 32-slot epochs on the wall clock with gloas timing, and checks that every attestation is signed and
combined before its deadline, across a restart and with one node offline.

```sh
export TLXMSS_LIB_DIR=/path/to/tlxmss/target/release   # the leanvm-0.24 build matching dkg/pq/tlxmss.h
CGO_LDFLAGS="-L$TLXMSS_LIB_DIR" go test -tags pq ./testutil/integration/ -run TestPQDVReadiness -integration -v -timeout 25m
# -pq-slot-duration=12s for mainnet timing (about 16 minutes)
```

## What runs

- **Keys.** The PQ DKG (`charon alpha pq dkg`, in process) makes `orbit-v0` core keys for 32 validators: the one-off
  leaves, 8 attestation epochs and one leaf per class (27 leaves each, about 33 s for all 32).
- **Beacon node.** The beaconmock has 32-slot epochs, gloas from genesis (attestations due at 2500 bps) and a
  pq-orbit attesting set (`beaconmock.WithPQOrbitAttesterDuties`):
  - 16 core validators attest every epoch;
  - 8 of 16 orbit candidates are drawn per epoch, so 24 attestations an epoch;
  - duties are served up to the next epoch only, since that epoch's set is fixed from the start of the current one;
  - attestation data comes with a configurable latency (`beaconmock.WithAttestationDataLatency`).
- **Charon nodes.** Each of the 4 nodes runs charon's fetcher, QBFT consensus with randomness shares on COMMIT, the PQ
  component with its persisted participation fence, dutydb, parsigex and the PQ validator API router. A per-node slot
  ticker stands in for the scheduler:
  - it triggers attester duties at slot start, as charon does from gloas;
  - it sends the head event 1/12 of a slot in.

  Deadlines, the restart fence (`EarliestStartFunc` with the gloas round timer's lead) and the epoch checks all run
  on the wall clock.
- **Validator clients.** Each operator has a mock PQ VC (`validatormock.RunPQAttester`) holding its tlxmss shares of
  all 32 keys, opened without the cache (commitments come by proof). The VC:
  - fetches duties;
  - posts next epoch's round-1 shares for rounds 0..3 at slot 21;
  - verifies the commitment proofs of the reply;
  - at 2500 bps, fetches `attestation_data`, checks the `Eth-DV-Selections` signing root and posts round 0 just in
    time if rho is missing;
  - runs round 2 for every listed quorum and submits `PQ_PARTIAL_V1` partials.
- **Scenario.**
  1. The tail of the anchor epoch warms up.
  2. In the next epoch, one node crashes right after its first message in a duty slot (its fence is on disk) and
     restarts 0.5 s later with the same data directory.
  3. In the epoch after, another node is offline. It is the round-1 leader of some of that epoch's duty slots, so
     those slots decide in round 2.
- **Assertions.** For every duty of those two epochs:
  - every node up for the whole duty combines a signature before the deadline (11/20 of the slot);
  - the signature verifies with tlxmss at the epoch's leaf;
  - all nodes hold the same bytes.

  Across the run, every (key, leaf) is opened for one signing root, across all VCs. The crashed process sent messages
  in the restart slot; the restarted process observes that slot and sends none.

## Measured

At 8 s slots, without `-race`, on one 12-core host (2026-12-21), over epochs 2 and 3:

- **Coverage.** 48 attestations, all combined and verified in time at every node that was up for the duty. Five slots
  were led by the offline node, so they decided in round 2.
- **Latency from slot start**, p50 / p95 / max:

  | Step | Latency |
  |---|---|
  | decided | 739 ms / 3.03 s / 3.03 s |
  | VC served (data and selections) | 2.00 s / 3.03 s / 3.03 s |
  | VC submitted | 2.07 s / 3.13 s / 3.20 s |
  | combined | 2.09 s / 3.18 s / 3.21 s |

  The deadline is 4.4 s and the release cutoff 3.8 s.
  - The head event comes at 667 ms, so the round-1 decision takes about 70 ms with the beacon node's 20–60 ms.
  - On the happy path, the VC asks at 2.0 s (2500 bps) and its attestation combines about 90 ms later.
  - Round-2 slots decide 25 ms after round 1 times out at 3.0 s, and combine by 3.21 s.
- **The restart.** The crashed node had sent 2 messages in the restart slot; the restarted process sent none and
  missed that slot's duty (its VC's request timed out). The 3 other nodes signed it, and the restarted node signed
  every later slot.
- **Cost.** The DKG of 32 keys takes 34 s, and the whole test 11 minutes.

## What was stale

- **validatormock** had no PQ path:
  - no selections POST, `Eth-DV-Selections` header or PQ partial submission, and no core or orbit lookahead;
  - it goes through `eth2wrap`, which drops response headers;
  - it takes duties by 48-byte BLS keys from `ActiveValidators`;
  - it signs with `SignFunc`;
  - it runs aggregation, which pq-orbit drops.

  Its intra-slot times were already fork-aware (`core.NewSlotOffsetFunc`, 2500 bps at gloas).
- **beaconmock** had defaults that don't match a PQ devnet:
  - 16 slots per epoch, and gloas inactive unless overridden (pre-gloas 3333 bps);
  - committee-style attester duties served for any epoch, with no attesting set or lookahead limit;
  - no latency control;
  - `WithSlotDuration` truncates to whole seconds;
  - `AttesterDuty` has no field for a 40-byte leanXMSS key.
- **simnet** can't run PQ: `charon run` isn't wired for it. The scheduler resolves duties by BLS keys.
- **The `core/pqdv` cluster tests** use:
  - 16-slot epochs and a hand-set clock, with the deadline an hour away;
  - a nil fork schedule, so pre-gloas round timers;
  - one validator, with consensus proposed by hand.

  - partial broadcasts with the synchronous `p2p.Send`. `ParSigEx.Broadcast` stops at its first unreachable peer,
    so with peer 0 down no partial left a node. `charon run` uses `Sender.SendAsync`, and so does this test; the
    first version of this test failed on it.

  They test logic, not timing. This test complements them.

## Gaps

- **Keys come from the DKG, not a dealer.** tlxmss's dealer (`src/dealer.rs`) is internal and writes no ERC
  keystores, and `pq.ReadLock(…, ImportDealer)` refuses dealer locks by design. All keys are core-role; the orbit
  shape comes only from the duties. Counted orbit attestations (class 4) aren't signed by charon yet.
- **The gloas attester round timer is fixed in seconds, not scaled to the slot.** It anchors 3 s before the due time
  and ends round 1 1 s after it. A slot whose round-1 leader is offline decides at 25% of the slot plus 1 s: 3.0 s at
  8 s slots (cutoff 3.8 s). At 6 s it lands about 0.2 s before the cutoff, and below that after it. At 12 s it decides about 4.1 s in, against a 6.0 s cutoff.
- **Still stood in:**
  - charon's scheduler, which keys duties by BLS pubkey;
  - the head-event stream (a timed `HandleHeadEvent`);
  - the deadliner (a mock that never expires, so instances end only on decision or shutdown);
  - duties go to the VC straight from the beaconmock, since charon's duty endpoints don't map PQ keys.
- **A restarted node loses its VC's in-memory round-1 shares** for the rest of the epoch. The VC posts once per
  epoch and doesn't know charon restarted. That node's COMMITs carry no shares, and rho forms from the others' COMMITs
  or round 0. A VC could re-post the current epoch when its charon's process changes.
- **Not covered:** proposals, PTC, sync committees, the fork-boundary just-in-time round 1, latency between nodes, and
  a VC restart.

## Kurtosis (once PQ client images exist)

The same scenario on [kurtosis-charon](https://github.com/ObolNetwork/kurtosis-charon), as a new args-file
`deployments/pq-orbit-<cl>-<vc>.yaml`:

1. **Network.** A pq-orbit-capable EL and CL pair on the `ethereum-package` fork:
   - `network_params`: `pq_fork_epoch` (or the spec's name for it), `seconds_per_slot: 12`, 32-slot epochs;
   - a small attesting set (`CORE_SIZE`, `ORBIT_SIZE` overrides) so the cluster's validators are drawn.
2. **Keys.** Run `charon alpha pq dkg` in a one-shot Kurtosis service before the charon nodes, with `--pq-layout
   orbit-v0` and devnet lifetime, and mount each node's `pq/` directory. Register the keys at genesis:
   preregistration and proof of possession, so `preregistered_validator_keys_mnemonic` gets a PQ counterpart in the
   genesis generator, or a pre-fork registration step with `charon deposit sign` once it exists.
3. **Charon.** `vc_type: charon` with `charon_node_count: 4` and a PQ image. `charon run` would take the cache and
   public keystores, which isn't wired yet, plus the PQ validator API on a loopback or unix-socket listener shared with the VC container, and a
   persistent volume for `pq-fence.json`.
4. **VC.** A PQ-capable VC per node, with its keystore share and leaf-record directory on a persistent volume. Until a
   client team ships one, the mock VC of this test can run as a small binary against charon's PQ listener.
5. **Faults.** A `kurtosis service stop` or `start` of one charon node in the middle of an epoch, then a stop of another
   for an epoch, from a script next to the args-file.
6. **Checks.** Prometheus remote-write is already wired. Add assertions on:
   - per-slot PQ duty success and the combine latency (new charon metrics needed);
   - inclusion of every cluster attestation, from the CL's block attestations;
   - no fence violation (a restart-observer counter).

   Charon's tracker and inclusion checker would need PQ duty support first.
