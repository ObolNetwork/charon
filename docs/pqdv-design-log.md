# PQ DV design log

Short entries on why the post-quantum DV branch looks the way it does, so a later change can see the fence before
pulling it down. Newest last. Formats are v0 and change freely until something runs on a public devnet.

1. **Charon holds no signing secret.** It combines public data only: the cache rows, plus its own VC's randomness shares
   while a duty is in flight. The VC (or its signer) holds the share and the leaf record. A compromised charon can cost
   duties or elicit openings for locally admissible data. It can't extract seeds.
2. **Randomness shares ride on QBFT COMMIT.** A quorum that commits has also released enough shares to form ρ, so
   signing needs no extra round in the common case. The release threshold K is set per duty from charon's real round
   timers. A post-decision round 0 covered late nodes, and only a node holding the decision certificate released
   (round 0 removed by entry 27).
3. **Headers, not a typed DV route, for devnets.** The VC sees the normal beacon API plus `Eth-DV-Selections`, with one
   endpoint for posting randomness shares. A typed, versioned route is the fallback if proxies or VC teams reject
   headers.
4. **PQ duties put safety over uptime.** After a restart, charon observes, and doesn't vote in, any PQ instance that may
   have started before boot (the participation fence plus the clock fence). A missing fence file isn't first boot: it
   needs an explicit recovery mode. BLS duties are unchanged, since VC slashing protection covers them.
5. **Selections are keyed by signing root, not by slot.** Two validators in one slot can see different heads with equal
   checkpoints. Attaching selections by slot let a VC open one leaf for the other's data (third review pass, finding 1).
6. **Guards follow logical classes, not SSZ ranges.** Canonical SSZ merges adjacent class regions, which let recovering
   one class move another's window. Each region has its own guard and an explicit disabled or exhausted state.
7. **Every Orbit devnet validator gets an epoch-indexed attestation window.** It signs only when selected. A counter
   class sized for expected draws has about even odds of running out over a key's lifetime when the candidate pool is
   near the cap. It also breaks under promotion and demotion. We pay for unused epochs instead (a devnet key is about
   17k leaves). Counters stay in the code, off by default.
8. **Signers keep commitments fixed from an authenticated source, and VCs don't need the cache.** Rereading
   commitments from a file lets an in-place edit admit a second ρ for a leaf. The signer itself only uses the 20 B
   commitment per leaf; the 4,800 B of rows are for combining, which is charon's job.
   - Chosen for VCs: charon returns each commitment with an SSZ proof against the cache's `hash_tree_root`, in the
     result of the epoch-ahead selections POST. The ceremony validates the full cache and every node signs that root
     in the lock. A VC verifies the proof, never holds the 1.2 GB cache, and adds a few hashes per duty.
   - Rejected: VCs trusting charon's commitments unverified. Trust in charon's decided data doesn't give it authority
     to choose which chain positions a share opens.
   - Signers with more control, such as TEE signers, may extract and seal all commitments at provisioning instead.
9. **Import states its expected origin.** DKG is the default and refuses any lock not signed by every node. Dealer mode
   is never inferred from missing signatures, since a stripped or failed-ceremony lock would then pass as a dealer lock.
10. **Cache replication should use charon's authenticated peers, not a torrent library or fountain codes (proposed).**
    Replication is rare (lost disk, new machine, dealer). Every peer holds a full, verified copy, so fetching different
    leaf ranges from each peer in parallel gives the speedup. An SSZ root of the cache lets each range be checked before
    it's written, with no new parser exposed to the network.
11. **One-offs have fixed leaves, and the preregistration is signed once.** Leaf 0 is the EIP-8483 proof of possession,
    leaf 1 the EIP-8205 withdrawal-credentials preregistration, leaf 2 the voluntary exit; leaves 3 and up are spare
    (orbit-v0's one-off region is 0 to 15; gasper-v0 has its own, 0 to 255). A counter made operators agree on how many
    one-offs a key had signed, and left no single leaf to check for "is this key bound?".
    - The PoP and the exit are canonical messages, so a re-sign is idempotent and the leaf guard refuses anything else.
    - pq-orbit adopted EIP-8205: deposits are unsigned, and the binding of (XMSS key, withdrawal credentials, VRF root)
      lasts 8,192 epochs; changing it means a new key. So the preregistration is "sign once": at leaf 1 only for a key
      with no binding, again only for the identical binding, and refused when the one-off record shows leaf 1 with
      another root. Tooling (`charon deposit sign`) must also refuse when the chain shows a preregistration, a pending
      deposit or a validator for the key; the record can't see those.
    - A re-bind at a spare leaf (3 to 15) needs an explicit flag, is kept in the one-off record and warns that any earlier
      signed binding stays valid: whoever holds it can submit it, and resubmit it after expiry. It only helps if the
      earlier binding was never published. tlxmss refuses spare leaves in the generic round 2 of a layout key, so the
      flag (`Signer::one_off_shares`, not yet in the C ABI) is the only way in.
    - One-offs run from one keystore copy with its own one-off partition record, possibly on an admin box, while the
      duty partitions stay with the production signer. Always sign one-offs from the same record.
    - Cluster creation gets a no-deposit mode: keys get the key, cache and PoP but no binding until the destination is
      known. `charon deposit sign` / `deposit fetch` then produce the preregistration in a sync p2p ceremony like the
      proposer-config edit, optionally async via the Obol API. Never bind to a fallback address. Not implemented yet.
12. **Cold one-off signing: one format, three transports, secure by default (proposed, not built).** A one-off
    request and its per-operator partials have one format, whether they travel in a synchronous p2p ceremony like the
    proposer-config edit, asynchronously through the Obol API, or as files between cold machines. The transport adds
    no authority: every signer checks the request against its keystore, one-off record and the lock, and `combine`
    checks everything against the lock.
    - `charon deposit sign` and `charon deposit fetch` (async) produce the EIP-8205 preregistration; pq-orbit
      deposits are unsigned. `charon deposit prepare` and `charon deposit combine` serve the offline flow.
      `--validator-private-keys` lists the shares to open.
    - Mode A, all shares on one cold machine: `deposit sign --offline` runs round 2 per share and combines locally;
      each share updates its own one-off record. Mode B, one round trip: `prepare` writes `request.json` (key, leaf,
      exact binding, quorum, ρ, the leaf's public data with its SSZ proof), each machine writes `partial-N.json`,
      `combine` checks and combines.
    - Output files follow ethstaker-deposit-cli's names and contents, so tools that read its files read ours:
      `pq_registrations/pq_registration_data-<timestamp>.json` (EIP-8483 registrations and 128 B consolidation
      entries) and `deposit_registrations/deposit_registration_data-<timestamp>.json` (EIP-8205), plus an EIP-8559
      file per share. Signatures go in as produced (since leanVM 0.26, the leaf index is big-endian).
    - By default `deposit sign` requires each share's one-off record next to its key, matching key and chain, and
      refuses while a running duty signer holds the records directory (tlxmss's single-writer lock). The one-off
      region is its own guard partition, so a cold copy is the normal way to sign. A loudly named developer override
      lifts the checks. Rejected: trusting the operator to bring the right record, since the sign-once policy is only
      as good as the record it reads.
13. **Round 1 for one-off leaves is made at key generation (proposed).** ρ is fixed per leaf and independent of the
    message, so the ceremony forms ρ for the one-off region and stores it with the cluster files. Cold signing and
    pre-signed exits become a single pass. A one-off leaf's signing instance is its fixed kind, bound by the layout,
    so the binding precedes release as the keystore ERC requires; signers still check ρ against the proven
    commitment. Not done for duty leaves: whether early ρ exposure is acceptable there is an open question.
14. **EIP-8559 is the leaf-record interchange.** It is EIP-3076 (format version "6") plus `used_leaf_ranges` per
    leanXMSS key, and replaces the EIP-3076 extension we had proposed. It carries leaf ranges and drops per-leaf
    roots, so an imported used leaf can't be re-opened for a retry; a migrated share never needs one. An import is a
    union of ranges and puts the signer at recovery level 1, behind the boot fence. The windowed guard stays the
    internal record. `pubkey` is the group key, the same at every operator, so files are kept per share: a union of
    several operators' files only over-refuses, but another operator's file in place of your own can miss leaves.
15. **Consolidations need no proof of possession.** Under consensus-specs #5987 and EIP-8483 PR #12927, a source is
    authorised by its withdrawal address, registers no PQ material and burns no leaf of the target's key. So the
    one-off region caps nothing; the only fan-in limit is EIP-8483's per target.
16. **Orbit membership is fixed one epoch ahead.** The attesting set of E + 1 is fixed at the start of E, so round 1
    at slot 20 of E sees it. At the fork the upgrade epoch and the next are drawn late, and their round 1 runs just
    in time or the duty is skipped.
17. **Round 1 stays on QBFT COMMIT; carrying it in duty-fetch headers is a documented alternative.**
    ![Critical path of a PQ attestation duty](fig/pq-round1-critical-path.svg)
    - **The alternative:** the VC sends its round-1 shares as a request header on `GET attestation_data`. Charon
      exchanges them after the decision, and returns ρ, the leaf, the quorums and the commitment proof in response
      headers.
    - **What it gains:**
      - no epoch-ahead selections POST and no state carried between epochs, which makes it simpler for VC teams;
      - ρ forms only after the decision, so there's no early-ρ question;
      - headers stay small in pq-orbit, at about 3 signatures per slot for 100 validators.
    - **What it costs:** since Gloas, charon starts attester consensus at slot start, so the decision usually lands
      around 1 s, before VCs ask at about 3 s. On COMMIT, ρ is ready with the decision and served at once. In
      headers, the shares arrive only with the VC's fetch, so the extra exchange (a quorum of VCs, one p2p round)
      starts at about 3 s and lands on the publish time: about 0.4–0.7 s later, which gives back the head start
      that starting at slot start buys.
    - **Why it isn't the default:** we don't spend hot-path time we can avoid. Charon could serve both through the
      round-0 post-decision exchange, which entry 27 removed; the header path would now need its own exchange. A VC may use the header path as its first
      integration, and measuring both on the same duty traces is part of the first devnet trial.
18. **consensus-specs v1.7.3: one-off leaves 1 and 2 go dormant; unsigned deposits need tooling guards.** Orbit is in
    Izar (EIP-8558), EIP-8205 preregistrations and voluntary exits are gone (#6056, #6069), and Izar deposits carry
    the VRF root in place of a signature.
    - **Leaves stay reserved, signing is off.** Dropping leaves 1 (deposit binding) and 2 (exit) would change every
      layout and every key; keeping them costs nothing, since the ceremony already precomputes their round 1. Nothing
      signs them unless dormant one-offs are enabled explicitly, with a flag that says "no consensus consumer yet". A
      binding signed today for a consumer that never lands would burn a sign-once leaf for nothing, and one that lands
      with another message format could not be re-signed at the same leaf.
    - **Leaf 0 stays live.** The EIP-8483 proof of possession (Heze registration of BLS validators) is unchanged.
    - **Unsigned deposits are front-runnable again.** Without a signature or a preregistration, the first deposit for
      a key sets its execution address, and a later one tops it up. Mitigations in our tooling: submit privately,
      fund with a small first deposit and wait for its finality before the rest, and refuse to deposit to a key the
      beacon node already knows (or has pending) with another execution address. This is weaker than a binding: it
      narrows the race, it doesn't close it.
    - **sys-asm constants follow the devnet pin** (38c6ece0, orb-devnet-1), not sys-asm#64, which is held for
      hegota-devnet-2.
19. **Hybrid p2p everywhere, no flag.** Every host, including run, DKG, relay and tests, uses TLS 1.3 with
    X25519MLKEM768 only: no Noise, no QUIC and no classical fallback. `p2p.Config.MainlineSecurity` turns this off,
    but only for tests that need a classical peer, and no command sets it.
    - Released peers and relays already negotiate the group through Go's TLS defaults. The BLS DKG test, which runs
      over relays, and the simnet duties tests pass with hybrid hosts.
    - Peer authentication stays secp256k1. A post-quantum peer identity is later work: an ENR's 300 bytes can't hold
      an ML-DSA key.
    - Before a cluster mixes with Pluto, check that rust-libp2p's rustls negotiates X25519MLKEM768.
20. **PQ routes on the normal validator API listener.** The dedicated loopback or unix-socket listener, and its 403
    for other addresses, are gone (lead, 12-27). The rule is the BLS one: the validator API reaches only its VC.
    - Selections and randomness aren't scoped per caller, so whoever reaches the API gets every validator's. That's
      the same exposure as the BLS API's duty data.
    - The separate listener didn't fit containers: compose and Kurtosis put the VC in another container.
    - Every response stays `Cache-Control: no-store`.
    - This reverses the outcome of the second review's P2-7; the fourth pass should look at it.
21. **charon answers the VC's validator lookups and duties for PQ keys** (lead, 12-27, Q3/Q6).
    - **Why intercept:** the BLS handlers can't carry 40-byte keys. Intercepting also means charon and its VC see one
      set of duties, and charon serves only duties it can run as a DV.
    - **What's served:**
      - only the cluster's validators: ids of other validators never reach the beacon node, and their entries are
        dropped;
      - the beacon node's entries as it wrote them, so the VC parses what its beacon node would have sent;
      - no proposer or PTC duty, with the beacon node's dependent root kept, since charon doesn't run those as PQ DV
        duties yet. A VC would otherwise try to sign a block with its share. This isn't the final shape.
    - A `PQDutySource` behind the routes asks the beacon node on every call for now. The PQ scheduler will answer from
      its own view instead.
22. **Heze and Izar are in charon's fork schedule.** go-eth2-client has no data version for them.
    - `ForkAt` and `ConsensusVersion` name the fork of an epoch: "izar" goes in `Eth-Consensus-Version`, as Silver
      sends and expects it.
    - `DataVersion` stays the version of go-eth2-client objects, so Heze and Izar epochs report Gloas. A PQ attestation
      duty carries unversioned attestation data, so it needs no version of its own.
    - An unknown fork is an error once it's active, since charon would run on wrong rules. Before activation it stays
      the fork readiness warning, so operators can upgrade in time rather than have charon refuse to start weeks
      early.
23. **Event topics beyond `head` are best-effort.** Silver refuses a whole subscription for one topic it doesn't serve
    (`chain_reorg`), and charon's scheduler and fetcher feed from that stream.
    - On a 400, charon probes `head` with each optional topic once, then resubscribes in one stream to the topics the
      node serves. One stream keeps gossip, block and head events in order, which the block timing metrics need.
    - A node that refuses `head` is an error.
    - The narrowed set holds until restart. Without `chain_reorg`, charon learns of reorgs only from head events'
      dependent roots, which it already checks.
24. **The layout's anchor epoch is the network's PQ fork epoch, never defaulted.** Validator clients pin a key from
    its keystore and take the anchor from their chain config (Silver: the Izar fork epoch). So a key made with any
    other anchor can't sign: the VC refuses every selection charon sends it.
    - `charon alpha pq dkg` and `create cluster --pq --dealer` take the anchor from charon's network table
      (`eth2util.Network.PQForkEpoch`). No public network has scheduled its PQ fork yet, so for now the anchor is
      required as `--pq-fork-epoch`, renamed from the old free `--pq-anchor-epoch` with its default 0.
    - A given value that differs from the table is refused. Zero is valid: devnets put Izar at genesis.
    - The keystore gets no layout fields for it (lead, 12-29).
    - `charon alpha test registration`'s bench keys keep anchor 0. They're throwaway keys that are timed, never
      signed with.
25. **One operator's bad round-1 shares don't cost the COMMIT path.** A decision certificate holds exactly a quorum of
    COMMITs, ⌈2n/3⌉, which is t at charon's thresholds. So it has only one complete signing quorum. When a VC sent bad
    shares (Silver with the old tag), every duty that operator committed to fell back to round 0. The hook now gets
    every COMMIT (`PQHook.ObserveCommit`), its own and its peers', in or outside the certificate. The component forms
    rho from any complete quorum of the decided round and value, and retries pending DVs when a later COMMIT arrives.
    - Shares are masked per quorum, so one share can't be checked on its own. After a failing quorum, the component
      tries every complete quorum: at most 120 at charon's thresholds, at about 6 µs each. Operators that appear only
      in failing quorums are logged and counted (`core_pqdv_round1_share_rejected_total{peer}`, by peer name).
    - A bad share can't choose rho. c_e is a hash of rho, so every quorum that combines gives the same value; a second
      value would be a collision, and it's refused.
    - Only the decided round and value count, and only the first COMMIT per source and round, since an honest node
      commits once per round. With no complete quorum, as with two bad operators, the duty was left to round 0 (since
      entry 27: no selection, the duty is missed).

26. **A VC pins each key from its own keystore, not from charon's lock (proposed, under review).**

    **What a pin is for.** Before a signer releases anything message-dependent at a leaf, it needs fixed public values
    to check charon against:
    - the group key, t, n and the leaf ranges;
    - the cache root, which every leaf's commitment proof must verify against.

    Without a trusted root, whoever supplies the commitments could get a share opened at a leaf under a randomness
    value of their choosing. That's why charon isn't trusted to choose them (entry 8).

    **What changed.** The VC used to read these values from charon's `cluster-lock.json`. The profile said it MUST
    also check the expected lock hash and every node signature, but Silver did neither, by the lead's decision that the
    VC doesn't adjudicate. The VC now reads them from its own threshold keystore. Its operator's key generation wrote
    that keystore after validating the full cache, and it already carries `cache.hash_tree_root`. The anchor epoch is
    the network's PQ fork epoch, from the VC's chain config. Charon alone checks the lock: every node signature and
    the key origin.

    **Why:**
    - **Independence from charon's files.** charon and the VC have separate mounts, so the VC's secrets stay out of
      charon's container. Under that layout, a VC that read charon's unsigned-checked lock would trust a file that
      charon's host can rewrite. Its own keystore sits on its own mount. A compromised charon then can't move the
      root the VC checks proofs against; it can only cost duties.
    - **A smaller VC.** The VC needs no lock parser, no node-signature verification, no expected-lock-hash
      configuration and no origin policy. The lock stays charon's format, free to change while it's v0.
    - **One lock authority.** charon does every lock check in one place.
    - **It fails closed for message-dependent output.** If the keystore's root differs from the lock's, every proof
      charon serves fails at the VC, and the VC releases no round-2 part. The cost is liveness, not safety.

    **Costs and limits:**
    - **The trust root is local.** It's a file the operator's own tool wrote, not something every node signed. An
      attacker who can write to the VC's keystore directory can change the root. The same attacker could replace a
      lock file too, and can already reach the encrypted share and the leaf record.
    - **Imported keystores.** A VC handed keystores it didn't generate, by a dealer or by migration, has no
      first-hand validation behind the root. Import paths SHOULD check the keystore against a lock whose signatures
      they verify. A VC MAY always check against the lock as well.
    - **A wrong root shows up as liveness, not as a clear error.** A VC with the wrong root refuses every proof. The
      operator needs a log line that names the root mismatch, not just "proof failed".

    **Conditions (12-29 external review).** The keystore pin stands only with all of these:
    - **Only approved shares are activated.** A trusted local provisioning step validates the cache, the complete
      lock, its signatures, the origin and the intended deployment once. It then publishes the approved keystores into
      the signer's input directory atomically, after success.
      - A keystore can exist after a failed ceremony, because the DKG exports keys before final lock agreement. So a
        VC must never activate every keystore it finds in a directory.
      - Where mounting the wrong complete directory is plausible, compare against an independently configured
        deployment identifier.
    - **charon can't write the pin.** A read-only VC mount isn't enough if charon can write the underlying file.
    - **M2–M4 stay together:**
      - the proof check against the fixed pin, before any message-dependent output (round 1 runs without a proof);
      - the record pinning the signer inputs;
      - recovery by default on every signer start whose storage freshness is uncertain, with clone exclusion as an
        operational requirement.

      A pin carries no history of used leaves or votes, so it never replaces recovery.

    **Not claimed.** This entry doesn't claim the following, and nothing relies on them:
    - that a wrong or tampered pin only costs liveness;
    - that one opening per leaf under a charon-chosen randomness value is harmless;
    - anything about what fewer than t openings of a second codeword leak.

    Those are open cryptographic questions. The intersection argument (2t − n greater than the number of
    equivocating indices) holds at 3-of-4 with one equivocating index. At 2-of-3 it holds only with none.

    **Rejected alternative:** the VC verifies the lock itself (the expected hash and all node signatures).
    - It's stronger only where the keystore's root could be wrong while the lock is right.
    - It costs every VC team a lock parser and signature checks over a format that's still changing.
    - It's equivalent to the keystore route when both files sit on the same disk.

    **Where it lives:** tlxmss `Pin::from_keystore` (468f179); Silver `distributed-mode-devnet1` (1f6c60ae); ERC step 2
    of signer-only Loading (babeab6a); distributed-validator-specs #17 "Keys and the Cluster Lock" (38b425d). An external
    review is asked to challenge it.
27. **No post-decision round 0 on devnets: rho comes from COMMITs, or the duty is missed.** The priorities are safety,
    performance and simplicity over completing every duty, and round 0 bought only liveness.
    - **Why:** since entry 25, rho also forms from COMMITs outside the decision certificate. An external review
      estimated 0 of 48 cluster duties lost without the fallback in the restart and offline readiness trace. What
      round 0 still covered (a restarted node's lost shares, a late node, a bad share with no extra COMMIT, a decision
      above K) is rare enough to give up.
    - **What goes:** a peer protocol, the round-0 share slot, the VC's just-in-time post and retry, and a code path
      in charon and every VC. COMMITs shrink from 240 B to 180 B of shares per 3-of-4 attestation at K = 3.
    - **What stays:** every check on the decision, round, value, membership, proof and cutoff; rho from the
      decided round's COMMITs, the certificate's and any seen later (ObserveCommit), until `RhoWait`. A DV still
      without rho then gets no selection: its VC signs nothing and opens no leaf.
    - **Given up:** the one-fault completion target (flow spec §3). With one faulty operator and an unlucky view, a
      node can miss a duty.
    - **Proof refetch:** a VC posts the same entry again, byte for byte; shares are deterministic, so it's a
      DUPLICATE answered with the proof. After the decision no share is ever taken.
    - **To add it back:** the round-1 contexts keep their QBFT round numbers and the share array is rounds 1..K, so
      a post-decision round is an extra round, not a renumbering.
28. **The validator client's files are published only after the lock is agreed, in their own tree.** Keystore
    pinning (entry 26) holds only if a VC activates approved shares, and the ceremony exports each keystore before the
    final lock agreement.
    - **charon's tree:** `pq/`, with the lock, each validator's public keystore (now written by the ceremony) and its
      cache. **The VC's tree:** `pq-validator-keys/`, a sibling, with the encrypted shares, their passwords, the
      one-off records and `one_off_rho.json`, plus the lock hash as a deployment identifier.
    - **Atomic:** the VC's tree appears in one rename after the lock is signed by every operator and written. A
      failed ceremony leaves no `pq-validator-keys/`, so a VC that loads every keystore in that directory can't pick
      up an unagreed key. Its leftovers stay in `pq/`, which charon refuses to run with (`CheckNoSecrets`).
    - **Separate mounts:** the VC's secrets never enter charon's container, and charon's cache stays out of the VC's.
      A sibling rather than `validator_keys/pq/`, which BLS VCs mount today.
    - **Formats are v0:** no reader for the old single tree.

29. **Lock v2.0.0, a key plan derived from the definition, and the v1 data layout.**
    - **One lock format.** A leanXMSS cluster's lock is the `cluster` package's v2.0.0: v1.12's definition fields
      without deposit amounts and compounding (Izar deposits are unsigned; `withdrawal_address` reads as the execution
      address), plus `scheme`, `layout` and `lifetime_epochs`; each validator is its 40-byte key and its cache's root,
      SHA-256 and size. The hashes are the v1.12 SSZ helpers, checked against independently computed fixtures. There
      is no signature aggregate (a leanXMSS signature of the lock would burn a leaf of every key): every operator's
      node signature over the lock hash is required. The spike's experimental lock is refused.
    - **Nothing derivable is stored.** The anchor is the network's Izar fork epoch; the start is max(anchor, epoch of
      the definition timestamp); the ranges follow from the layout and the lifetime, with no overrides. Keys made
      before a network schedules Izar can't derive their anchor: that is the BLS migration case, post-v2.
    - **v2.0 keys are attestation keys.** The one-off leaves and the attestation window, no rare-duty classes:
      proposals and PTC aren't v2.0 duties, and leaving the classes out keeps key generation smaller. They come back
      with a later layout version.
    - **The key origin is `dkg_algorithm`,** as protocol/version (`leanxmss-dkg/1`, `dealer/1`): operators must run the
      exact ceremony version, not merely matching charon versions, and a dealer's lock needs `--dealer` everywhere.
    - **The data layout is v1's.** `cluster-lock.json`, `caches/`, a fresh `participation.json` for charon;
      `validator_keys/keystore-<i>.json` and `.txt` for the VC, published in one rename after lock agreement. charon
      derives its combiner's metadata from the lock, so there is no public keystore file to keep in step. Whether
      `charon run` refuses readable secrets in its data dir, given that `validator_keys/` sits there, is open.
    - **One CLI, leanXMSS only.** `charon create cluster --dealer`, `charon create dkg`, `charon dkg`; the definition
      carries what the `--pq-*` flags used to. A test network gives its slot duration and Izar fork epoch with
      `--testnet-slot-duration` and `--testnet-izar-fork-epoch`. BLS keys need charon v1.x.

30. **Cluster shapes are a product list, not the library's rule** (12-30, after an independent shapes review).
    - charon offers 2-of-3 for tests, 3-of-4, 4-of-6 and 5-of-7. The tlxmss library accepts more, such as 3-of-5,
      4-of-7 and 3-of-6, and it stays the authority on what can run. charon's check names the shapes we support.
    - **5-of-7 over 4-of-7 for two Byzantine operators.** At two faults, both QBFT agreement (2Q − n − 1 = 2) and
      signing overlap (2t − n − 1 = 2) protect a 5-of-7 key, and it meets the early-release condition t + Q > n + b.
      4-of-7 has agreement only.
    - **Agreement is per duty instance; a leaf is per key and target epoch.** If honest operators assigned different
      slots to one key's epoch (a reorg or differing duty views), two QBFT instances could decide different data for
      the same leaf, and only signing overlap with the VCs' leaf records would protect it. All four offered shapes
      keep signing overlap of at least one at their stated tolerance, so this is a test to add, not a gap. The test:
      two duty views assigning different slots in one epoch.
    - QBFT's comparison-failure path isn't covered by the regular-path agreement argument. Multi-round tests are needed
      with attestation comparison on.
31. **Leaf 0's one-off material is back in v2 output** (12-30, for EIP-8483 migration this week).
    - The ceremony and the dealer provision each share's one-off record (bound to the lock by its sidecar) and the
      precomputed round 1 of the one-off region again, published with the keystores in
      `validator_keys/one_off/keystore-<i>/`. Only leaf 0, the proof of possession, is signed; leaves 1 and 2 stay
      dormant.
    - **Open: the VRF root.** An EIP-8483 registration's `pq_data` is the XMSS key and a VRF root, and the one-off
      engine refuses a key without one. v2.0 keys have no VRF (lock spec decision 3). Either keys for migration get a
      VRF tree and the lock a `vrf_root`, or registrations carry a zero VRF root, which can't ever produce a reveal,
      so the validator would never propose until rotation (EIP-8581) sets one.

32. **Migration keygen: a VRF tree per key, keys before Izar is scheduled, registration by validator order**
    (12-30, closing 31's open question with option B).
    - **One group VRF seed per key.** The ceremony and the dealer make it, every operator's keystore holds it, and its
      root goes in the lock's validator (`vrf_root`, hashed after `public_key`), the keystore and the registration's
      `pq_data`. No duty signs with it yet: proposals come with the next milestone.
    - **The VRF range is slots 0 to (definition epoch + 2 × `lifetime_epochs`) × 32 − 1.** The root depends on the
      range, so every operator must derive the same one: it depends only on the definition, not on the network's Izar
      epoch, which may be unscheduled at key time. It starts at slot 0 because tlxmss's ceremony ABI covers slots
      `0..vrf_slots`. Twice the lifetime leaves room for a fork scheduled up to a lifetime after the definition. The
      cost is about 0.56 µs a slot per operator (`lean_vrf` at leanVM 5693a0f): 4.4 s and 77 KB of cache for a
      3-year key made at genesis; on mainnet today, with about 16M slots already elapsed, about 31M slots and 18 s per
      key. A first-slot parameter in the ceremony ABI would make that 7.9M slots and 4.4 s on any network.
    - **Keys before Izar is scheduled.** The key plan no longer refuses a network without an Izar epoch: the anchor is
      then the definition's epoch, and in general the start is max(Izar epoch, definition epoch), so a key made before
      the fork, scheduled or not, starts at leaf 2^24. Once Izar is scheduled no earlier than the definition, the lock
      derives the same ranges with the real anchor, and the window covers the first `lifetime_epochs` epochs from the
      fork. The keystore's layout manifest keeps its provisional anchor, which nothing reads. A fork scheduled before
      the definition's epoch changes the ranges, and tlxmss refuses the cache at the open: a safe failure.
    - **Registration pairs by validator order.** `charon create registration` takes the v2 lock and the cluster's v1
      BLS lock and pairs their validators by index, checking only that the counts match and that no BLS key repeats.
      There is no formal link between the two keys in either lock: the proof of possession over (chain, BLS key,
      leanXMSS key) is the link, and each withdrawal address sends its own registration, so a wrong pairing is one the
      address owner signs off on. `--bls-public-keys` goes, for one way in.
    - **One command for registrations.** The cold-machine transport (`sign`, `combine`, `fetch`) moves under
      `charon create registration`, whose `--prepare` writes the request. `charon alpha pq deposit` goes, and with it
      the EIP-8394 deposit binding, its leaf-1 and leaf-2 one-off kinds and `alpha test registration --request
      deposit`: Izar deposits are unsigned and exits need no validator signature, so nothing consumed them. A
      binding-based flow can come back if a binding does. The BLS `charon deposit` commands are unchanged.
    - **Open:** the one-off region's other leaves still get a precomputed round 1 from tlxmss (`OneOffLeaves`); only
      leaf 0's is used. Trimming it is a tlxmss change.
33. **One layout, no rare-duty machinery, no pq flags** (12-31, slop sweep for the attestation-only milestone).
    - `eth2util/dvlayout` keeps `orbit-v0` only. Removed:
      - `gasper-v0`, since nothing targets the consensus-specs `pq` branch now;
      - the rare-duty classes and their counters (`Plan`, `Allocate`, `RareLeaf` and the class sizing), which no
        signing path used. v2.0 keys have none.
    - Proposals and PTC will bring classes back with a layout version, designed alongside VRF reveals rather than
      revived from this code. tlxmss still knows both layouts and the classes; charon only produces and accepts
      orbit-v0 one-off and attestation ranges.
    - `charon alpha pq test` is now `charon alpha test dkg`. The ceremony's size comes from the definition's key plan,
      so `--pq-leaves`, `--pq-threshold` and `--pq-validators` are gone, and `--pq-bytes-per-leaf` is
      `--bytes-per-leaf`.
    - The keygen bench (`alpha test registration --groups keygen`) times a v2.0 key, the one-off leaves plus the
      attestation window, and loses `--layout` and `--role`.
    - `alpha test registration` takes `--lock-file` for the leanXMSS lock and `--bls-lock-file` for the BLS lock, as
      `create registration` does.
    - Unused helpers are gone: `pqregistration.DecodeRegistration` and `ExecutionCredentials`, and `pq.WriteLock`.
34. **One beacon client: the typed Izar client** (12-31, charon v2 step 2).
    - Our go-eth2-client fork carries Izar (`spec/izar`, `api/v1/izar`, five `Izar*` interfaces). charon's multi-BN
      wrapper covers them, and `eth2util/pqapi` is deleted.
    - The PQ router serves the VC typed answers re-encoded from that client, not the BN's raw JSON: one client, one
      view. Validator records now carry 40 B keys where Silver's BN writes the padded 48 B form; Silver accepts both,
      and charon still accepts both as lookup ids.
    - Proposer duties for leanXMSS are served on `/eth/v2` only (empty for cluster keys); the v1 route answers 400,
      since its dependent root differs and no Izar VC calls it.
    - `ForkAt`, `ConsensusVersion` and `DataVersion` report Heze and Izar as themselves; the "report Gloas" workaround
      is gone. The fetcher clamps payload attestation data to Gloas, the last version go-eth2-client models it at.
    - The beaconmock keeps its raw Izar handlers (they emulate Silver's BN) and now uses the `spec/izar` types for keys,
      VRF roots and the attestation submit.
35. **The normal scheduler and deadliner learn the scheme** (12-31, charon v2 step 3). There is no second scheduler
    or deadliner.
    - **Scheduler:** given the cluster's leanXMSS keys (from the v2 lock), from the Izar fork it resolves their indices
      and attester duties through the typed Izar client, caches each epoch's duties, and triggers them at slot start as
      it does gloas attestations. There is no aggregation, proposal, sync committee or PTC scheduling: the milestone is
      attestation-only.
    - **Orbit's lookahead:** E + 1's attesting set is fixed when E starts, so from E's first slot the scheduler fetches
      E + 1 for the VC's round-1 post at slot 20. At the fork the first epochs are just in time or their first slots
      are skipped.
    - **One view:** the validator API serves the VC the scheduler's cached duties (`NewPQSchedulerDuties`), not a
      second beacon node answer. The cache keeps an epoch only once its set is fixed (at most one epoch ahead of the
      ticked slot) and only an answer that resolved some of the cluster's keys (a lagging head is asked again). A chain
      reorg drops the epochs after it, as it drops BLS duties.
    - **Scheme, not fork:** a cluster's scheme comes from its lock. A v2 lock is leanXMSS-only (mixed migration
      clusters are Q7, later), so from Izar the scheduler resolves only its leanXMSS duties. The leanXMSS deadline
      applies only with `core.WithLeanXMSSAttesters()`, so a v1 BLS cluster keeps its deadlines after Izar.
    - **Deadliner:** from Izar an attester duty expires at its publication deadline, 11/20 of the slot
      (`core.LeanXMSSAttesterDeadline`, with no margin). The share-release cutoff stays in the PQ component
      (`pqdv.DeadlineFunc`, SignBudget earlier): it gates releasing shares, not the duty's expiry, so it isn't a
      deadliner deadline. BLS deadlines are unchanged.
36. **The consensus attachment and an automatic restart barrier** (12-31, charon v2 step 4).
    - **The attachment:** the QBFT hook is `CommitAttachment`, a scheme's per-duty data on COMMITs (leanXMSS round-1
      shares). Wire messages and tags are unchanged.
    - **The barrier needs no operator input** (`FenceAuto`, the default):
      - a readable participation mark resumes;
      - a missing or unreadable one recovers: the node observes every PQ instance up to the last slot before C + 3 and
        logs why, and `core_pqdv_restart_recovery_until_slot` gives the earliest participation slot;
      - it's never treated as a first use.

      The key ceremony and the dealer write a fresh mark, so a new cluster resumes at once. The explicit modes remain
      only for the ceremony and tests. BLS duties are unaffected.
37. **A node that decides before it prepares releases no shares: accepted** (12-31, seen once in four readiness runs).
    - **What happened:** in slot 71 of one run, one node reached a quorum of COMMITs before a quorum of PREPAREs. It
      decided without sending its own COMMIT, so its round-1 shares were never released. Node 2, restarted in slot 68
      and holding no shares that epoch, was in every decision certificate. No complete quorum formed within RhoWait,
      and two validators missed the slot.
    - **Possible fix, not made:** a decision certificate proves that a quorum held a prepared certificate for the
      value in that round. So a node that decides from COMMITs could send its COMMIT for the decided round and value
      afterwards, carrying its shares. Releasing shares for a decided value is no weaker than releasing them on a
      prepared certificate.
    - **Decision (01-01):** no change. The consensus rules stay as they are, for simplicity, and the rare miss costs
      liveness only.
38. **Keystores name their chain; the deposit proof is back at leaf 1** (12-31, tlxmss `checksum-and-deposit-pop`).
    - **Checksum and chain:** the threshold keystore's checksum now covers every clear field (ERC-8519 style), with new
      `chain_id` and `role` fields. charon passes the lock network's chain id to the export and the dealer, refuses a
      network whose chain id is outside 1 to 2³¹−1 before a ceremony, and checks `chain_id` and `role` against the
      pin at every signer open. tlxmss checks only the range; the comparison with the lock is charon's.
    - **Deposit proof:** consensus-specs #6117 signs Izar deposits again. `charon create deposit` signs the EIP-8394
      message (ethereum/EIPs#12968 at 1917feab) at leaf 1, binding the lock's withdrawal address and a required
      `--max-effective-balance`. It signs with local shares only, since the key ceremony precomputes round 1 for leaf
      0 alone. The file has no calldata until the contract is fixed. A draft: a change to the message burns leaf 1 of
      any key that signed the old one.
39. **`charon run` serves a v2 lock, with two accepted deviations from the design** (01-01, charon v2 step 5; the
    lead accepted both).
    - **Decision 1: no scheme interface in parsigdb or sigagg.** `core/pqdv.Component` collects the leanXMSS partials
      and combines them.
      - *Why:* parsigdb fires when any t partials match, and sigagg combines any t shares. A PRAWNS combine needs one
        complete quorum named in advance: its members' round-2 blocks, at one leaf, under the ρ that quorum formed.
        Partials from two quorums don't combine, even when there are t of them. "Any t matching" can't say that.
      - *What is shared:* the scheduler and deadliner (log 35), QBFT with the commit attachment (log 36), the fetcher,
        dutydb, the validator API, parsigex (the component supplies its verify function) and bcast. Only collecting and
        combining partials are leanXMSS-specific.
      - *What the alternative costs:* a trigger in parsigdb keyed by quorum, leaf and ρ, and a sigagg that takes the
        combining key and the public cache. That spreads one scheme's rules over two BLS components, and buys no safety:
        the leaf record and the quorum rules live in the component either way.
    - **Decision 2: one assembly, `app/leanxmss.Wire`, not `wireCoreWorkflow`.**
      - *Why:* `wireCoreWorkflow` builds the BLS path: share keys, parsigdb, sigagg, aggsigdb, the BLS duty types and
        their feature flags. A v2 lock has none of them. Branching inside it for every component would put the
        leanXMSS case in the middle of the BLS one.
      - *What it reuses:* the same constructors, with the leanXMSS options: `scheduler.New` plus `SetLeanXMSSKeys`,
        `fetcher.New`, QBFT with `RegisterCommitAttachment`, `dutydb` with the BLS retention, `validatorapi` with the
        selections routes, parsigex and bcast. `charon run` calls `Wire` for a v2 lock and adds peerinfo, the
        monitoring API and the beacon node's head and reorg events. The readiness harness builds every node with
        `Wire`, so it tests what `charon run` runs.
      - *BLS untouched:* `app.Run` branches on the lock version before any BLS wiring. A v1 lock takes the unchanged
        path, and nothing in it learned about leanXMSS.
      - *Folding it in later:* once a cluster can hold both schemes (migration, Q7), one assembly has to serve both.
        That needs the scheduler to resolve both sets of duties and route each duty type by scheme, and bcast to accept
        both signed types. The pieces already take options, so it's a merge of the two wiring functions, not a
        redesign.
    - **Startup checks:** the beacon node's Izar fork epoch must equal the lock network's, since the leaf layout counts
      epochs from it. A share keystore, password or signer record readable in charon's data or lock directory is a
      warning, not a refusal. `pq.RunLock` takes the lock as the loader verified it, honouring `--no-verify` as for
      v1.
    - **Broadcast:** the combined signature becomes a `core.IzarAttestation` (the decided data, the duty's committee and
      validator index), and bcast submits it with `SubmitIzarAttestations`. The harness checks that every combined
      attestation reached the beacon node.
    - **Validator indices resolve each epoch,** as for BLS validators. The scheduler resolves the lock's keys with each
      epoch's duties and gives the component their indices (`SubscribeLeanXMSSIndices`, `SetIndices`). A validator the
      beacon node learns later (a deposit after start) gets duties at the next resolution without a restart. charon
      starts even if the beacon node knows none yet.
    - **Readiness (8 s slots, every node from `Wire`):** all 48 attestations combined. After the attestation kickoff
      (2 s into the slot, when a normal VC signs): p50 133 ms, p95 1.10 s, max 1.18 s. The tail is the slots led by the
      offline node, which decide in round 2.
    - **Limit:** the run takes either key origin, with a warning for a dealer's keys.
40. **A fresh participation mark after the first possible duty waits out the epoch** (01-01, lead decision).
    - **Case:** a data dir restored to the key ceremony's state holds a fresh mark ("never voted") on a node that did
      vote. The clock fence already covers instances in flight at boot.
    - **Rule:** in the default mode, a fresh mark found once the cluster's first possible duty slot (the layout's
      anchor epoch) has begun rises to the last slot of the current epoch, durably, with the restart-barrier warning
      and gauge. The node observes for the rest of the epoch, at most 6.4 min, once. A cluster started before its
      first duties, or a node with a mark, resumes at once.
    - **Cost:** a post-Izar cluster's first start waits out its epoch, while its validators aren't active anyway; an
      Izar-genesis devnet started after genesis loses up to one epoch of attestations, once.
41. **`dkg_algorithm` names the ceremony type; the operators' signatures are the attestation** (01-01, lead
    decision).
    - **What each field says:** `dkg_algorithm` names the type of key ceremony that made the keys (`leanxmss-dkg/1`,
      `dealer/1`). The operators' signatures in the lock are their attestation: each operator's address signs the
      cluster terms, and its ENR signature covers the completed ceremony, so together they say the terms are correct
      and that operator completed the DKG.
    - **Who relies on it:** whoever relies on a cluster checks with its operators, ideally through something credible,
      such as the operator company's ENS name resolving to the operator address. That ties the signing key to the
      operator and to its attestation that it ran the DKG. This is the v1 trust model, unchanged.
    - **So no command gates on the field:** the operators' attestation carries the assurance, and per-command
      `--dealer` flags and refusals added none.
    - **Changes:**
      - `charon create cluster` has no `--dealer` confirmation: as in v1, it is a trusted dealer, and its help says so.
      - `charon create registration`, `create deposit` and `alpha test registration` have no `--dealer` flag. They read
        the origin from the lock and log it; they refuse neither origin.
      - charon run no longer warns about a dealer's keys; `pq.ReadLock` takes no import mode.
    - **Kept:** `dkg_algorithm` in the lock and the keystore origin, pinned into tlxmss so a keystore and its lock
      agree. It names the ceremony type for incident response and v1 parity.
    - Supersedes the import flags of design log 29 and the dealer warning noted in design log 39.
42. **charon run learns the Izar epoch from the beacon node; custom networks run at standard timing** (01-01, lead
    decision).
    - **Bug:** `charon run` panicked on every v2 lock. `newETH2Client` read the lock's 40-byte leanXMSS keys as 48-byte
      BLS keys for the simnet beacon mock. The readiness harness calls `leanxmss.Wire` directly, so it never ran that
      code. `eth2PubKeys` now returns none for a v2 lock. `TestPQDVCharonRun` runs `app.Run` on a key ceremony's v2
      lock against the Izar beacon mock over HTTP, and closes the gap.
    - **No new flags.** `charon run` keeps its existing custom-network flags (`--testnet-name`, `-fork-version`,
      `-chain-id`, `-genesis-timestamp`). It takes slot timing (`FetchSlotsConfig`) and the Izar fork epoch (the fork
      schedule) from the beacon node's spec, as the BLS path learns its forks.
    - **The anchor check:**
      - On a network charon knows, the keys' anchor is the network's Izar epoch, and the beacon node must agree.
      - On a custom network, the anchor is the definition epoch at standard timing (12 s slots, 32 slots per epoch):
        the lock spec's start = max(Izar, definition epoch), with Izar assumed at or before the definition epoch,
        which holds for an Izar-at-genesis devnet. `charon run` refuses a beacon node that schedules Izar later. It
        warns when Izar is earlier, because signers anchored at the network's Izar epoch then derive other leaves and
        refuse every duty.
      - `TestPQDVCharonRun` shows the beacon node's value decides: a mock of the same chain that schedules Izar one
        epoch later is refused.
    - **Why a beacon node value is safe to rely on:** the signers derive each leaf themselves. DVTEE anchors its layout
      at its own `config.yaml` `IZAR_FORK_EPOCH` (`signer/src/leanxmss.rs`), and Silver at its chain spec's PQ fork
      epoch (`crates/vc/src/args.rs`). Silver refuses a selection that names another leaf. tlxmss records one root
      per leaf. A wrong anchor at one charon therefore yields refusals and missed duties, never a second message at a
      leaf.
    - **Removed:** `--testnet-izar-fork-epoch` and `--testnet-slot-duration` from `charon create cluster`, `create
      dkg`, `dkg`, `create registration`, `create deposit` and `alpha test registration`. Shorter slots and fewer slots
      per epoch remain only in tests (the readiness harness, the beacon mock, test networks registered in code).
    - **Addendum (01-01): a custom network has Izar at genesis.** The definition-epoch anchor above broke the normal
      case of a cluster made after Izar. The signers anchor at `IZAR_FORK_EPOCH` (0 on a devnet) and map the definition
      epoch to leaf A + defEpoch, while keys anchored at the definition epoch held A for it, so every duty would be
      refused.
      - `pq.KeyPlan` now anchors a custom network's keys at 0 and starts them at the definition epoch (the lock spec's
        start = max(Izar, definition epoch)). A cluster made after genesis skips the leaves of the epochs before it.
      - A pre-defined network that hasn't scheduled Izar yet (a migration before the fork) keeps the definition epoch as
        the stand-in anchor.
      - `charon run` refuses any difference between the keys' anchor and the beacon node's Izar epoch, on known and
        custom networks alike, with both epochs in the error. There is no warning case left.
      - `TestKeyPlanCustomNetworkAfterGenesis` checks that a custom-network cluster made at epoch 225 holds exactly the
        leaves an orbit-v0 layout anchored at 0 maps its epochs to.
43. **Recovery and liveness acceptance** (01-01, from the viability review). These are `TestPQDVLiveness` scenarios at
    8 s slots with mock VCs, one cluster each. E is the first measured epoch, and the VCs post E+1's shares at slot 20
    of E. Latency is combined after the attestation kickoff. Every scenario asserts safety: one root per (key, leaf)
    at every VC, every combined signature verifies, and there is one signature per duty.
    - **Restart after the post** (node 1 restarts at slot 21 of E): 72 of 72 duties combined across E to E+2, none
      lost. The new process holds none of E's or E+1's shares, so a certificate with node 1 in it waits for the fourth
      COMMIT: 79 waits, all of which formed rho. Latency p50 98 ms, p95 231 ms, max 319 ms.
    - **Restart plus another node offline** (node 3 down from slot 21 of E to the end of E+1): 40 of 72 combined.
      Every duty after the restart in E (8) and all of E+1 (24) were lost, as expected, because only two nodes held
      shares. E+2 recovered fully, because the restarted node held the shares its VC posted to it. 141 waits, 48
      formed rho, 93 VC reports without a selection. No unsafe release.
    - **Delayed COMMITs** (node 2's COMMITs 300–800 ms late, its instance paused while it waits): 48 of 48 combined,
      with no waits, because the other three decide and form rho. Latency p50 119 ms, max 255 ms.
    - **Stale but readable mark** (`TestStaleParticipationMark`): charon resumes from a restored older mark, as the
      review said. With the wall clock right at boot, the clock fence still covers every instance it voted in before,
      however late it restarts. With the clock more than `restartMargin` behind, it could vote a second time in the
      instances the clock misses. That case rests on QBFT counting this operator as its one fault and on the signer's
      leaf record (one root per leaf), not on charon. A local fix can't tell an old file from a current one. The
      options are trusted time at boot (as DVTEE does) or peer-witnessed marks: open.
    - **Host job-0005 K4, slot 117:** a decide-before-prepare (log 37) at a share holder, while the restarted node
      (no shares) was in the certificate, lost the slot at every node. It was 1 of 67 instances, and nothing unsafe
      happened (`pqdv-review/k4-slot117-analysis.md`). The amplifier is the restart's share loss. The fix is in the
      VC, with no consensus change: post the current and next epoch's entries again when the middleware's event stream
      reopens. A replay releases nothing new. A Silver patch is proposed; the mock VC has the same gap.
    - **The four "round-1 post of epoch 1 failed" lines at startup** are the fresh-mark guard (log 40) refusing
      epoch-1 shares as LATE on a node started mid-epoch with a fresh mark. Not a bug.
    - **New metric** `core_pqdv_rho_total{outcome}`: decided, waited and later.
    - **With the VC re-post on reconnect** (01-01; Silver `f25013c1`, the mock VC `4dfe6cc4f`): the VC posts its
      remaining entries again when charon restarts. Restart after the post: 72 of 72, and every rho now forms from the
      decided COMMITs (288 decided, no waits; before, 79 waits), p50 94 ms, max 338 ms after kickoff. Restart plus
      another node offline: 71 of 72 (before, 40 of 72); only the restart slot itself was lost. p50 121 ms, max 1.20 s.
44. **The participation fence is written when an instance starts, not at a round deadline** (01-01, host job-0006 B1
    slot 79).
    - **Cause:** with the round-1 leader offline, each node's first message of the slot is its round-2 ROUND-CHANGE, at
      the round-1 timeout. `Participating` wrote the fence (fsync, rename, directory fsync) on the QBFT loop right
      there. It stalled about 1.16 s at all three nodes, past round 2's absolute deadline, and round 3 decided after
      the PQ cutoff (`pqdv-review/QBFT-ROUND2-STALL.md`).
    - **Fix:** a `CommitAttachment.Starting` hook, which `runInstance` calls once before `qbft.Run` for an instance this
      node votes in. The durable write happens in round 1's slack. `Participating` still guards every message, and
      returns at once once the mark is written, so no vote leaves before its slot's mark is durable.
      `TestSlowFenceOfflineLeader` fails without the fix (round 3) and passes with it (round 2).
    - **To confirm on the host:** `core_pqdv_participation_fence_write_seconds` and the debug log "PQ participation
      fence written" with its duration.

45. **The validator API answers the duties a leanXMSS cluster doesn't run, with no effect** (01-01, lead decision;
    host C1 job-0007 found Silver answering forwarded committee subscriptions with a 400). For a v2 cluster:
    - **Success, dropped:** beacon committee and sync committee subscriptions (otherwise proxied), sync committee
      messages and contributions, and voluntary exits. Exits log at info, because an operator submits them by hand.
    - **No duty:** sync committee duties answer an empty list and sync committee selections an empty result, so a VC
      never prepares sync work. A sync committee contribution request gets a 404.
    - Nothing reaches the beacon node or the BLS handlers (`core/validatorapi/pqnoop.go`, `TestPQNoOpEndpoints`). BLS
      clusters are unchanged. Stripping the code behind these duties comes later.
46. **`charon run` gives leanXMSS consensus its sniffer and its duty deadline** (01-01, host job-0008: C1's four
    `charon run` nodes panicked at genesis).
    - **The panic:** `charon run` built `leanxmss.Config` without `Sniffer`, so `runInstance`'s deferred sniffer call
      dereferenced nil when the first instance ended. The readiness harness set one, so it never showed. `charon run`
      now passes the consensus debugger's `AddInstance`, as BLS does, so `/debug/consensus` covers leanXMSS too, and
      `runInstance` skips a nil sniffer.
    - **The leak it hid:** the leanXMSS assembly subscribed the fetcher to the scheduler directly, without BLS's
      deadline-bounded async retry (`core.WithAsyncRetry`). An instance that decided nothing never ended: it changed
      rounds for ever. Each duty's fetch, and the instance it proposes in, now runs under the duty's deadline (the
      leanXMSS publication deadline, 11/20 of the slot), and `Node.Stop` shuts the retryer down.
    - **The test that misses neither again:** `TestPQDVCharonRun` runs the real `app.Run` assembly over HTTP to the
      Izar mock (which now serves attestation data) until one consensus instance has finished and reached
      `/debug/consensus`. It reproduces the panic without the fix.
    - The other test hooks of `leanxmss.Config` (`Gater`, `Attachment`) fall back to the production duty gater and
      the component itself when nil, so `charon run` needs neither.
47. **v2 keys carry the proposer, preferences and PTC ranges** (01-01, lead decision: "account for PTC in the
    ranges, keep an eye that the size of the committee changed recently"; `/workspace/pqdv-proposals-ptc-design.md`
    §1). A key's leaves are fixed when it's made and a registered key can't change them, so keys for a public devnet
    need these ranges before anything signs at them. Only attestations are signed today.
    - **The ranges** (`dvlayout.ClassRanges`, tlxmss `Layout::orbit_v0`):
      - class 0, block proposals and payload envelopes: 4,096 leaves from `2^30`;
      - class 1, proposer preferences: 2,048 from `2^30 + 2^16`;
      - class 2, PTC: an epoch window of one leaf per epoch of the key from `2^30 + 2·2^16`, at
        `2^30 + 2·2^16 + (e − start_epoch)`, with no counter.

      An 8-week key goes from 12,616 to 31,360 leaves: about 45 GB sent per operator at 3-of-4 and a 151 MB cache.
    - **Why a window for PTC, and why committee size doesn't matter.** A validator holds at most one PTC seat per
      epoch: in Izar `get_active_validator_indices` is the attesting set, an epoch's committees partition it, and
      `compute_ptc` draws a slot's seats from that slot's committees only (consensus-specs v1.7.5,
      `specs/izar/beacon-chain.md`). `PTC_SIZE` went from 32 to 64 in v1.7.5, and orb-devnet-2 sweeps its core size.
      Both change how often a validator gets a seat (about 28 % of epochs for a core validator at v1.7.5, nearly every
      epoch on small networks), not the bound, so the window never runs out while any counter would. If a later spec
      lets a validator sit in two slots' committees of an epoch, two PTC duties of one epoch share a leaf: the signer's
      leaf guard refuses the second message (a missed duty, not a second signature), and the window must change.
      `dvlayout.TestPTCWindow` and tlxmss `the_ptc_window_gives_each_epoch_of_the_key_one_leaf` pin the rule.
    - **Sizes follow the lifetime alone, with no overrides:**
      - from 8 weeks on, the larger of tlxmss's default class size and the 8-week pace (4,096 / 2,048), so 2^14 each
        for 3 years;
      - shorter keys keep the 8-week pace per epoch: the next power of two of `ceil(pace × lifetime / 12,600)`. That
        keeps test keys small: an 8-epoch key adds 4 + 2 + 8 leaves, where a flat 4,096 / 2,048 floor would have added
        about 6k to every key of the readiness ceremony;
      - no PTC window past 2^16 epochs (the class region): `create cluster` and `create dkg` warn, as the default
        3-year lifetime has none. Such a key attests and proposes but never votes in the PTC.
    - **What didn't change:** the keystore format and the lock (the ranges stay derived; `cache_root` covers them),
      the signers (DVTEE picks its one attestation range and adds guard partitions for the rest; Silver checks
      `covers(leaf)`), and the region geometry (`CheckRanges` now admits the three classes from their bases, as tlxmss
      does). Keys made before this are refused on load (formats are v0): regenerate the shadow-devnet keys.
    - **Later, with the duties:** the paced proposer and preferences counters and their recovery floor, and
      `PTCLeaf(epoch, start)` (tlxmss already has `Layout::ptc_leaf`).
48. **PTC votes are leanXMSS duties of the same workflow** (01-02, proposals and PTC design §3.2, §6; phase 1 of
    `/workspace/pqdv-proposals-ptc-design.md`). A cluster's keys with a PTC range vote in the PTC from Izar, through
    the attestation path's scheduler, deadliner, QBFT with the commit attachment, pqdv component, parsigex and bcast;
    there is no second stack.
    - **Leaf:** `dvlayout.Layout.PTCLeaf(epoch, start, lifetime)`, the key's PTC window leaf of the epoch, as tlxmss's
      `Layout::ptc_leaf`. The VC derives it itself and refuses any other. The component keys its state by (duty type,
      slot), and a leaf binds to one slot, so a second PTC seat of a validator in an epoch, which Izar never assigns
      (log 47), is refused as `LEAF_BOUND_ELSEWHERE`, never signed at the same leaf.
    - **Round 1:** PTC entries (`"duty": "PAYLOAD_ATTESTATION"`, round-1 context code 6 as the flow spec's table, K = 1)
      ride the same epoch-ahead selections post as attestations, and on the PTC instance's COMMITs.
    - **Timing:** the scheduler triggers at the payload due time (6 s), as on the BLS path; QBFT decides one
      `PayloadAttestationData` per slot (nodes can see different timeliness). From Izar the deadliner expires the duty
      at the PTC deadline, 3/4 of the slot (9 s), with no margin; the share cutoff is `SignBudget` earlier. With K = 1
      and the round timer anchored at 6 s, a slot whose round-1 leader is offline misses its PTC votes: a liveness cost
      of PTC only, which earns no reward in Izar.
    - **Data:** Izar keeps the Gloas `PayloadAttestationData` container, so charon carries a beacon node's `izar`
      answer as Gloas data (`core.NewVersionedPayloadAttestationData`); the signing domain comes from the slot's fork.
      A slot without a block releases nothing.
    - **Wire:** `payload_attestation_data` answers the decided data with the `Eth-DV-Selections` header (by its
      `DOMAIN_PTC_ATTESTER` signing root), `POST /eth/v1/beacon/pool/payload_attestations` takes `PQ_PARTIAL_V1`
      partials, and charon submits the combined vote with `SubmitIzarPayloadAttestationMessages` (go-eth2-client fork:
      `izar.PayloadAttestationMessage` with an `XMSSSignature`).
    - **Keys without a PTC range** (a key past 2^16 epochs today; mainnet-class keys if the network-class key plan
      lands): the scheduler gives them no PTC duties (`SetLeanXMSSPTCKeys`; one info log and
      `core_scheduler_leanxmss_ptc_skipped_total` per epoch), the VC posts nothing for them, a posted entry gets
      `NO_PTC_RANGE`, and a decided value naming one releases nothing for it (debug log). Never an error loop.
    - **Restarts:** the participation mark and the clock fence cover PTC instances as attestations (the mark is the
      highest PQ slot voted in, of either type).
    - **Peer partials:** parsigex decodes a PQ partial of a PTC duty as a `PQPartial`, as for attestations
      (`core.ParSignedDataFromProto`); before, a PTC partial would have been read as BLS signed data and dropped.

    **Informed guesses for the lead's review** (01-02, lead offline; each taken from the design doc or the nearest
    existing rule, all cheap to change):
    1. **PTC duty code 6 in the round-1 mask context.** What: `Round1Context(key, 6, slot, r)`. Why: the flow spec's
       duty table numbers PAYLOAD_ATTESTATION 6. Alternative: a new code block for rare duties. Silver and DVTEE must
       use the same code when they add PTC.
    2. **K = 1 for PTC, and accept a missed PTC vote when the round-1 leader is offline.** Why: the design (§6) and the
       existing default; PTC earns no reward in Izar. Alternative: K = 2 with a PTC-specific round timer ending before
       the 9 s deadline, costing another 20 B per quorum per vote and timer code.
    3. **Izar payload attestation data carried as Gloas data.** Why: the container is unchanged and charon's data
       version enum has no Izar; only the signing domain differs, and it comes from the slot's fork. Alternative: add
       Izar to charon's `DataVersion` across its encoders (wider change, no behaviour difference today).
    4. **The VC asks for PTC data at the payload due time (50 % of the slot), when charon triggers.** Why: matches the
       scheduler's trigger and leaves 3 s before the PTC deadline. Alternative: the PTC due time (75 %), which is the
       latest a vote counts, with less slack.
    5. **Keys without a PTC range get no PTC duties at all** (scheduler filter), rather than duties that fail later.
       Why: the coordinator's direction for mainnet-class keys; no consensus instance, no error loop. Alternative: keep
       the duties and let the VC skip them (wasted instances).
    6. **The beaconmock draws a slot's PTC from that slot's attesters** (at most one seat per validator per epoch), as
       Izar does; its old hash draw gave validators several seats per epoch, which the PTC window forbids.

49. **Key plans by network, minimal keys, and the PTC window in its own region** (01-02, lead decisions; the leaf growth
    of design log 47 sized every key for a small devnet).
    - **Counted classes by network** (`pq.KeyProfile`, `dvlayout.ProfileClassLeaves`, tlxmss `Profile`). Keys are made
      offline, so the profile comes from the network's name, hardcoded with margin, like the anchor:
      - **mainnet-class** (a pre-defined network): proposer and preferences each
        `ceil(2 × 2 × 32 × L × 8,192 / 35,000,000)` leaves. That's twice the expected proposer leaves (block and
        envelope, 2 per proposal) of a maximum-balance 8,192 ETH validator on 35M ETH of stake, since proposers are drawn
        by effective balance (EIP-8558): 378 for 8 weeks, 2,463 for a year, 7,387 for 3 years. A typical 2,048 ETH
        validator gets 8× its expected count. At 25M ETH the max-balance margin falls to about 1.4. Preferences take
        the proposer size (one leaf per proposal).
      - **devnet** (a custom network): the 8-week paces of design log 47 (4,096 and 2,048), as rare duties are 10–50×
        more frequent on small networks.
    - **One size for all keys of a cluster.** There is no per-key balance option; balance only sizes the small
      counted classes. `charon run` warns, once and in the background, if a key's expected proposer leaves over its
      remaining lifetime (from the beacon node's total active stake) exceed half its class
      (`leanxmss.warnProposerClass`). A class that runs out misses proposals; it never signs twice.
    - **PTC on by default; `--minimal` opts out.** `charon create dkg` and `charon create cluster --minimal` record
      the definition layout `orbit-v0-minimal`: the same regions with no PTC window, so these validators never take
      part in the PTC (which earns no rewards in Izar), for about half the key-generation work. The layout is hashed
      in the definition (field 15) and named in each keystore's `layout` record, so signers see it. `dkg_algorithm`
      stays the ceremony type only.
    - **The PTC window moves to its own region from 2^31** (`dvlayout.PTCBase`, tlxmss `PTC_WINDOW_BASE`): epoch `e`
      at `2^31 + (e − start_epoch)`, for a key of any lifetime. It was in class region 2 and omitted above 2^16 epochs,
      with a warning at creation, now removed. Class region 2 (counted PTC) stays gasper-v0's. The regions stay
      disjoint: one-offs below 2^4, attestations in `[2^24, 2^30)`, the counted classes in their 2^16 regions, and the
      PTC window within `[2^31, 2^32)` (`TestRegionsDisjoint`, tlxmss
      `the_regions_of_every_profile_are_disjoint_and_fit_the_tree`). Keys made before this are refused: regenerate.
    - **Sizes:**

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
    - **Key lifetime and expiry.** `charon create --key-lifetime` takes an integer and a unit: `y` (365 days), `m`
      (30 days, not minutes), `d`, or `h` (for tests). It rounds up to epochs of 384 s and defaults to `3y`. Izar has
      no key rotation, and rotation is expected in a following fork, perhaps about nine months after Izar, so three
      years is a safe default and confident operators may choose one or two. The definition keeps `lifetime_epochs`.
      `charon run` makes expiry visible without noise:
      - an info line at startup with the keys' remaining lifetime and last usable epoch;
      - the gauge `core_pqdv_key_remaining_epochs`;
      - one warning each as 90, 30, 7 and 1 days are crossed, and at expiry (once at startup for the smallest
        threshold already inside), naming the remedy: a new cluster and consolidation, or rotation once the spec adds
        it;
      - an error at most once per epoch per key when a key has no leaf left for a duty, which is skipped
        (`core_pqdv_key_exhausted_total`).
    - **Informed guesses for the lead's review** (made while the lead was offline):
      1. **The PTC window sits at 2^31 for every orbit-v0 key,** not only for keys longer than 2^16 epochs. One rule
         for every key is simpler than a second base for long keys. The alternative was to keep short keys in class
         region 2; it saves nothing, since the leaf count is the same.
      2. **The mainnet-class constants:** 35M ETH total stake, an 8,192 ETH validator, a margin of 2, at least 16
         leaves, and preferences at the proposer size (your "equal"). The alternative was to size for 2,048 ETH (four
         times smaller classes); the classes are already under 3 % of a key.
      3. **Mainnet-class means every pre-defined network** (`eth2util.IsBuiltinNetwork`: mainnet, Hoodi, Sepolia,
         Goerli, Gnosis, Chiado). A custom network is devnet-class. The alternative was a mainnet-and-Hoodi-only list.
      4. **`3y` is 3 × 365 days, 246,375 epochs,** not the earlier 246,544 (3 × 365.25 days + 1), so the flag's units
         mean what they say.
      5. **The runtime proposer check warns below a margin of 2** (the key plan's own margin). It reads the stake by
         paging validator indices 10,000 at a time, once at startup in the background. The typed client won't fetch
         every validator unfiltered. The alternatives were a margin of 1, or no runtime check.
      6. **`core_pqdv_key_remaining_epochs` is one cluster-wide gauge, not per key.** A cluster's keys share one key
         plan and expire together. A pubkey label would add cardinality with no information.
      7. **Exhaustion is detected at the round-1 post,** the earliest point a duty's leaf is checked against the key.
         It logs an error once per key per epoch, and the duty is refused there (`LEAF_OUT_OF_RANGE`), which skips it.
      8. **`alpha test registration`'s keygen bench times a full mainnet-class key,** the key a migration makes.
      9. **tlxmss `Layout::id` names `orbit-v0-minimal` for an orbit layout without the PTC class.** The dealer
         refuses a minimal key whose ranges cover the PTC window. `Layout::orbit_v0` stays the devnet profile with
         the PTC window, which DVTEE and Silver use for leaf mapping only.
    - **Follow-ups outside this change:**
      - Silver's distributed mode refuses a keystore whose layout isn't `orbit-v0`
        (`crates/vc/src/pq_variant/distributed/mod.rs:198`), so it must accept `orbit-v0-minimal` after its tlxmss
        bump.
      - DVTEE should be checked for the same.
      - The devnet scripts (`/workspace/pqdv-devnet/up.sh`, `c2-up.sh`) pass `--key-lifetime-epochs`: switch them to
        `--key-lifetime` when their charon pin moves.
      - PTC duties (the other branch) should use `dvlayout.Layout.PTCLeaf` / `HasPTCWindow`, since the window's base
        moved.
50. **PTC votes keep K = 1: the round timer ends round 1 after the PTC deadline** (01-02, overnight integration of
    logs 48 and 49).
    - **Tried K = 3** (the lead's default, to stop missing the PTC votes whose round-1 leader is down: 7 of 45 in the
      readiness run's offline epoch). It signed nothing more: the readiness run still missed such a vote (slot 97,
      consensus timeout at the deadline with no round change).
    - **Why:** the eager_ahead_split timer anchors a duty's rounds at its slot offset, which for a PTC duty is the PTC
      vote due time (9 s of a 12 s slot, core/slotoffset.go), one interval ahead. Round 1 therefore ends at 10 s,
      after the 9 s deadline, and no later round can decide in time. So K = 1, as log 48 chose. This is the BLS Gloas
      path's timer, so a BLS cluster misses the same PTC votes.
    - **To sign them:** a PTC round timer whose round 1 ends well before 9 s (for example rounds anchored at the 6 s
      payload due time: 7, 8 and 9 s), then K = 3. It changes the BLS path's PTC timing too, so it's left for the
      lead. PTC earns no reward in Izar.
    - **Integration of the two branches:** log 48's PTC code now uses log 49's `Layout.PTCLeaf` and
      `Layout.HasPTCWindow()` (the PTC window's base moved to 2^31, and minimal keys have none). A key whose layout
      has no window answers `NO_PTC_RANGE`, and a key with no leaf left for an attestation logs the exhaustion error
      once per epoch.
    - **Informed guesses for the lead's review:**
      - K = 1 for PTC, reverting the requested K = 3, on the evidence above.
      - No PTC-specific round timer yet, since it would change the BLS path.

51. **Host jobs 0013/0014: a keyless proof eviction, Silver asking for PTC data too early, and restart reposts**
    (01-02).
    - **K1/K4 slot 148 (an attestation missed at every node) was a Silver keyless bug, not the harness.**
      - Node 0's silver-vc sign went to DVTEE without the commitment proof of its leaf (`commitment_proof_required`).
      - Silver's keyless client kept 4 proofs per key and evicted the smallest leaf. With PTC, each epoch's post adds
        an attestation leaf and a PTC leaf, and PTC leaves lie above 2^31. So the slot-20 post of epoch E (adding
        E+1's leaves) evicted E's attestation proof seconds before E's slot-20 duty needed it.
      - Fixed in the Silver fork: proofs go oldest first, and 8 are kept.
      - The host misread node 3's mock VC (offline in that epoch, calling the placeholder address) as node 0.
    - **C1: every PTC vote missed; B1 slot 37 missed.**
      - silver-vc asked for PTC data on payload-available, near the slot start. charon agrees PTC data only from the
        payload due time, so Silver's 5 s request timeout expired first.
      - Fixed in the Silver fork: a distributed validator asks at the payload due time.
      - charon already waits for the decided value for an early request; `TestPQPTCDataEarlyRequest` pins that.
      - B1's slot 37 was the restart slot, and its PTC round-1 leader was the restarted node. That node only
        observes every instance its participation mark covers, so the vote missed as an offline-leader one does
        (K = 1, log 50). The readiness harness now expects it.
    - **Restart reposts:** the mock VC noticed a restart only when charon's URL changed at a slot start.
      - With silver-vc, a node keeps its address, so the mock never reposted ("posted again: 0").
      - With mocks only, it could see the placeholder mid-restart and repost into nothing.
      - It now follows the node's start count (`Started`), falling back to the URL.
    - **K1's 12 PTC waits without ρ** were in slots 34 and 53, in epoch 1. That's before the measured epochs and
      inside DVTEE's start fence, which refused node 0's PTC round-1 shares (`refused_floor`). This is expected.
    - **Informed guesses for the lead's review:**
      - In distributed mode Silver fetches PTC data at the payload due time (its 50 % phase) and ignores
        payload-available. The other option was to keep the early fetch with a longer timeout.
      - Keyless proof retention is 8 per key, in insertion order.
      - A PTC vote of the restart slot whose round-1 leader is the fenced node is an expected miss. The real fix is
        the PTC round timer (log 50, the lead's call).

52. **QBFT on block-sized values: upload dominates, because every message carries the value** (01-02, proposals
    step 1, `core/consensus/qbft/blockvalue_internal_test.go`).
    - **Setup:**
      - charon's real QBFT, transport, signing and libp2p, with 4 nodes in one process;
      - a proposer duty whose value is an Electra block padded with 1 KB transactions, as a stand-in for an Izar
        block with about 1.3 MB of leanXMSS attestation signatures;
      - a link model per node: one upload queue at 1 Gbps or 100 Mbps, plus 35 ms one way;
      - rounds end at 1.5 s, 3.5 s and 6.5 s (the Gloas proposer round, then linear);
      - 5 runs per cell.
    - **Results** (decided at every live node, time from start; wire is bytes sent by all nodes in the instance):

      | Upload | Value | Leader up: p50 / p95 | Wire | Round-1 leader down (round 2): p50 / p95 | Wire |
      |---|---|---|---|---|---|
      | 1 Gbps | 100 KB | 122 / 126 ms | 3.6 MB | 1.658 / 1.664 s | 2.8 MB |
      | 1 Gbps | 500 KB | 160 / 163 ms | 14.3 MB | 1.693 / 1.700 s | 11.1 MB |
      | 1 Gbps | 1 MB | 191 / 196 ms | 28.5 MB | 1.748 / 1.759 s | 22.1 MB |
      | 1 Gbps | 1.5 MB | 222 / 241 ms | 42.7 MB | 1.773 / 1.785 s | 33.2 MB |
      | 100 Mbps | 100 KB | 180 / 183 ms | 3.6 MB | 1.744 / 1.749 s | 2.8 MB |
      | 100 Mbps | 500 KB | 422 / 423 ms | 14.3 MB | 1.961 / 2.039 s | 11.1 MB |
      | 100 Mbps | 1 MB | 783 / 785 ms | 28.5 MB | 2.422 / 2.434 s | 22.1 MB |
      | 100 Mbps | 1.5 MB | 1.120 / 1.126 s | 42.7 MB | 2.643 / 2.827 s | 33.2 MB |

    - **charon's own processing is small.** Without the link model, a 1.5 MB value decides in 59 ms for all four
      nodes together. The cost is the **wire: about 28× the value per instance**, because PRE-PREPARE, PREPARE, COMMIT
      and ROUND-CHANGE justifications all attach the full value (`transport.Broadcast`).
    - **What it means for proposals:**
      - At 1 Gbps a leanXMSS block decides in about 0.25 s, or about 1.8 s with the round-1 leader down. The second
        figure is mostly the 1.5 s proposer round. Both leave room before the 3.0 s block timeliness deadline, though
        not before orb-devnet-2's 2.0 s late-block injection.
      - At 100 Mbps, 1.5 MB takes 1.1 s with the leader up and 2.6–2.8 s with it down. That's a missed proposal once
        signing and publishing are added.
      - **A hash-only justification mode fixes it:** PREPARE, COMMIT and ROUND-CHANGE carry value hashes, and a node
        missing the value fetches it once by hash. The wire drops from ~28× to ~3–4× the value, because only the
        PRE-PREPARE carries it. That's roughly 0.5 s at 100 Mbps for 1.5 MB. It benefits BLS Gloas self-built
        proposals (multi-MB payloads) too.
    - **Harness lessons:**
      - `beaconmock.WithGenesisTime(time.Time{})` makes the mock's slot ticker spin. The chain age overflows
        `time.Duration`, so every next slot is already in the past, burning a core per mock. The slow-fence test has
        the same setting. Use a recent genesis.
      - Start nodes only after all have registered their QBFT handler.
      - A modelled send must outlive its instance.
    - **Informed guesses for the lead's review:**
      - The Electra stand-in value: SSZ-carried like a real block, so the per-message CPU cost matches; the byte count
        is what matters.
      - The upload model: 35 ms one way and one shared queue per node. The real network, with TCP slow start and
        relays, is likely worse.
      - The test-only send seam `Consensus.sendFunc`: nil in production.

53. **Beacon client differences on the orb-devnet-2 replica: Lodestar's validator records, Teku's REST schemas**
    (01-02, host job-0015).
    - **Lodestar:** its Izar validator records carry no `vrf_root`, `execution_address`, `max_effective_balance` or
      `version`. They give `withdrawal_credentials` instead, and the key zero-padded to 48 bytes. go-eth2-client
      required those fields, so charon never resolved its validators or duties. Those four fields are now optional
      on decode, and the execution address is taken from 0x01 or 0x02 credentials when it's absent. charon reads only
      the index, key and status. Lodestar's and Teku's attester duties also pad the key to 48 bytes, which
      `XMSSPubKey` already accepted.
    - **Teku, attestations:** `POST /eth/v2/beacon/pool/attestations` answers JSON with `Eth-Consensus-Version: izar`
      with 500. Its JSON request types list only the phase0 and Electra schemas, while its selector returns the Izar
      one. Its SSZ path resolves the Izar schema, whose layout matches ours (indices, data, then a fixed 2,264-byte
      signature). go-eth2-client now retries a JSON submission that fails with 5xx or 415 once as SSZ, with the same
      header. Lighthouse, Prysm and Silver accept the JSON form, so they never take the retry.
    - **Teku, PTC:** `POST /eth/v1/beacon/pool/payload_attestations` always parses with the Gloas
      `PayloadAttestationMessage` schema (a 96-byte BLS signature), for JSON and SSZ alike. An Izar message with a
      leanXMSS signature is refused with 400 ("SSZ sequence length exceeds max type length"), and nothing charon sends
      can change that. Only Teku-fronted nodes are affected: any other node's submit still gets the vote out. The
      upstream issue text is drafted.
    - **Informed guesses for the lead's review:**
      - Retry only on 5xx or 415. A 4xx other than 415 is taken as a real rejection, not a format problem.
      - JSON first and SSZ second, so the clients that already work see no change. SSZ first would save Teku a round
        trip but risk a format the other clients haven't been tested with.
      - An unknown VRF root and maximum effective balance are left zero rather than failing the record, because charon
        doesn't use them from the beacon node.
