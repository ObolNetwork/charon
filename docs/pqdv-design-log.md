# PQ DV design log

Short entries on why the post-quantum DV branch looks the way it does, so a later change can see the fence before
pulling it down. Newest last. Formats are v0 and change freely until something runs on a public devnet.

1. **Charon holds no signing secret.** It combines public data only: the cache rows, plus its own VC's randomness shares
   while a duty is in flight. The VC (or its signer) holds the share and the leaf record. A compromised charon can cost
   duties or elicit openings for locally admissible data. It can't extract seeds.
2. **Randomness shares ride on QBFT COMMIT.** A quorum that commits has also released enough shares to form ρ, so
   signing needs no extra round in the common case. The release threshold K is set per duty from charon's real round
   timers. A post-decision round 0 covers late nodes, and only a node holding the decision certificate releases.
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
   commitments from a file lets an in-place edit admit a second ρ for a leaf. The signer itself only uses the 18 B
   commitment per leaf; the 3,906 B rows are for combining, which is charon's job.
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
