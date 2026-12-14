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
8. **Signers keep commitments from the authenticated import in memory.** Rereading them from a file lets an in-place
   edit admit a second ρ for a leaf.
   - Proposed: a VC needs only the commitments (18 B per leaf, about 5.6 MB for a 3-year key), checked against a hash
     in its keystore, not the full 3,906 B-per-leaf cache. Charon owns and verifies the cache.
   - Under the one-fault, trusted VC-charon pair model, a wrong commitment at one VC costs liveness, not safety.
9. **Import states its expected origin.** DKG is the default and refuses any lock not signed by every node. Dealer mode
   is never inferred from missing signatures, since a stripped or failed-ceremony lock would then pass as a dealer lock.
10. **Cache replication should use charon's authenticated peers, not a torrent library or fountain codes (proposed).**
    Replication is rare (lost disk, new machine, dealer). Every peer holds a full, verified copy, so fetching different
    leaf ranges from each peer in parallel gives the speedup. An SSZ root of the cache lets each range be checked before
    it's written, with no new parser exposed to the network.
