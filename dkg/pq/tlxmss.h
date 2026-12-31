/*
 * The C ABI of the tlxmss signing steps (src/ffi.rs, src/steps.rs) and of a key ceremony over a host transport
 * (src/ffi/dkg.rs). Hand-written: keep it in step with src/ffi.rs and src/ffi/dkg.rs.
 *
 * Link the static library of `cargo build --release` (target/release/libtlxmss.a) with -lm -ldl -lpthread.
 *
 * Each function but tlxmss_signer_free, tlxmss_combiner_free and tlxmss_verify returns TLXMSS_OK or an error code, and writes the error
 * text, NUL-terminated and cut to fit, to `err` of `err_len` bytes if `err` is not null. A handle is safe to use from
 * several threads at once.
 *
 * Handle lifetimes: tlxmss_signer_free and tlxmss_combiner_free are safe against calls in flight on other threads. A
 * handle is a lock around its state: each call holds it shared, the free takes it exclusively, so the free waits for
 * the calls in flight, then drops the state (for a signer: the key share and the lock of its records). The free leaves
 * a small shell (a few dozen bytes) allocated and never reuses it, so a later call on the freed handle returns
 * TLXMSS_INVALID ("the signer is freed") instead of touching freed memory, and a second free does nothing.
 *
 * Passwords are byte buffers (`password`, `password_len`), UTF-8 as ERC-2335 asks (TLXMSS_INVALID otherwise). The
 * caller owns the buffer and wipes it after the call; the library reads it during the call only and keeps no copy
 * past the call, other than in buffers it zeroes on drop. It need not be NUL-terminated.
 *
 * The flow of a signing at `leaf` of the 40-byte `root` (a consensus signing root padded with 8 zero bytes, as the
 * pq specs sign it) with a quorum J of t operators:
 *   round 1: each member of J sends tlxmss_round1_share(leaf, J, context); release it only once `root` is fixed at
 *            `leaf`, under a context that names the step of the agreement that releases it;
 *   rho     = tlxmss_combine_round1(leaf, J, the parts in the order of J), checked against the commitment c_e;
 *   round 2: each member of J sends tlxmss_round2_shares(leaf, root, J, rho), which first records root at leaf;
 *   sig     = tlxmss_combine_round2(leaf, root, J, rho, the parts in the order of J), 2,264 bytes, verified.
 *
 * Combining needs no secret. A host that only combines, such as a DV client next to the validator clients that hold the
 * shares, opens a TlxmssCombiner (tlxmss_combiner_open_pinned) from the public cache and the clear fields of a keystore (or
 * of its public part, the keystore without `crypto`): it takes no password, never reads `crypto`, and checks rho,
 * combines both rounds and verifies exactly as a signer does, with the same results.
 */
#ifndef TLXMSS_H
#define TLXMSS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TLXMSS_OK 0
#define TLXMSS_INVALID 1 /* a null pointer or a malformed argument */
#define TLXMSS_REFUSED 2 /* a leaf with no key or with another root, a quorum without this operator */
#define TLXMSS_FAILED 3  /* a value that does not match its commitment, a signature that does not verify */
#define TLXMSS_LOAD 4    /* the keystore or the cache does not load */
#define TLXMSS_BUFFER 5  /* the output buffer is too small */
#define TLXMSS_PANIC 6   /* a panic in the library, as an I/O error on the records */
#define TLXMSS_ERASURE 7 /* temporary ceremony secrets could not be wiped (see the DKG section) */
#define TLXMSS_NO_COMMITMENT 8 /* a signer without a cache holds no verified commitment of the leaf: supply its proof
                                * with tlxmss_signer_add_proof, then retry the same call */

/* How tlxmss_signer_open and tlxmss_signer_open_pinned open the leaf records. There is no default: 0 is TLXMSS_INVALID.
 *   PROVISION: the first open after the ceremony. Makes the records directory if needed and a fresh record for every
 *              range; refuses (TLXMSS_LOAD) a directory that holds any record.
 *   RESUME:    every later open. Needs the record of every partition, bound to this share and to the cache it was
 *              kept under; refuses (TLXMSS_LOAD) a missing directory or record, a damaged or truncated record, and a
 *              record of another public key, cache, randomizer search version, operator index or partition. A partition
 *              that awaits its recovery fence stays pending and refuses its own leaves (TLXMSS_REFUSED); the other
 *              partitions sign. An exhausted partition stays exhausted. It never makes anything.
 *   RECOVER:   the records are lost or may be stale (a wipe, a restore from backup, a move to a new host). Keeps the
 *              records of this share that exist, makes the missing ones, and marks every partition that is not
 *              exhausted pending, durably, before it returns. A pending partition refuses round 1 and round 2
 *              (TLXMSS_REFUSED) until tlxmss_signer_raise_floor installs its fence: for the attestation partition the
 *              leaf of epoch F = U + k + 1, U the epoch of the first trusted upper bound on the time at boot and k
 *              the epochs of lookahead: C + 3 for the boot epoch C at k = 1 (U = C + 1). The caller computes it. For a
 *              counter partition the fence is its accepted recovery cursor, which may be its exclusive end (the
 *              partition is then exhausted). A damaged or foreign record is refused here too: move it aside.
 * The partitions of the records are the ranges of the key split at the regions of the layouts (the one-offs, the
 * attestation region, each counter class: tlxmss_signer_partitions), whatever the canonical ranges merge.
 * A byte-identical restore of old records cannot be told from current ones by the files alone: any restore of the
 * records goes through RECOVER. */
#define TLXMSS_OPEN_PROVISION 1
#define TLXMSS_OPEN_RESUME 2
#define TLXMSS_OPEN_RECOVER 3

/* The sizes of leanXMSS at leanVM bindings-v0.26.0 (N = 20, V = 80) and of the PRAWNS parts. A test of the crate checks
 * them against the Rust constants. */
#define TLXMSS_PUBLIC_KEY_SIZE 40 /* P || root */
#define TLXMSS_MESSAGE_SIZE 40    /* the signed root */
#define TLXMSS_VALUE_SIZE 20      /* N: a round-1 share, rho, and each chain value of a round-2 share */
#define TLXMSS_CONTEXT_SIZE 32    /* the context of a round-1 share */
#define TLXMSS_VRF_ROOT_SIZE 40
#define TLXMSS_SIGNATURE_SIZE 2264
#define TLXMSS_ROUND2_MAX 1600 /* 20 bytes for each of at most 80 chains */
#define TLXMSS_CACHE_ROOT_SIZE 32  /* the SSZ hash_tree_root of a cache */
#define TLXMSS_PROOF_FIXED 52      /* a commitment proof: the commitment (20) and the root of the key's rows (32) */
#define TLXMSS_PROOF_MAX 1076      /* then 32 bytes per level of ceil(log2 L) for L leaves: at most 32 levels */

typedef struct TlxmssSigner TlxmssSigner;

/* A range of leaves of a key, inclusive. A key covers a few sorted, disjoint ranges (at most 16); every other leaf of
 * the tree of height 32 is a public surrogate and cannot sign: the steps refuse it with TLXMSS_REFUSED. */
typedef struct TlxmssRange {
    uint32_t first;
    uint32_t last;
} TlxmssRange;

/* The fields of a key that the operator-signed cluster lock pins: the group public key, the SHA-256 of the public
 * cache, its SSZ hash_tree_root, the shape and the leaf ranges (canonical or not). A keystore's own cache.sha256 only
 * shows that the keystore and the cache came together; the pin shows they are the ones the operators agreed at the
 * ceremony. An open that reads the cache refuses one that does not give `cache_root`; a keystore whose
 * cache.hash_tree_root differs from it is refused by every pinned open. */
typedef struct TlxmssPin {
    uint8_t public_key[TLXMSS_PUBLIC_KEY_SIZE];
    uint8_t cache_sha256[32];
    uint8_t cache_root[TLXMSS_CACHE_ROOT_SIZE];
    uint32_t threshold;
    uint32_t operators;
    const TlxmssRange *ranges;
    size_t range_count;
    uint32_t origin; /* who made the key, as the lock records it: TLXMSS_ORIGIN_DKG (0) or TLXMSS_ORIGIN_DEALER */
} TlxmssPin;

/* The origin of a key. A keystore of a dealer (keystore field "origin": "dealer") opens only under a pin of
 * TLXMSS_ORIGIN_DEALER, and a key ceremony's only under TLXMSS_ORIGIN_DKG; the unpinned opens expect a key ceremony's. */
#define TLXMSS_ORIGIN_DKG 0
#define TLXMSS_ORIGIN_DEALER 1

/* Opens a key share without a pin: for ceremony tooling that checks its own output before a lock exists. A validator
 * client imports with tlxmss_signer_open_pinned. `mode` is a TLXMSS_OPEN_*. */
int tlxmss_signer_open(const char *keystore, const uint8_t *password, size_t password_len, const char *cache,
                       const char *records, uint32_t mode, TlxmssSigner **out, char *err, size_t err_len);

/* As tlxmss_signer_open, after checking the clear fields of the keystore against `expected` (not null): TLXMSS_LOAD if
 * any differs.
 *
 * The leaf records in `records` are a leaf guard per partition of the key (src/guard.rs): a base, a window of 64 leaves
 * above it with the root of each used leaf, and the last (leaf, root), constant size, written and synced (file and
 * directory) before tlxmss_round2_shares releases anything. Leaves of a range may complete out of order within the
 * window; a leaf below the window, or a used leaf with another root, is TLXMSS_REFUSED; an identical re-sign is
 * allowed. tlxmss_round1_share consults the same guard without I/O: it refuses a leaf below the window and a pending
 * or exhausted partition. The header of each record carries the group public key, the SHA-256 of the cache that the
 * open checked (the pinned one, for a pinned open), the version of the randomizer search, the operator index and the
 * partition, checked on every open. The commitments of the cache are kept in memory from the scan that checked its SHA-256; a later write
 * to the file never changes one.
 *
 * The signer owns the single-writer rule: it takes an exclusive lock on `records`/leafguard.lock before it reads or
 * writes a record and holds it until tlxmss_signer_free, so a second handle on the directory, in this or another
 * process, is TLXMSS_LOAD ("another signer holds the leaf records"). */
int tlxmss_signer_open_pinned(const char *keystore, const uint8_t *password, size_t password_len, const char *cache,
                              const char *records, uint32_t mode, const TlxmssPin *expected, TlxmssSigner **out,
                              char *err, size_t err_len);

/*
 * A signer without the cache (signer-only open).
 *
 * tlxmss_signer_open_proved loads a keystore without its public cache. `expected` is required: its `cache_root` is the
 * cache's hash_tree_root from the operator-signed lock, and the keystore must carry the same cache.hash_tree_root; a
 * keystore without that field does not support proofs (TLXMSS_LOAD: open it with its cache instead). It runs the
 * keystore checks of the ERC's Loading but the cache's; that the cache of that root is right is what the ceremony's
 * full check showed.
 *
 * The signer then needs a verified commitment c_e for a leaf before it releases any round-2 part there:
 *   - tlxmss_round1_share needs none, and marks the leaf as one whose proof it asks for;
 *   - tlxmss_round2_shares (and tlxmss_combine_round1) without one is TLXMSS_NO_COMMITMENT, before any record is
 *     written; it also marks the leaf as asked for;
 *   - tlxmss_signer_add_proof takes the proof of an asked-for leaf, verifies it against the pinned root and keeps c_e
 *     fixed: a later proof must give the same value. An unasked-for proof is TLXMSS_REFUSED and changes nothing; so is
 *     one for a leaf the guard closes. A proof that does not verify is TLXMSS_FAILED.
 * At most 4096 commitments and 4096 asked-for leaves are kept, the oldest forgotten first; a forgotten commitment is
 * verified again from a new proof against the same root. A signer without a cache cannot combine round 2
 * (TLXMSS_REFUSED); a combiner does that.
 *
 * The leaf records bind a versioned digest of the signer inputs: the commitment-proof scheme and the cache root, the
 * cache SHA-256 and size, the leaf ranges and layout, and the randomizer search version. It is the same for a signer
 * that reads the cache and one that takes proofs, so either may reopen the other's records; a change of any input,
 * the search version included, is a foreign record (TLXMSS_LOAD), so no retry runs under a changed search.
 *
 * A proof (TLXMSS_PROOF_FIXED + 32 * ceil(log2 L) bytes for L leaves: 532 for 16,952, 660 for 312,336) is the
 * commitment, the root of the key's rows and the sibling roots bottom-up of the key at list position k (its position
 * across the concatenated ranges) in the SSZ list of keys; with the zero subtrees to 2^32, L mixed in and the header
 * root it gives the cache's hash_tree_root (src/cache.rs, doc/formats.md).
 */
int tlxmss_signer_open_proved(const char *keystore, const uint8_t *password, size_t password_len, const char *records,
                              uint32_t mode, const TlxmssPin *expected, TlxmssSigner **out, char *err, size_t err_len);

/* The cache's hash_tree_root to `root` (computed by the open, or pinned for a signer-only open), and `*proved` 1 for a
 * signer without a cache, else 0. */
int tlxmss_signer_cache_root(const TlxmssSigner *signer, uint8_t root[TLXMSS_CACHE_ROOT_SIZE], uint32_t *proved,
                             char *err, size_t err_len);

/* Gives a signer without a cache the commitment proof of `leaf` (see above). A signer that reads the cache takes no
 * proof (TLXMSS_REFUSED). */
int tlxmss_signer_add_proof(const TlxmssSigner *signer, uint32_t leaf, const uint8_t *proof, size_t proof_len,
                            char *err, size_t err_len);

/* Raises the floor (the recovery cursor) of the guard partition that starts at `first` to `cursor`, durably (a
 * fresh-start floor); it never lowers a floor. The partition is named by its first leaf, never found by containment,
 * and `cursor` runs from `first` to the partition's exclusive end `last + 1`: at the end the partition is exhausted
 * and refuses every leaf. On a partition that awaits its recovery fence (TLXMSS_OPEN_RECOVER) it installs the fence in
 * the same durable write: that partition takes both rounds again, from `cursor`; the others are unaffected.
 * TLXMSS_REFUSED for a `first` that starts no partition or a cursor outside it. */
int tlxmss_signer_raise_floor(const TlxmssSigner *signer, uint32_t first, uint32_t cursor, char *err, size_t err_len);

#define TLXMSS_GUARD_ENABLED 0   /* the partition signs */
#define TLXMSS_GUARD_PENDING 1   /* it awaits its recovery fence */
#define TLXMSS_GUARD_EXHAUSTED 2 /* its floor is its exclusive end */

/* The guard state of a partition. The floor (the recovery cursor) and the base (the bottom of the retry window of 64
 * leaves) are kept apart: the window moves with the leaves signed, the floor only with a fence. */
typedef struct TlxmssGuardState {
    uint32_t first;
    uint32_t last;
    uint32_t state; /* TLXMSS_GUARD_* */
    uint32_t floor; /* every leaf below it is closed; up to last + 1 */
    uint32_t base;  /* the lowest leaf that is not closed, at least floor */
} TlxmssGuardState;

/* The guard state of the partition of `leaf`. TLXMSS_REFUSED for a leaf with no key. */
int tlxmss_signer_guard_state(const TlxmssSigner *signer, uint32_t leaf, TlxmssGuardState *state, char *err,
                              size_t err_len);

/* The partitions of the leaf guard, ascending: `*len` gets their count and `partitions` of `cap` entries gets them;
 * TLXMSS_BUFFER if `cap` is too small, with `*len` set. */
int tlxmss_signer_partitions(const TlxmssSigner *signer, TlxmssRange *partitions, size_t cap, size_t *len, char *err,
                             size_t err_len);

/* EIP-8559 (ethereum/EIPs PR #12926), the interchange of the used leaves of a leanXMSS key. tlxmss knows no chain:
 * the caller gives the 32-byte genesis_validators_root. The file has no per-leaf roots, so an import closes its leaves
 * and cannot re-serve an identical signature at one of them. Call both only while the signer signs nothing.
 *
 * The export writes the file (UTF-8 JSON, no NUL) of the key's used leaves to `json`: every leaf below each window, the
 * used leaves of the windows, the last signed leaves, and a pending or exhausted partition whole; empty signed_blocks
 * and signed_attestations, which the records do not hold. `*json_len` gets its length, also with TLXMSS_BUFFER when
 * `json_cap` is too small. */
int tlxmss_signer_export_8559(const TlxmssSigner *signer, const uint8_t genesis_validators_root[32], uint8_t *json,
                              size_t json_cap, size_t *json_len, char *err, size_t err_len);

/* The import is a union with the records: every partition that is not exhausted becomes TLXMSS_GUARD_PENDING, durably
 * (recovery level 1, as TLXMSS_OPEN_RECOVER), until tlxmss_signer_raise_floor installs its fence. A duty partition gets
 * its floor past the highest imported leaf in it; the one-off region gets exactly the imported leaves marked used, so
 * leaves 0 and 2 leave the deposit proof at leaf 1 open; no leaf is reopened. It sets level 1 whatever the open mode, so
 * open existing records with TLXMSS_OPEN_RESUME: an open with TLXMSS_OPEN_RECOVER already marks them pending, even when
 * the file is then refused. TLXMSS_INVALID for a file that does not parse; TLXMSS_REFUSED for another
 * interchange_format_version, genesis_validators_root, or a file with no item of the key (nothing changes then). `*blocks` and `*attestations`, if not NULL, get the counts of the key's signed_blocks and
 * signed_attestations, which the records do not hold: import them into the validator client's slashing protection. */
int tlxmss_signer_import_8559(const TlxmssSigner *signer, const uint8_t genesis_validators_root[32], const uint8_t *json,
                              size_t json_len, size_t *blocks, size_t *attestations, char *err, size_t err_len);

/* The one-off leaves after a key ceremony, so it leaves the files of a trusted dealer (see tlxmss_deal): the host
 * provisions each share's records (TLXMSS_OPEN_PROVISION in "one_off_records/"), runs a round 1 of a quorum for each
 * one-off leaf over its transport (tlxmss_round1_share, tlxmss_combine_round1, under a context that names this step),
 * and writes the values with tlxmss_signer_write_one_off_rho to "one_off_rho.json".
 *
 * tlxmss_signer_one_off_leaves gives the leaves of the one-off region of the key's layout that the key covers,
 * ascending: `*len` gets their count, `leaves` of `cap` entries gets them, TLXMSS_BUFFER if `cap` is too small (with
 * `*len` set). None for a key whose keystore names no layout. */
int tlxmss_signer_one_off_leaves(const TlxmssSigner *signer, uint32_t *leaves, size_t cap, size_t *len, char *err,
                                 size_t err_len);

/* Writes rho of the one-off leaves to the new file `path` (UTF-8 C string) in the format of a deal,
 * {"0x<pubkey>": {"<leaf>": "0x<rho>"}}: `count` leaves in `leaves`, exactly those of tlxmss_signer_one_off_leaves in
 * order, and TLXMSS_VALUE_SIZE bytes each in `rhos`. Each value is checked against its commitment (a signer without
 * the cache needs the leaf's proof first) before anything is written. TLXMSS_REFUSED for a key without one-off
 * leaves, TLXMSS_INVALID for other leaves, TLXMSS_FAILED for a value that does not open its commitment or a failed
 * write (an existing file too). */
int tlxmss_signer_write_one_off_rho(const TlxmssSigner *signer, const uint32_t *leaves, const uint8_t *rhos,
                                    size_t count, const char *path, char *err, size_t err_len);

/* Waits for the calls in flight, then drops the key share and releases the records (see "Handle lifetimes"). */
void tlxmss_signer_free(TlxmssSigner *signer);

/* `leaves` is the count of the leaves of all ranges of the key; tlxmss_signer_ranges gives the ranges. */
int tlxmss_signer_info(const TlxmssSigner *signer, uint32_t *id, uint32_t *threshold, uint32_t *operators,
                       uint32_t *leaves, uint8_t public_key[TLXMSS_PUBLIC_KEY_SIZE], char *err, size_t err_len);

/* The ranges of the key in canonical order into `ranges` of `cap` entries (16 always suffice); `*len` gets their count,
 * also with TLXMSS_BUFFER when `cap` is too small. */
int tlxmss_signer_ranges(const TlxmssSigner *signer, TlxmssRange *ranges, size_t cap, size_t *len, char *err,
                         size_t err_len);

int tlxmss_round1_share(const TlxmssSigner *signer, uint32_t leaf, const uint32_t *quorum, size_t quorum_len,
                        const uint8_t context[TLXMSS_CONTEXT_SIZE], uint8_t share[TLXMSS_VALUE_SIZE], char *err,
                        size_t err_len);

/* `shares` holds TLXMSS_VALUE_SIZE bytes for each quorum member, in the order of `quorum`. */
int tlxmss_combine_round1(const TlxmssSigner *signer, uint32_t leaf, const uint32_t *quorum, size_t quorum_len,
                          const uint8_t *shares, uint8_t rho[TLXMSS_VALUE_SIZE], char *err, size_t err_len);

/* The one-offs of a layout key sign at fixed leaves: 0 the EIP-8483 proof of possession, 1 the EIP-8394 deposit proof
 * of possession (signed once: the guard refuses another root; the message is in src/deposit.rs), 2 the exit. For a key
 * whose keystore names a layout, a spare one-off leaf (3 up to the end of the one-off region) is TLXMSS_REFUSED: a
 * re-bind of the deposit proof there needs the explicit flag of Signer::one_off_shares, which this ABI does not expose
 * yet. */
int tlxmss_round2_shares(const TlxmssSigner *signer, uint32_t leaf, const uint8_t root[TLXMSS_MESSAGE_SIZE],
                         const uint32_t *quorum, size_t quorum_len, const uint8_t rho[TLXMSS_VALUE_SIZE], uint8_t *share,
                         size_t share_cap, size_t *share_len, char *err, size_t err_len);

/* `shares` holds `share_len` bytes for each quorum member, in the order of `quorum`. */
int tlxmss_combine_round2(const TlxmssSigner *signer, uint32_t leaf, const uint8_t root[TLXMSS_MESSAGE_SIZE],
                          const uint32_t *quorum, size_t quorum_len, const uint8_t rho[TLXMSS_VALUE_SIZE],
                          const uint8_t *shares, size_t share_len, uint8_t signature[TLXMSS_SIGNATURE_SIZE], char *err,
                          size_t err_len);

/*
 * The combiner: public data only.
 *
 * `public` is the path of a keystore JSON or of its public part. Only the clear fields `version`, `scheme`, `pubkey`,
 * `threshold`, `operators`, `leaves` and `cache` are read; `crypto` may be absent or anything, and `index` is
 * not needed. They must equal `expected` (not null), the pin of the key in the operator-signed cluster lock. The size
 * and SHA-256 of `cache` must be the keystore's `cache` (and the SHA-256 the pinned one), its header must have the
 * ranges `leaves` and the halves of `pubkey`, and its chain ends must give the root (TLXMSS_LOAD otherwise). Any operator's keystore of a key gives the same combiner. There is no unpinned
 * combiner open.
 */
typedef struct TlxmssCombiner TlxmssCombiner;

int tlxmss_combiner_open_pinned(const char *public_json, const char *cache, const TlxmssPin *expected,
                                TlxmssCombiner **out, char *err, size_t err_len);

/* As tlxmss_signer_free: waits for the calls in flight; a later call is TLXMSS_INVALID. */
void tlxmss_combiner_free(TlxmssCombiner *combiner);

/* As tlxmss_signer_info, without an operator number. */
int tlxmss_combiner_info(const TlxmssCombiner *combiner, uint32_t *threshold, uint32_t *operators, uint32_t *leaves,
                         uint8_t public_key[TLXMSS_PUBLIC_KEY_SIZE], char *err, size_t err_len);

/* As tlxmss_signer_ranges. */
int tlxmss_combiner_ranges(const TlxmssCombiner *combiner, TlxmssRange *ranges, size_t cap, size_t *len, char *err,
                           size_t err_len);

/* TLXMSS_OK if `rho` is the value of the commitment c_e of `leaf`, TLXMSS_FAILED if not, TLXMSS_REFUSED for a leaf with
 * no key. */
int tlxmss_combiner_check_rho(const TlxmssCombiner *combiner, uint32_t leaf, const uint8_t rho[TLXMSS_VALUE_SIZE],
                              char *err, size_t err_len);

/* The cache's hash_tree_root, as the open computed it and checked it against the pin. */
int tlxmss_combiner_cache_root(const TlxmssCombiner *combiner, uint8_t root[TLXMSS_CACHE_ROOT_SIZE], char *err,
                               size_t err_len);

/* The commitment proof of `leaf` against the cache root into `proof` of `proof_cap` bytes (TLXMSS_PROOF_MAX always
 * suffices); `*proof_len` gets its length, also with TLXMSS_BUFFER. TLXMSS_REFUSED for a leaf with no key. It reads
 * two keys' rows and the retained tree, never the whole cache, and is TLXMSS_FAILED if the file changed after the
 * open. */
int tlxmss_combiner_commitment_proof(const TlxmssCombiner *combiner, uint32_t leaf, uint8_t *proof, size_t proof_cap,
                                     size_t *proof_len, char *err, size_t err_len);

/* As tlxmss_combine_round1. */
int tlxmss_combiner_combine_round1(const TlxmssCombiner *combiner, uint32_t leaf, const uint32_t *quorum,
                                   size_t quorum_len, const uint8_t *shares, uint8_t rho[TLXMSS_VALUE_SIZE], char *err,
                                   size_t err_len);

/* As tlxmss_combine_round2: the same signature for the same parts, verified. */
int tlxmss_combiner_combine_round2(const TlxmssCombiner *combiner, uint32_t leaf,
                                   const uint8_t root[TLXMSS_MESSAGE_SIZE], const uint32_t *quorum, size_t quorum_len,
                                   const uint8_t rho[TLXMSS_VALUE_SIZE], const uint8_t *shares, size_t share_len,
                                   uint8_t signature[TLXMSS_SIGNATURE_SIZE], char *err, size_t err_len);

/* 1 if the signature passes the leanVM verifier, else 0. */
int tlxmss_verify(const uint8_t public_key[TLXMSS_PUBLIC_KEY_SIZE], const uint8_t message[TLXMSS_MESSAGE_SIZE],
                  const uint8_t *signature, size_t signature_len);

/*
 * A key ceremony (DKG) over a transport of the host (src/ffi/dkg.rs). Each operator of the cluster runs one handle;
 * the ceremony is the one of `tlxmss serve` and `tlxmss dkg`, with the same session round, tags and vote.
 *
 *   - tlxmss_dkg_new_ranges starts the ceremony of operator `id` of `n` for a key of the leaves `ranges` on a runtime of
 *     its own and returns at once. tlxmss_dkg_new is its convenience for the first `leaves` leaves, a power of two.
 *     All operators must pass the same ranges; the session round aborts otherwise.
 *   - Each frame to peer j goes out through `send_cb(cb_ctx, j, tag, words, words_len)`, from any thread of the
 *     ceremony. `words` is valid only during the call: copy it. Return nonzero if the frame is taken, 0 once the peer is
 *     gone. The callback may block for backpressure, but must not wait for this handle to make progress. It also runs
 *     during tlxmss_dkg_free (abort frames of dropped channels), never after tlxmss_dkg_free returns.
 *   - The host passes each frame from peer j, in the order j sent them, to tlxmss_dkg_deliver, and calls
 *     tlxmss_dkg_peer_gone when the transport to j breaks: the frames delivered stay, later ones are dropped, no frame
 *     goes to j, and the ceremony fails if it still needs j. A frame is a tag and its words; the host does not parse it.
 *   - Frames can arrive before the host creates the handle; the host buffers them and delivers them afterwards.
 *   - `session` (>= 1) is the same at all operators and new for each ceremony on one transport, so the tags of two
 *     ceremonies never meet.
 *   - tlxmss_dkg_poll / tlxmss_dkg_wait return TLXMSS_OK with status RUNNING or DONE, or the error of a failed ceremony
 *     (TLXMSS_FAILED, or TLXMSS_PANIC for a panic, as an I/O error on `staging_dir`) with status ABORTED. TLXMSS_ERASURE
 *     with status ABORTED means the key is complete in `staging_dir` (tlxmss_dkg_export works) but erasing its MPC
 *     keys failed: the caller decides whether to export and destroy the staging storage, or to wipe it and abandon.
 *
 * The staging directory. `staging_dir` holds the key share, the VRF seed and the MPC keys UNENCRYPTED while the
 * ceremony runs and until it is wiped. It is a required argument with no default, and it must be:
 *   - on storage in RAM (tmpfs) or under encryption whose key goes with the storage, never on a disk that is backed up,
 *     snapshotted or reused: an overwrite cannot reach copies that a copy-on-write file system, a snapshot or a flash
 *     device keeps;
 *   - apart from `output_dir`, where the keystore and the cache go and which the operator keeps and backs up: neither
 *     may be the other or inside it, after symbolic links resolve (TLXMSS_INVALID otherwise). tlxmss_dkg_export checks
 *     the folders of its keystore and cache the same way.
 * After tlxmss_dkg_export (or on abandoning a failed ceremony), and after tlxmss_dkg_free, call
 * tlxmss_dkg_cleanup_staging and act on its result: it is the only step that removes the plaintext.
 */

#define TLXMSS_DKG_RUNNING 0
#define TLXMSS_DKG_DONE 1
#define TLXMSS_DKG_ABORTED 2

#define TLXMSS_KDF_SCRYPT 0 /* kdf_param: log2 N, default 18 (r = 8, p = 1) */
#define TLXMSS_KDF_PBKDF2 1 /* kdf_param: c, default 262144 */

typedef struct TlxmssDkg TlxmssDkg;

typedef int (*tlxmss_send_cb)(void *ctx, uint32_t peer, uint64_t tag, const uint64_t *words, size_t words_len);

/* A zero field takes its default. All operators must use the same batch_size and reshare. */
typedef struct TlxmssDkgSettings {
    uint32_t batch_size;      /* a multiple of 4, default 128 */
    uint32_t concurrency;     /* batches in flight, default 2 x available parallelism */
    uint32_t time_limit_secs; /* default 86400 */
    uint32_t reshare;         /* 0 or 1: collector (default), 2: peer */
    uint32_t threads;         /* runtime worker threads, default available parallelism */
} TlxmssDkgSettings;

typedef struct TlxmssDkgResult {
    uint32_t status; /* TLXMSS_DKG_* */
    uint32_t has_vrf_root;
    uint8_t public_key[TLXMSS_PUBLIC_KEY_SIZE];
    uint8_t vrf_root[TLXMSS_VRF_ROOT_SIZE];
} TlxmssDkgResult;

typedef struct TlxmssDkgStats {
    uint64_t bytes_sent; /* bytes of frame words sent, headers excluded */
    uint64_t rounds;     /* most rounds of a finished tree batch */
    uint64_t batches_done;
    uint64_t batches_total; /* 0 until the seed generation and the session round end */
    uint64_t elapsed_ms;
    uint32_t status; /* TLXMSS_DKG_* */
} TlxmssDkgStats;

/* TLXMSS_OK if the DKG supports t-of-n (2-of-3, 3-of-4, 3-of-5, ...), else TLXMSS_INVALID with the reason. */
int tlxmss_dkg_check_shape(uint32_t n, uint32_t t, char *err, size_t err_len);

/* The most operators of a dry run: a batch takes about 0.7 GB on each thread at 10 operators, and twice as much for
 * each operator more. */
#define TLXMSS_DKG_DRY_RUN_MAX_OPERATORS 10

/* The dry run of a ceremony: the leaves per second that this machine hashes as one operator of n, the bytes that it
 * sends for each leaf, and the leaves and the rounds of a chain batch, measured for about millis milliseconds. It
 * runs the chain batches of a ceremony against an echo: no peer, no file.
 * - The rounds of a batch follow each other and each waits for the peers, so a batch takes at least
 *   rounds_per_batch network delays.
 * - n is 2 to TLXMSS_DKG_DRY_RUN_MAX_OPERATORS, else TLXMSS_INVALID. The dry run takes the least threshold of n.
 * - It runs on threads threads, on all cores at 0, and on at most one thread for each core.
 * - The call blocks and cannot be stopped. Each thread runs at least one batch, so it can take longer than millis.
 * - A batch that fails returns TLXMSS_FAILED. */
int tlxmss_dkg_dry_run(uint32_t n, uint32_t threads, uint64_t millis, double *leaves_per_second, double *bytes_per_leaf,
                       double *leaves_per_batch, uint64_t *rounds_per_batch, char *err, size_t err_len);

/* The sizes of a ceremony of some leaves, for a preflight before it starts. */
typedef struct TlxmssDkgSizes {
    uint64_t leaves;
    uint64_t staged_tree_bytes;  /* the tree in the staging directory: 4,820 B per leaf + 20 B per stored node; the key
                                    share and the other staged files add a few kilobytes */
    uint64_t cache_bytes;        /* the public cache that the export writes to the output directory */
    uint64_t chain_batches;      /* ceil(80 leaves / batch_size) */
    uint64_t commitment_batches; /* ceil(leaves / batch_size) */
} TlxmssDkgSizes;

/* The sizes of a ceremony of `ranges` (as tlxmss_dkg_new_ranges takes them) at `batch_size` (0 for the default). */
int tlxmss_dkg_sizes(const TlxmssRange *ranges, size_t range_count, uint32_t batch_size, TlxmssDkgSizes *sizes,
                     char *err, size_t err_len);

/* `ranges` holds `range_count` ranges: sorted, disjoint (adjacent ones merge), at most 16, at most 2^31 leaves in all.
 * The cost of the ceremony is per leaf, wherever the leaves are. `settings` may be null. `staging_dir` must hold no
 * key and be apart from `output_dir` (see "The staging directory"); it is made (mode 0700) if missing. */
int tlxmss_dkg_new_ranges(uint32_t id, uint32_t n, uint32_t t, const TlxmssRange *ranges, size_t range_count,
                          uint32_t vrf_slots, uint32_t session, const char *staging_dir, const char *output_dir,
                          const TlxmssDkgSettings *settings, tlxmss_send_cb send_cb, void *cb_ctx, TlxmssDkg **out,
                          char *err, size_t err_len);

/* The key of the first `leaves` leaves, a power of two: tlxmss_dkg_new_ranges with the range [0, leaves - 1]. */
int tlxmss_dkg_new(uint32_t id, uint32_t n, uint32_t t, uint32_t leaves, uint32_t vrf_slots, uint32_t session,
                   const char *staging_dir, const char *output_dir, const TlxmssDkgSettings *settings,
                   tlxmss_send_cb send_cb, void *cb_ctx, TlxmssDkg **out, char *err, size_t err_len);

int tlxmss_dkg_deliver(const TlxmssDkg *dkg, uint32_t peer, uint64_t tag, const uint64_t *words, size_t words_len,
                       char *err, size_t err_len);

int tlxmss_dkg_peer_gone(const TlxmssDkg *dkg, uint32_t peer, char *err, size_t err_len);

int tlxmss_dkg_poll(const TlxmssDkg *dkg, TlxmssDkgResult *result, char *err, size_t err_len);

int tlxmss_dkg_wait(const TlxmssDkg *dkg, uint64_t timeout_ms, TlxmssDkgResult *result, char *err, size_t err_len);

int tlxmss_dkg_stats(const TlxmssDkg *dkg, TlxmssDkgStats *stats, char *err, size_t err_len);

/* Stops the ceremony if it runs and frees the handle. A null handle is fine. */
void tlxmss_dkg_free(TlxmssDkg *dkg);

/* Writes the keystore (scheme "leanxmss-threshold-prawns-v0") and the public cache of the key share in the staging
 * directory `dir`, as `tlxmss export`, for the chain `chain_id`: the keystore's chain_id, 1 <= chain_id < 2^31
 * (TLXMSS_INVALID otherwise), under the keystore's checksum with the other clear fields. The 40-byte public key goes to
 * `public_key` if it is not null. The folders of `keystore` and `cache` must be apart from `dir` (TLXMSS_INVALID
 * otherwise). The password is a byte buffer, as for tlxmss_signer_open. */
int tlxmss_dkg_export(const char *dir, const uint8_t *password, size_t password_len, uint32_t kdf, uint32_t kdf_param,
                      uint32_t chain_id, const char *keystore, const char *cache, uint8_t *public_key, char *err,
                      size_t err_len);

/* As tlxmss_dkg_export, with `layout` (a C string, or null for none) as the keystore's `layout`: the name and version
 * of the leaf layout the key was made for, such as "gasper-v0". The cache's SSZ hash_tree_root, which the keystore
 * carries as cache.hash_tree_root, goes to `cache_root` if it is not null: computed in the pass that wrote the cache
 * and its SHA-256. */
int tlxmss_dkg_export_layout(const char *dir, const uint8_t *password, size_t password_len, uint32_t kdf,
                             uint32_t kdf_param, uint32_t chain_id, const char *layout, const char *keystore,
                             const char *cache, uint8_t *public_key, uint8_t *cache_root, char *err, size_t err_len);

/* Wipes the staging directory after tlxmss_dkg_free: each file of the key share is overwritten with zeros, synced and
 * removed, and the directory is left empty and synced. TLXMSS_OK once all is wiped, or if the directory does not
 * exist; TLXMSS_ERASURE with every failure (files that may still hold secrets) otherwise; TLXMSS_INVALID, touching
 * nothing, for a directory that holds anything a ceremony does not write. Safe to call again. */
int tlxmss_dkg_cleanup_staging(const char *staging_dir, char *err, size_t err_len);

/*
 * A trusted dealer (src/dealer.rs, src/ffi/deal.rs): one call makes one validator key alone and writes, for each
 * operator, the artifacts of a key ceremony and its export (the keystore, encrypted under the operator's password,
 * and the cache, the same bytes at every operator), plus the provisioned leaf records ("one_off_records/"), the round-1
 * values rho of the layout's one-off region ("one_off_rho.json", {"0x<pubkey>": {"<leaf>": "0x<rho>"}}, each checked
 * against its commitment) and a public manifest ("deal.json"). The keystores carry "origin": "dealer": open them
 * only with TLXMSS_ORIGIN_DEALER in the pin. A dealer sees every secret and can sign alone for as long as it keeps
 * them: use it for disposable keys, or where the dealer is trusted. The seed comes from the operating system and is
 * zeroized; nothing secret but the keystores is written.
 */
typedef struct TlxmssDealSpec {
    uint32_t threshold;
    uint32_t operators;
    const TlxmssRange *ranges; /* the leaves, as for tlxmss_dkg_new_ranges */
    size_t range_count;
    const char *layout;        /* the keystores' layout, e.g. "orbit-v0", or null for none */
    uint64_t anchor_epoch;     /* the layout's parameters for the manifest, if lifetime_epochs is not 0 */
    uint64_t start_epoch;
    uint64_t lifetime_epochs;
    const char *role;          /* "core" or "orbit" for orbit-v0, or null */
    uint32_t has_vrf;          /* 1 for a VRF tree over vrf_first_slot..=vrf_last_slot, 0 for none */
    uint32_t vrf_first_slot;
    uint32_t vrf_last_slot;
    uint32_t kdf;              /* TLXMSS_KDF_*, with kdf_param (0 for the default) */
    uint32_t kdf_param;
    uint32_t chain_id;         /* the keystores' chain_id, 1 <= chain_id < 2^31 */
} TlxmssDealSpec;

typedef struct TlxmssDealResult {
    uint8_t public_key[TLXMSS_PUBLIC_KEY_SIZE];
    uint8_t cache_sha256[32];
    uint8_t cache_root[TLXMSS_CACHE_ROOT_SIZE];
    uint64_t cache_size;
    uint32_t has_vrf_root;
    uint8_t vrf_root[TLXMSS_VRF_ROOT_SIZE];
    uint8_t deal_id[16];
    uint32_t one_off_leaves; /* the one-off leaves whose rho the dealer wrote */
} TlxmssDealResult;

/* Deals one key to `count` operators: output_dirs[i] (new or empty) gets operator i's files, its keystore under the
 * password (passwords[i], password_lens[i] bytes, UTF-8). TLXMSS_INVALID for a bad argument, TLXMSS_FAILED if the deal
 * refuses (shape, layout, output directory) or a write fails; a failed deal can leave files behind. */
int tlxmss_deal(const TlxmssDealSpec *spec, const char *const *output_dirs, const uint8_t *const *passwords,
                const size_t *password_lens, size_t count, TlxmssDealResult *result, char *err, size_t err_len);

#ifdef __cplusplus
}
#endif

#endif
