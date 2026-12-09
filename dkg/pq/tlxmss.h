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
 * The flow of a signing at `leaf` of the 32-byte `root` with a quorum J of t operators:
 *   round 1: each member of J sends tlxmss_round1_share(leaf, J, context); release it only once `root` is fixed at
 *            `leaf`, under a context that names the step of the agreement that releases it;
 *   rho     = tlxmss_combine_round1(leaf, J, the parts in the order of J), checked against the commitment c_e;
 *   round 2: each member of J sends tlxmss_round2_shares(leaf, root, J, rho), which first records root at leaf;
 *   sig     = tlxmss_combine_round2(leaf, root, J, rho, the parts in the order of J), 1,556 bytes, verified.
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

#define TLXMSS_SIGNATURE_SIZE 1556
#define TLXMSS_ROUND2_MAX 1024 /* 16 bytes for each of at most 64 chains */

typedef struct TlxmssSigner TlxmssSigner;

/* A range of leaves of a key, inclusive. A key covers a few sorted, disjoint ranges (at most 16); every other leaf of
 * the tree of height 32 is a public surrogate and cannot sign: the steps refuse it with TLXMSS_REFUSED. */
typedef struct TlxmssRange {
    uint32_t first;
    uint32_t last;
} TlxmssRange;

/* The fields of a key that the operator-signed cluster lock pins: the group public key, the SHA-256 of the public
 * cache, the shape and the leaf ranges (canonical or not). A keystore's own cache_checksum only shows that the keystore
 * and the cache came together; the pin shows they are the ones the operators agreed at the ceremony. */
typedef struct TlxmssPin {
    uint8_t public_key[32];
    uint8_t cache_sha256[32];
    uint32_t threshold;
    uint32_t operators;
    const TlxmssRange *ranges;
    size_t range_count;
} TlxmssPin;

/* Opens a key share without a pin: for ceremony tooling that checks its own output before a lock exists. A validator
 * client imports with tlxmss_signer_open_pinned. */
int tlxmss_signer_open(const char *keystore, const char *password, const char *cache, const char *records,
                       TlxmssSigner **out, char *err, size_t err_len);

/* As tlxmss_signer_open, after checking the clear fields of the keystore against `expected` (not null): TLXMSS_LOAD if
 * any differs.
 *
 * The leaf records in `records` are a leaf guard per range of the key (src/guard.rs): a base, a window of 64 leaves
 * above it with the root of each used leaf, and the last (leaf, root), constant size, written and synced (file and
 * directory) before tlxmss_round2_shares releases anything. Leaves of a range may complete out of order within the
 * window; a leaf below the window, or a used leaf with another root, is TLXMSS_REFUSED; an identical re-sign is
 * allowed. One handle holds a records directory at a time (a second open is TLXMSS_LOAD). */
int tlxmss_signer_open_pinned(const char *keystore, const char *password, const char *cache, const char *records,
                              const TlxmssPin *expected, TlxmssSigner **out, char *err, size_t err_len);

/* Raises the base of the leaf guard of the range of `floor` to `floor`, durably (a fresh-start floor); it never lowers
 * a base. TLXMSS_REFUSED for a leaf with no key. */
int tlxmss_signer_raise_floor(const TlxmssSigner *signer, uint32_t floor, char *err, size_t err_len);

void tlxmss_signer_free(TlxmssSigner *signer);

/* `leaves` is the count of the leaves of all ranges of the key; tlxmss_signer_ranges gives the ranges. */
int tlxmss_signer_info(const TlxmssSigner *signer, uint32_t *id, uint32_t *threshold, uint32_t *operators,
                       uint32_t *leaves, uint8_t public_key[32], char *err, size_t err_len);

/* The ranges of the key in canonical order into `ranges` of `cap` entries (16 always suffice); `*len` gets their count,
 * also with TLXMSS_BUFFER when `cap` is too small. */
int tlxmss_signer_ranges(const TlxmssSigner *signer, TlxmssRange *ranges, size_t cap, size_t *len, char *err,
                         size_t err_len);

int tlxmss_round1_share(const TlxmssSigner *signer, uint32_t leaf, const uint32_t *quorum, size_t quorum_len,
                        const uint8_t context[32], uint8_t share[16], char *err, size_t err_len);

/* `shares` holds 16 bytes for each quorum member, in the order of `quorum`. */
int tlxmss_combine_round1(const TlxmssSigner *signer, uint32_t leaf, const uint32_t *quorum, size_t quorum_len,
                          const uint8_t *shares, uint8_t rho[16], char *err, size_t err_len);

int tlxmss_round2_shares(const TlxmssSigner *signer, uint32_t leaf, const uint8_t root[32], const uint32_t *quorum,
                         size_t quorum_len, const uint8_t rho[16], uint8_t *share, size_t share_cap,
                         size_t *share_len, char *err, size_t err_len);

/* `shares` holds `share_len` bytes for each quorum member, in the order of `quorum`. */
int tlxmss_combine_round2(const TlxmssSigner *signer, uint32_t leaf, const uint8_t root[32], const uint32_t *quorum,
                          size_t quorum_len, const uint8_t rho[16], const uint8_t *shares, size_t share_len,
                          uint8_t signature[TLXMSS_SIGNATURE_SIZE], char *err, size_t err_len);

/*
 * The combiner: public data only.
 *
 * `public` is the path of a keystore JSON or of its public part. Only the clear fields `version`, `scheme`, `pubkey`,
 * `threshold`, `operators`, `leaves` and `cache_checksum` are read; `crypto` may be absent or anything, and `index` is
 * not needed. They must equal `expected` (not null), the pin of the key in the operator-signed cluster lock. The SHA-256
 * of `cache` must be the pinned checksum, its chain ends must give the root of `pubkey`, and its leaves must be
 * `leaves` (TLXMSS_LOAD otherwise). Any operator's keystore of a key gives the same combiner. There is no unpinned
 * combiner open.
 */
typedef struct TlxmssCombiner TlxmssCombiner;

int tlxmss_combiner_open_pinned(const char *public_json, const char *cache, const TlxmssPin *expected,
                                TlxmssCombiner **out, char *err, size_t err_len);

void tlxmss_combiner_free(TlxmssCombiner *combiner);

/* As tlxmss_signer_info, without an operator number. */
int tlxmss_combiner_info(const TlxmssCombiner *combiner, uint32_t *threshold, uint32_t *operators, uint32_t *leaves,
                         uint8_t public_key[32], char *err, size_t err_len);

/* As tlxmss_signer_ranges. */
int tlxmss_combiner_ranges(const TlxmssCombiner *combiner, TlxmssRange *ranges, size_t cap, size_t *len, char *err,
                           size_t err_len);

/* TLXMSS_OK if `rho` is the value of the commitment c_e of `leaf`, TLXMSS_FAILED if not, TLXMSS_REFUSED for a leaf with
 * no key. */
int tlxmss_combiner_check_rho(const TlxmssCombiner *combiner, uint32_t leaf, const uint8_t rho[16], char *err,
                              size_t err_len);

/* As tlxmss_combine_round1. */
int tlxmss_combiner_combine_round1(const TlxmssCombiner *combiner, uint32_t leaf, const uint32_t *quorum,
                                   size_t quorum_len, const uint8_t *shares, uint8_t rho[16], char *err,
                                   size_t err_len);

/* As tlxmss_combine_round2: the same signature for the same parts, verified. */
int tlxmss_combiner_combine_round2(const TlxmssCombiner *combiner, uint32_t leaf, const uint8_t root[32],
                                   const uint32_t *quorum, size_t quorum_len, const uint8_t rho[16],
                                   const uint8_t *shares, size_t share_len, uint8_t signature[TLXMSS_SIGNATURE_SIZE],
                                   char *err, size_t err_len);

/* 1 if the signature passes the leanVM verifier, else 0. */
int tlxmss_verify(const uint8_t public_key[32], const uint8_t message[32], const uint8_t *signature,
                  size_t signature_len);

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
 *     (TLXMSS_FAILED, or TLXMSS_PANIC for a panic, as an I/O error on `out_dir`) with status ABORTED.
 *   - `out_dir` holds the unencrypted key share; tlxmss_dkg_export writes the keystore and the public cache from it.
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
    uint8_t public_key[32];
    uint8_t vrf_root[32];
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

/* `ranges` holds `range_count` ranges: sorted, disjoint (adjacent ones merge), at most 16, at most 2^31 leaves in all.
 * The cost of the ceremony is per leaf, wherever the leaves are. `settings` may be null. `out_dir` must hold no key. */
int tlxmss_dkg_new_ranges(uint32_t id, uint32_t n, uint32_t t, const TlxmssRange *ranges, size_t range_count,
                          uint32_t vrf_slots, uint32_t session, const char *out_dir, const TlxmssDkgSettings *settings,
                          tlxmss_send_cb send_cb, void *cb_ctx, TlxmssDkg **out, char *err, size_t err_len);

/* The key of the first `leaves` leaves, a power of two: tlxmss_dkg_new_ranges with the range [0, leaves - 1]. */
int tlxmss_dkg_new(uint32_t id, uint32_t n, uint32_t t, uint32_t leaves, uint32_t vrf_slots, uint32_t session,
                   const char *out_dir, const TlxmssDkgSettings *settings, tlxmss_send_cb send_cb, void *cb_ctx,
                   TlxmssDkg **out, char *err, size_t err_len);

int tlxmss_dkg_deliver(const TlxmssDkg *dkg, uint32_t peer, uint64_t tag, const uint64_t *words, size_t words_len,
                       char *err, size_t err_len);

int tlxmss_dkg_peer_gone(const TlxmssDkg *dkg, uint32_t peer, char *err, size_t err_len);

int tlxmss_dkg_poll(const TlxmssDkg *dkg, TlxmssDkgResult *result, char *err, size_t err_len);

int tlxmss_dkg_wait(const TlxmssDkg *dkg, uint64_t timeout_ms, TlxmssDkgResult *result, char *err, size_t err_len);

int tlxmss_dkg_stats(const TlxmssDkg *dkg, TlxmssDkgStats *stats, char *err, size_t err_len);

/* Stops the ceremony if it runs and frees the handle. A null handle is fine. */
void tlxmss_dkg_free(TlxmssDkg *dkg);

/* Writes the keystore (scheme "tlxmss") and the public cache of the key share in `dir`, as `tlxmss export`. The
 * 32-byte public key goes to `public_key` if it is not null. */
int tlxmss_dkg_export(const char *dir, const char *password, uint32_t kdf, uint32_t kdf_param, const char *keystore,
                      const char *cache, uint8_t *public_key, char *err, size_t err_len);

#ifdef __cplusplus
}
#endif

#endif
