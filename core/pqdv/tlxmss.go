// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package pqdv

/*
#cgo CFLAGS: -I${SRCDIR}/../../dkg/pq
#cgo LDFLAGS: -ltlxmss -lm -ldl -lpthread
#include <stdlib.h>
#include "tlxmss.h"
*/
import "C"

import (
	"encoding/json"
	"os"
	"runtime"
	"unsafe"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// Supported is true when charon is built with the `pq` build tag and the tlxmss library.
const Supported = true

const errLen = 512

// The sizes of the Go side are those of the C ABI.
var (
	_ [PublicKeySize - C.TLXMSS_PUBLIC_KEY_SIZE]struct{}
	_ [C.TLXMSS_PUBLIC_KEY_SIZE - PublicKeySize]struct{}
	_ [RootSize - C.TLXMSS_MESSAGE_SIZE]struct{}
	_ [C.TLXMSS_MESSAGE_SIZE - RootSize]struct{}
	_ [ShareSize - C.TLXMSS_VALUE_SIZE]struct{}
	_ [C.TLXMSS_VALUE_SIZE - ShareSize]struct{}
	_ [SignatureSize - C.TLXMSS_SIGNATURE_SIZE]struct{}
	_ [C.TLXMSS_SIGNATURE_SIZE - SignatureSize]struct{}
	_ [ShareSize*maxChains - C.TLXMSS_ROUND2_MAX]struct{}
	_ [C.TLXMSS_ROUND2_MAX - ShareSize*maxChains]struct{}
	_ [32 - C.TLXMSS_CONTEXT_SIZE]struct{}
	_ [C.TLXMSS_CONTEXT_SIZE - 32]struct{}
	_ [proofFixed - C.TLXMSS_PROOF_FIXED]struct{}
	_ [C.TLXMSS_PROOF_FIXED - proofFixed]struct{}
	_ [proofMax - C.TLXMSS_PROOF_MAX]struct{}
	_ [C.TLXMSS_PROOF_MAX - proofMax]struct{}
)

// Signer is a handle on one operator's threshold leanXMSS key share with its public cache and leaf records, from the
// signing steps of the tlxmss C ABI. A VC computes round-1 shares and round-2 outputs with it; charon never opens one:
// it combines with a Combiner.
type Signer struct {
	h         *C.TlxmssSigner
	id        int
	threshold int
	operators int
	publicKey [PublicKeySize]byte
	ranges    []dvlayout.Range
	cacheRoot [32]byte
	proved    bool
}

// cpin returns the C pin and the ranges it points to, which the caller keeps alive across the call.
func cpin(pin Pin) (C.TlxmssPin, []C.TlxmssRange) {
	ranges := make([]C.TlxmssRange, 0, len(pin.Ranges))
	for _, r := range pin.Ranges {
		ranges = append(ranges, C.TlxmssRange{first: C.uint32_t(r.First), last: C.uint32_t(r.Last)})
	}

	var p C.TlxmssPin
	for i := range pin.PublicKey {
		p.public_key[i] = C.uint8_t(pin.PublicKey[i])
	}

	for i := range pin.CacheSHA256 {
		p.cache_sha256[i] = C.uint8_t(pin.CacheSHA256[i])
	}

	for i := range pin.CacheRoot {
		p.cache_root[i] = C.uint8_t(pin.CacheRoot[i])
	}

	p.threshold = C.uint32_t(pin.Threshold)
	p.operators = C.uint32_t(pin.Operators)
	p.range_count = C.size_t(len(ranges))

	p.origin = C.TLXMSS_ORIGIN_DKG
	if pin.Origin == OriginDealer {
		p.origin = C.TLXMSS_ORIGIN_DEALER
	}

	return p, ranges
}

// OpenSigner loads a keystore with its public cache, pinned to the fields of its key in the signed PQ cluster lock;
// records is the directory of the operator's leaf records (its leaf guard), opened in mode (see OpenMode). The
// password is copied to C memory for the call and that copy is wiped after it; the caller wipes its own slice.
func OpenSigner(keystore string, password []byte, cache, records string, mode OpenMode, pin Pin) (*Signer, error) {
	return openSigner(keystore, password, &cache, records, mode, pin)
}

// OpenProvedSigner loads a keystore without its public cache (a signer-only open): the signer takes each leaf's
// commitment with an SSZ proof against pin.CacheRoot (AddProof) and releases no round-2 output at a leaf before it
// holds a verified one (ErrNoCommitment). The keystore must carry cache.hash_tree_root equal to the pinned root; one
// without it does not support proofs and is refused.
func OpenProvedSigner(keystore string, password []byte, records string, mode OpenMode, pin Pin) (*Signer, error) {
	return openSigner(keystore, password, nil, records, mode, pin)
}

// openSigner opens a signer with the cache, or without it (a signer-only open) for a nil cache.
func openSigner(keystore string, password []byte, cache *string, records string, mode OpenMode, pin Pin) (*Signer, error) {
	if len(pin.Ranges) == 0 {
		return nil, errors.New("pin without ranges")
	}

	if err := checkKeystoreChain(keystore, pin.ChainID); err != nil {
		return nil, err
	}

	var cmode C.uint32_t

	switch mode {
	case OpenProvision:
		cmode = C.TLXMSS_OPEN_PROVISION
	case OpenResume:
		cmode = C.TLXMSS_OPEN_RESUME
	case OpenRecover:
		cmode = C.TLXMSS_OPEN_RECOVER
	default:
		return nil, errors.New("invalid signer open mode")
	}

	cs := []*C.char{C.CString(keystore), C.CString(records)}
	if cache != nil {
		cs = append(cs, C.CString(*cache))
	}

	defer func() {
		for _, c := range cs {
			C.free(unsafe.Pointer(c))
		}
	}()

	// The password as a byte buffer in C memory (at least one byte, so the pointer is valid), wiped after the call.
	cpass := (*C.uint8_t)(C.malloc(C.size_t(max(len(password), 1))))
	passBuf := unsafe.Slice((*byte)(unsafe.Pointer(cpass)), max(len(password), 1))
	copy(passBuf, password)

	defer func() {
		clear(passBuf)
		runtime.KeepAlive(passBuf)
		C.free(unsafe.Pointer(cpass))
	}()

	var (
		h   *C.TlxmssSigner
		buf = make([]byte, errLen)
	)

	p, pinned := cpin(pin)

	// The pin struct points to Go memory: pin it for the call, as the cgo pointer rules ask.
	var pinner runtime.Pinner
	defer pinner.Unpin()

	pinner.Pin(&pinned[0])
	p.ranges = unsafe.SliceData(pinned)

	var code C.int
	if cache != nil {
		code = C.tlxmss_signer_open_pinned(cs[0], cpass, C.size_t(len(password)), cs[2], cs[1], cmode, &p, &h, cbuf(buf), errLen)
	} else {
		code = C.tlxmss_signer_open_proved(cs[0], cpass, C.size_t(len(password)), cs[1], cmode, &p, &h, cbuf(buf), errLen)
	}

	if code != C.TLXMSS_OK {
		return nil, ffiError(code, buf)
	}

	var id, t, n, leaves C.uint32_t

	s := &Signer{h: h}
	if code := C.tlxmss_signer_info(h, &id, &t, &n, &leaves, (*C.uint8_t)(&s.publicKey[0]), cbuf(buf), errLen); code != C.TLXMSS_OK {
		C.tlxmss_signer_free(h)
		return nil, ffiError(code, buf)
	}

	var (
		ranges [dvlayout.MaxRanges]C.TlxmssRange
		count  C.size_t
	)

	if code := C.tlxmss_signer_ranges(h, &ranges[0], C.size_t(len(ranges)), &count, cbuf(buf), errLen); code != C.TLXMSS_OK {
		C.tlxmss_signer_free(h)
		return nil, ffiError(code, buf)
	}

	for _, r := range ranges[:count] {
		s.ranges = append(s.ranges, dvlayout.Range{First: uint32(r.first), Last: uint32(r.last)})
	}

	var proved C.uint32_t
	if code := C.tlxmss_signer_cache_root(h, (*C.uint8_t)(&s.cacheRoot[0]), &proved, cbuf(buf), errLen); code != C.TLXMSS_OK {
		C.tlxmss_signer_free(h)
		return nil, ffiError(code, buf)
	}

	s.id, s.threshold, s.operators, s.proved = int(id), int(t), int(n), proved == 1

	return s, nil
}

// AddProof gives a signer without the cache the commitment proof of leaf, as the selections POST returns it. The
// signer verifies it against the pinned cache root. It refuses (ErrRefused) a proof it did not ask for (it asks by
// computing a round-1 share or meeting a round 2 without a commitment), one for a leaf its guard closes, and any proof
// on a signer that reads the cache; it fails a proof that does not verify. Neither changes a record or a kept
// commitment.
func (s *Signer) AddProof(leaf uint32, proof CommitmentProof) error {
	b := proof.Bytes()
	buf := make([]byte, errLen)

	if code := C.tlxmss_signer_add_proof(s.h, C.uint32_t(leaf), (*C.uint8_t)(unsafe.SliceData(b)), C.size_t(len(b)), cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ffiError(code, buf)
	}

	return nil
}

// CacheRoot returns the cache's SSZ hash_tree_root: computed by the open, or the pinned one without the cache.
func (s *Signer) CacheRoot() [32]byte { return s.cacheRoot }

// Proved returns true for a signer without the cache.
func (s *Signer) Proved() bool { return s.proved }

// Close frees the handle.
func (s *Signer) Close() {
	C.tlxmss_signer_free(s.h)
	s.h = nil
}

// Index returns the 0-based operator index of the key share.
func (s *Signer) Index() int { return s.id }

// Threshold returns t.
func (s *Signer) Threshold() int { return s.threshold }

// Operators returns n.
func (s *Signer) Operators() int { return s.operators }

// PublicKey returns the 40-byte group public key.
func (s *Signer) PublicKey() [PublicKeySize]byte { return s.publicKey }

// Ranges returns the leaf ranges of the key.
func (s *Signer) Ranges() []dvlayout.Range { return s.ranges }

// RaiseFloor raises, durably, the floor (the recovery cursor) of the leaf-guard partition that starts at first to
// cursor: the leaves of that partition below cursor are closed, as for a fresh start; it never lowers one. The partition
// is named by its first leaf (Partitions), never found by containment, and cursor runs from first to the partition's
// exclusive end Last+1, which exhausts it. On a pending partition it installs the recovery fence; the other partitions
// are unaffected.
func (s *Signer) RaiseFloor(first, cursor uint32) error {
	buf := make([]byte, errLen)
	if code := C.tlxmss_signer_raise_floor(s.h, C.uint32_t(first), C.uint32_t(cursor), cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ffiError(code, buf)
	}

	return nil
}

// GuardStatus is the state of a leaf-guard partition.
type GuardStatus int

const (
	// GuardEnabled is a partition that signs.
	GuardEnabled GuardStatus = C.TLXMSS_GUARD_ENABLED
	// GuardPending is a partition that awaits its recovery fence (an OpenRecover open before RaiseFloor).
	GuardPending GuardStatus = C.TLXMSS_GUARD_PENDING
	// GuardExhausted is a partition whose floor is its exclusive end.
	GuardExhausted GuardStatus = C.TLXMSS_GUARD_EXHAUSTED
)

// GuardState is the leaf-guard state of a partition: its leaves, its status, its floor (the recovery cursor, up to
// Last+1) and its base (the bottom of the retry window, at least the floor).
type GuardState struct {
	Partition dvlayout.Range
	Status    GuardStatus
	Floor     uint32
	Base      uint32
}

// GuardState returns the leaf-guard state of the partition of leaf.
func (s *Signer) GuardState(leaf uint32) (GuardState, error) {
	var (
		state C.TlxmssGuardState
		buf   = make([]byte, errLen)
	)

	if code := C.tlxmss_signer_guard_state(s.h, C.uint32_t(leaf), &state, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return GuardState{}, ffiError(code, buf)
	}

	return GuardState{
		Partition: dvlayout.Range{First: uint32(state.first), Last: uint32(state.last)},
		Status:    GuardStatus(state.state),
		Floor:     uint32(state.floor),
		Base:      uint32(state.base),
	}, nil
}

// Partitions returns the partitions of the leaf guard: the key's ranges split at the layout regions, one record each.
func (s *Signer) Partitions() ([]dvlayout.Range, error) {
	var (
		parts = make([]C.TlxmssRange, (dvlayout.NumClasses+3)*dvlayout.MaxRanges) // each range splits at most at 7 boundaries
		count C.size_t
		buf   = make([]byte, errLen)
	)

	if code := C.tlxmss_signer_partitions(s.h, &parts[0], C.size_t(len(parts)), &count, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return nil, ffiError(code, buf)
	}

	resp := make([]dvlayout.Range, 0, int(count))
	for _, p := range parts[:count] {
		resp = append(resp, dvlayout.Range{First: uint32(p.first), Last: uint32(p.last)})
	}

	return resp, nil
}

// OneOffLeaves returns the leaves of the one-off region of the key's layout that the key covers, ascending; none for a
// key whose keystore names no layout.
func (s *Signer) OneOffLeaves() ([]uint32, error) {
	var (
		leaves = make([]C.uint32_t, 256) // the largest one-off region tlxmss supports
		count  C.size_t
		buf    = make([]byte, errLen)
	)

	if code := C.tlxmss_signer_one_off_leaves(s.h, &leaves[0], C.size_t(len(leaves)), &count, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return nil, ffiError(code, buf)
	}

	resp := make([]uint32, 0, int(count))
	for _, l := range leaves[:count] {
		resp = append(resp, uint32(l))
	}

	return resp, nil
}

// WriteOneOffRho writes rho of the one-off leaves (exactly OneOffLeaves, in order) to the new file path in the format
// of a trusted dealer's one_off_rho.json. tlxmss checks each value against its commitment before writing anything.
func (s *Signer) WriteOneOffRho(leaves []uint32, rhos [][ShareSize]byte, path string) error {
	if len(leaves) == 0 || len(leaves) != len(rhos) {
		return errors.New("one-off leaves and values differ in count")
	}

	var (
		cleaves = make([]C.uint32_t, 0, len(leaves))
		flat    = flattenRound1(rhos)
		buf     = make([]byte, errLen)
		cpath   = C.CString(path)
	)
	defer C.free(unsafe.Pointer(cpath))

	for _, l := range leaves {
		cleaves = append(cleaves, C.uint32_t(l))
	}

	code := C.tlxmss_signer_write_one_off_rho(s.h, unsafe.SliceData(cleaves), (*C.uint8_t)(&flat[0]), C.size_t(len(leaves)),
		cpath, cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return ffiError(code, buf)
	}

	return nil
}

// Round1Share returns this operator's round-1 share of rho at leaf for the quorum, masked under the context.
func (s *Signer) Round1Share(leaf uint32, quorum []int, context [32]byte) ([ShareSize]byte, error) {
	var (
		share [ShareSize]byte
		buf   = make([]byte, errLen)
		q     = cquorum(quorum)
	)

	code := C.tlxmss_round1_share(s.h, C.uint32_t(leaf), unsafe.SliceData(q), C.size_t(len(q)),
		(*C.uint8_t)(&context[0]), (*C.uint8_t)(&share[0]), cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return share, ffiError(code, buf)
	}

	return share, nil
}

// CombineRound1 returns rho from the quorum's round-1 shares, in quorum order, checked against the commitment c_e.
func (s *Signer) CombineRound1(leaf uint32, quorum []int, shares [][ShareSize]byte) ([ShareSize]byte, error) {
	var (
		rho  [ShareSize]byte
		buf  = make([]byte, errLen)
		q    = cquorum(quorum)
		flat = flattenRound1(shares)
	)

	if len(flat) == 0 {
		return rho, errors.New("no shares")
	}

	code := C.tlxmss_combine_round1(s.h, C.uint32_t(leaf), unsafe.SliceData(q), C.size_t(len(q)),
		(*C.uint8_t)(&flat[0]), (*C.uint8_t)(&rho[0]), cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return rho, ffiError(code, buf)
	}

	return rho, nil
}

// Round2Shares returns this operator's round-2 output for root (the padded signing root) at leaf in the quorum, 20
// bytes per opened chain. It
// first records (leaf, root) durably and refuses another root at a used leaf (ErrRefused).
func (s *Signer) Round2Shares(leaf uint32, root [RootSize]byte, quorum []int, rho [ShareSize]byte) ([]byte, error) {
	var (
		out    = make([]byte, C.TLXMSS_ROUND2_MAX)
		outLen C.size_t
		buf    = make([]byte, errLen)
		q      = cquorum(quorum)
	)

	code := C.tlxmss_round2_shares(s.h, C.uint32_t(leaf), (*C.uint8_t)(&root[0]), unsafe.SliceData(q), C.size_t(len(q)),
		(*C.uint8_t)(&rho[0]), (*C.uint8_t)(&out[0]), C.size_t(len(out)), &outLen, cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return nil, ffiError(code, buf)
	}

	return out[:outLen], nil
}

// CombineRound2 returns the verified signature of root at leaf from the quorum's round-2 outputs, in quorum order.
func (s *Signer) CombineRound2(leaf uint32, root [RootSize]byte, quorum []int, rho [ShareSize]byte, shares [][]byte) ([SignatureSize]byte, error) {
	var (
		sig [SignatureSize]byte
		buf = make([]byte, errLen)
		q   = cquorum(quorum)
	)

	flat, err := flattenRound2(quorum, shares)
	if err != nil {
		return sig, err
	}

	code := C.tlxmss_combine_round2(s.h, C.uint32_t(leaf), (*C.uint8_t)(&root[0]), unsafe.SliceData(q), C.size_t(len(q)),
		(*C.uint8_t)(&rho[0]), (*C.uint8_t)(&flat[0]), C.size_t(len(shares[0])), (*C.uint8_t)(&sig[0]), cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return sig, ffiError(code, buf)
	}

	return sig, nil
}

// Combiner is charon's handle on a DV key: the public cache and the clear fields of a keystore, from the combiner of
// the tlxmss C ABI. It checks rho, combines round-1 shares and round-2 outputs and verifies, and holds no key share:
// it takes no password and never reads the keystore's crypto section.
type Combiner struct {
	h         *C.TlxmssCombiner
	pin       Pin
	threshold int
	operators int
	publicKey [PublicKeySize]byte
	ranges    []dvlayout.Range
}

// OpenCombiner loads a combiner from public data: public is a keystore JSON, or its public part without the crypto
// section, and cache is its public cache. Both must match pin, the fields of the key in the operator-signed PQ cluster
// lock (see dkg/pq ReadLock): a replaced cache, even with a keystore checksum to match, is refused.
func OpenCombiner(public, cache string, pin Pin) (*Combiner, error) {
	if len(pin.Ranges) == 0 {
		return nil, errors.New("pin without ranges")
	}

	cs := []*C.char{C.CString(public), C.CString(cache)}
	defer func() {
		for _, c := range cs {
			C.free(unsafe.Pointer(c))
		}
	}()

	var (
		h   *C.TlxmssCombiner
		buf = make([]byte, errLen)
	)

	p, pinned := cpin(pin)

	// The pin struct points to Go memory: pin it for the call, as the cgo pointer rules ask.
	var pinner runtime.Pinner
	defer pinner.Unpin()

	pinner.Pin(&pinned[0])
	p.ranges = unsafe.SliceData(pinned)

	if code := C.tlxmss_combiner_open_pinned(cs[0], cs[1], &p, &h, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return nil, ffiError(code, buf)
	}

	var t, n, leaves C.uint32_t

	c := &Combiner{h: h, pin: pin}
	if code := C.tlxmss_combiner_info(h, &t, &n, &leaves, (*C.uint8_t)(&c.publicKey[0]), cbuf(buf), errLen); code != C.TLXMSS_OK {
		C.tlxmss_combiner_free(h)
		return nil, ffiError(code, buf)
	}

	var (
		ranges [dvlayout.MaxRanges]C.TlxmssRange
		count  C.size_t
	)

	if code := C.tlxmss_combiner_ranges(h, &ranges[0], C.size_t(len(ranges)), &count, cbuf(buf), errLen); code != C.TLXMSS_OK {
		C.tlxmss_combiner_free(h)
		return nil, ffiError(code, buf)
	}

	for _, r := range ranges[:count] {
		c.ranges = append(c.ranges, dvlayout.Range{First: uint32(r.first), Last: uint32(r.last)})
	}

	c.threshold, c.operators = int(t), int(n)

	return c, nil
}

// Close frees the handle.
func (c *Combiner) Close() {
	C.tlxmss_combiner_free(c.h)
	c.h = nil
}

// Threshold returns t.
func (c *Combiner) Threshold() int { return c.threshold }

// Pinned returns the pin the combiner was opened with.
func (c *Combiner) Pinned() Pin { return c.pin }

// Operators returns n.
func (c *Combiner) Operators() int { return c.operators }

// PublicKey returns the 40-byte group public key.
func (c *Combiner) PublicKey() [PublicKeySize]byte { return c.publicKey }

// Ranges returns the leaf ranges of the key.
func (c *Combiner) Ranges() []dvlayout.Range { return c.ranges }

// CacheRoot returns the cache's SSZ hash_tree_root, which the open computed and checked against the pin.
func (c *Combiner) CacheRoot() ([32]byte, error) {
	var (
		root [32]byte
		buf  = make([]byte, errLen)
	)

	if code := C.tlxmss_combiner_cache_root(c.h, (*C.uint8_t)(&root[0]), cbuf(buf), errLen); code != C.TLXMSS_OK {
		return root, ffiError(code, buf)
	}

	return root, nil
}

// CommitmentProof returns the commitment c_e of leaf with its SSZ proof against the cache root, from the tree that
// the combiner retains (two key reads, no scan).
func (c *Combiner) CommitmentProof(leaf uint32) (CommitmentProof, error) {
	var (
		b   [C.TLXMSS_PROOF_MAX]byte
		n   C.size_t
		buf = make([]byte, errLen)
	)

	if code := C.tlxmss_combiner_commitment_proof(c.h, C.uint32_t(leaf), (*C.uint8_t)(&b[0]), C.size_t(len(b)), &n, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return CommitmentProof{}, ffiError(code, buf)
	}

	return ParseCommitmentProof(b[:n])
}

// CheckRho checks rho against the commitment c_e of the leaf.
func (c *Combiner) CheckRho(leaf uint32, rho [ShareSize]byte) error {
	buf := make([]byte, errLen)
	if code := C.tlxmss_combiner_check_rho(c.h, C.uint32_t(leaf), (*C.uint8_t)(&rho[0]), cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ffiError(code, buf)
	}

	return nil
}

// CombineRound1 returns rho from the quorum's round-1 shares, in quorum order, checked against the commitment c_e.
func (c *Combiner) CombineRound1(leaf uint32, quorum []int, shares [][ShareSize]byte) ([ShareSize]byte, error) {
	var (
		rho  [ShareSize]byte
		buf  = make([]byte, errLen)
		q    = cquorum(quorum)
		flat = flattenRound1(shares)
	)

	if len(flat) == 0 {
		return rho, errors.New("no shares")
	}

	code := C.tlxmss_combiner_combine_round1(c.h, C.uint32_t(leaf), unsafe.SliceData(q), C.size_t(len(q)),
		(*C.uint8_t)(&flat[0]), (*C.uint8_t)(&rho[0]), cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return rho, ffiError(code, buf)
	}

	return rho, nil
}

// CombineRound2 returns the verified signature of root at leaf from the quorum's round-2 outputs, in quorum order.
func (c *Combiner) CombineRound2(leaf uint32, root [RootSize]byte, quorum []int, rho [ShareSize]byte, shares [][]byte) ([SignatureSize]byte, error) {
	var (
		sig [SignatureSize]byte
		buf = make([]byte, errLen)
		q   = cquorum(quorum)
	)

	flat, err := flattenRound2(quorum, shares)
	if err != nil {
		return sig, err
	}

	code := C.tlxmss_combiner_combine_round2(c.h, C.uint32_t(leaf), (*C.uint8_t)(&root[0]), unsafe.SliceData(q), C.size_t(len(q)),
		(*C.uint8_t)(&rho[0]), (*C.uint8_t)(&flat[0]), C.size_t(len(shares[0])), (*C.uint8_t)(&sig[0]), cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return sig, ffiError(code, buf)
	}

	return sig, nil
}

// flattenRound1 concatenates round-1 shares.
func flattenRound1(shares [][ShareSize]byte) []byte {
	flat := make([]byte, 0, ShareSize*len(shares))
	for _, share := range shares {
		flat = append(flat, share[:]...)
	}

	return flat
}

// flattenRound2 concatenates round-2 outputs of one length, one per quorum member.
func flattenRound2(quorum []int, shares [][]byte) ([]byte, error) {
	if len(shares) != len(quorum) || len(shares) == 0 {
		return nil, errors.New("one share per quorum member")
	}

	var flat []byte

	for _, share := range shares {
		if len(share) != len(shares[0]) || len(share) == 0 {
			return nil, errors.New("invalid round-2 output lengths")
		}

		flat = append(flat, share...)
	}

	return flat, nil
}

// Verify checks a leanXMSS signature with the unmodified leanVM verifier.
func Verify(pubkey [PublicKeySize]byte, msg [RootSize]byte, sig []byte) bool {
	if len(sig) == 0 {
		return false
	}

	return C.tlxmss_verify((*C.uint8_t)(&pubkey[0]), (*C.uint8_t)(&msg[0]), (*C.uint8_t)(&sig[0]), C.size_t(len(sig))) == 1
}

func ffiError(code C.int, buf []byte) error {
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}

	msg := string(buf[:n])

	switch code {
	case C.TLXMSS_REFUSED:
		return errors.Wrap(ErrRefused, msg)
	case C.TLXMSS_INVALID:
		return errors.New("tlxmss invalid argument: " + msg)
	case C.TLXMSS_FAILED:
		return errors.New("tlxmss failed: " + msg)
	case C.TLXMSS_LOAD:
		return errors.New("tlxmss load: " + msg)
	case C.TLXMSS_BUFFER:
		return errors.New("tlxmss buffer: " + msg)
	case C.TLXMSS_ERASURE:
		return errors.New("tlxmss erasure: " + msg)
	case C.TLXMSS_PANIC:
		return errors.New("tlxmss panic: " + msg)
	case C.TLXMSS_NO_COMMITMENT:
		return errors.Wrap(ErrNoCommitment, msg)
	default:
		return errors.New("tlxmss unknown error: " + msg)
	}
}

func cquorum(quorum []int) []C.uint32_t {
	q := make([]C.uint32_t, len(quorum))
	for i, j := range quorum {
		q[i] = C.uint32_t(j)
	}

	return q
}

func cbuf(buf []byte) *C.char {
	return (*C.char)(unsafe.Pointer(&buf[0]))
}

// checkKeystoreChain refuses a keystore for another chain than the pin's, or with a role other than a validator's
// (ERC-8519, loading step 2). tlxmss checks only that chain_id is in range and role is 0; the open then verifies the
// keystore checksum, which covers both fields, so a keystore edited to pass here fails as a wrong password does.
func checkKeystoreChain(keystore string, want uint32) error {
	if want == 0 {
		return errors.New("pin without a chain id")
	}

	b, err := os.ReadFile(keystore)
	if err != nil {
		return errors.Wrap(err, "read keystore")
	}

	var fields struct {
		ChainID *uint64 `json:"chain_id"`
		Role    *uint64 `json:"role"`
	}
	if err := json.Unmarshal(b, &fields); err != nil {
		return errors.Wrap(err, "parse keystore")
	}

	switch {
	case fields.ChainID == nil:
		return errors.New("keystore without a chain_id")
	case *fields.ChainID != uint64(want):
		return errors.New("keystore is for another chain", z.U64("keystore_chain_id", *fields.ChainID), z.U64("chain_id", uint64(want)))
	case fields.Role == nil || *fields.Role != 0:
		return errors.New("keystore role is not a validator's")
	}

	return nil
}
