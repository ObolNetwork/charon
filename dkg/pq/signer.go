// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package pq

/*
#include <stdlib.h>
#include "tlxmss.h"
*/
import "C"

import (
	"sync"
	"unsafe"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/core/pqdv"
)

// signatureSize is the size of a leanXMSS signature.
const signatureSize = C.TLXMSS_SIGNATURE_SIZE

// signer is a handle on one operator's threshold leanXMSS key share, from the signing steps of the tlxmss C ABI. The
// command only uses it to reload a keystore; the signing path follows tlxmss examples/charon-spike.
type signer struct {
	// mu serialises Close with the calls on h, as the DKG wrapper does: calls hold it shared, Close exclusively. The
	// library's free is itself safe against calls in flight; this keeps the Go side from passing a nil handle.
	mu        sync.RWMutex
	h         *C.TlxmssSigner
	ID        int
	Threshold int
	Operators int
	Leaves    int
	PublicKey [pqdv.PublicKeySize]byte
	// CacheRoot is the SSZ hash_tree_root of the cache, which the open computed from the bytes it verified.
	CacheRoot [32]byte
}

// openSigner loads a keystore with its public cache; records is the directory of the operator's leaf records. The
// caller owns and zeroes password.
// openMode is how a signer opens its leaf records, a TLXMSS_OPEN_*.
type openMode uint32

// openProvision makes fresh leaf records, refusing a directory that holds any: the first open after the ceremony.
// The command only reloads a keystore; RESUME and RECOVER belong to the signing path (core/pqdv).
const openProvision openMode = C.TLXMSS_OPEN_PROVISION

// mode is how the leaf records open: the reload check after export provisions fresh records in a scratch directory.
func openSigner(keystore string, password []byte, cache, records string, mode openMode) (*signer, error) {
	cs := []*C.char{C.CString(keystore), C.CString(cache), C.CString(records)}
	defer func() {
		for _, c := range cs {
			C.free(unsafe.Pointer(c))
		}
	}()

	var (
		h   *C.TlxmssSigner
		buf = make([]byte, errLen)
	)

	pw, pwLen, err := cpassword(password)
	if err != nil {
		return nil, err
	}

	//nolint:gocritic // cgo expands the call, a false dupSubExpr.
	if code := C.tlxmss_signer_open(cs[0], pw, pwLen, cs[1], cs[2], C.uint32_t(mode), &h, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return nil, ffiError(code, buf)
	}

	var id, t, n, leaves C.uint32_t

	s := &signer{h: h}
	if code := C.tlxmss_signer_info(h, &id, &t, &n, &leaves, (*C.uint8_t)(&s.PublicKey[0]), cbuf(buf), errLen); code != C.TLXMSS_OK {
		C.tlxmss_signer_free(h)
		return nil, ffiError(code, buf)
	}

	s.ID, s.Threshold, s.Operators, s.Leaves = int(id), int(t), int(n), int(leaves)

	var proved C.uint32_t
	if code := C.tlxmss_signer_cache_root(h, (*C.uint8_t)(&s.CacheRoot[0]), &proved, cbuf(buf), errLen); code != C.TLXMSS_OK {
		C.tlxmss_signer_free(h)
		return nil, ffiError(code, buf)
	}

	return s, nil
}

// Close frees the handle once no call runs on it; later calls fail. It is idempotent.
func (s *signer) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.h == nil {
		return
	}

	C.tlxmss_signer_free(s.h)
	s.h = nil
}

var errSignerClosed = errors.NewSentinel("signer closed")

// Round1Share returns this operator's 18-byte round-1 share of rho at leaf for quorum, masked under context.
func (s *signer) Round1Share(leaf uint32, quorum []int, context [32]byte) ([pqdv.ShareSize]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.h == nil {
		return [pqdv.ShareSize]byte{}, errSignerClosed
	}

	var (
		share [pqdv.ShareSize]byte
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

// CombineRound1 returns rho from the quorum's round-1 shares, in quorum order, checked against the commitment.
func (s *signer) CombineRound1(leaf uint32, quorum []int, shares [][pqdv.ShareSize]byte) ([pqdv.ShareSize]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.h == nil {
		return [pqdv.ShareSize]byte{}, errSignerClosed
	}

	var (
		rho  [pqdv.ShareSize]byte
		buf  = make([]byte, errLen)
		q    = cquorum(quorum)
		flat = make([]byte, 0, pqdv.ShareSize*len(shares))
	)

	for _, share := range shares {
		flat = append(flat, share[:]...)
	}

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

// Round2Shares returns this operator's round-2 share for root at leaf; it records (leaf, root) first.
func (s *signer) Round2Shares(leaf uint32, root [pqdv.RootSize]byte, quorum []int, rho [pqdv.ShareSize]byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.h == nil {
		return nil, errSignerClosed
	}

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

// CombineRound2 returns the verified signature of root at leaf from the quorum's round-2 shares, in quorum order.
func (s *signer) CombineRound2(leaf uint32, root [pqdv.RootSize]byte, quorum []int, rho [pqdv.ShareSize]byte, shares [][]byte) ([signatureSize]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.h == nil {
		return [signatureSize]byte{}, errSignerClosed
	}

	var (
		sig  [signatureSize]byte
		buf  = make([]byte, errLen)
		q    = cquorum(quorum)
		flat []byte
	)

	if len(shares) != len(quorum) || len(shares) == 0 {
		return sig, errors.New("one share per quorum member")
	}

	shareLen := len(shares[0])
	for _, share := range shares {
		if len(share) != shareLen {
			return sig, errors.New("shares of different lengths")
		}

		flat = append(flat, share...)
	}

	var sharesPtr *C.uint8_t
	if len(flat) > 0 {
		sharesPtr = (*C.uint8_t)(&flat[0])
	}

	code := C.tlxmss_combine_round2(s.h, C.uint32_t(leaf), (*C.uint8_t)(&root[0]), unsafe.SliceData(q), C.size_t(len(q)),
		(*C.uint8_t)(&rho[0]), sharesPtr, C.size_t(shareLen), (*C.uint8_t)(&sig[0]), cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return sig, ffiError(code, buf)
	}

	return sig, nil
}

// verify checks a signature with the unmodified leanVM verifier.
func verify(pubkey [pqdv.PublicKeySize]byte, msg [pqdv.RootSize]byte, sig []byte) bool {
	if len(sig) == 0 {
		return false
	}

	return C.tlxmss_verify((*C.uint8_t)(&pubkey[0]), (*C.uint8_t)(&msg[0]), (*C.uint8_t)(&sig[0]), C.size_t(len(sig))) == 1
}

func cquorum(quorum []int) []C.uint32_t {
	q := make([]C.uint32_t, len(quorum))
	for i, j := range quorum {
		q[i] = C.uint32_t(j)
	}

	return q
}
