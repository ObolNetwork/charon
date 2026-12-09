// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package pq

/*
#cgo CFLAGS: -I${SRCDIR}
#cgo LDFLAGS: -ltlxmss -lm -ldl -lpthread
#include <stdlib.h>
#include "tlxmss.h"

extern int pqSendCallback(void *ctx, uint32_t peer, uint64_t tag, uint64_t *words, size_t words_len);
*/
import "C"

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime/cgo"
	"sync"
	"time"
	"unsafe"

	"github.com/obolnetwork/charon/app/errors"
)

// Supported is true when charon is built with the `pq` build tag and the tlxmss library.
const Supported = true

const errLen = 512

func defaultEngine() engine {
	return tlxmssEngine{}
}

func ffiError(code C.int, buf []byte) error {
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}

	msg := string(buf[:n])

	switch code {
	case C.TLXMSS_INVALID:
		return errors.New("tlxmss invalid argument: " + msg)
	case C.TLXMSS_REFUSED:
		return errors.New("tlxmss refused: " + msg)
	case C.TLXMSS_FAILED:
		return errors.New("tlxmss failed: " + msg)
	case C.TLXMSS_LOAD:
		return errors.New("tlxmss load: " + msg)
	case C.TLXMSS_BUFFER:
		return errors.New("tlxmss buffer: " + msg)
	case C.TLXMSS_PANIC:
		return errors.New("tlxmss panic: " + msg)
	default:
		return errors.New("tlxmss unknown error: " + msg)
	}
}

func cbuf(buf []byte) *C.char {
	return (*C.char)(unsafe.Pointer(&buf[0]))
}

// withPassword calls fn with password as the current header's `const char *password`: a NUL-terminated copy in Go
// memory (cgo pins it for the call), zeroed when fn returns. No C allocation holds the password, and the caller
// zeroes its own buffer.
//
// TODO(tlxmss byte-buffer ABI): once the header takes `const uint8_t *password, size_t password_len`, pass
// unsafe.SliceData(password) and len(password) directly, drop the copy and the NUL check, and change the two call
// sites (tlxmss_dkg_export, tlxmss_signer_open) to the new signature.
func withPassword(password []byte, fn func(*C.char) C.int) (C.int, error) {
	if len(password) == 0 {
		return 0, errors.New("empty password")
	}

	if bytes.IndexByte(password, 0) >= 0 {
		return 0, errors.New("password holds a NUL byte")
	}

	buf := make([]byte, len(password)+1)
	defer clear(buf)

	copy(buf, password)

	return fn((*C.char)(unsafe.Pointer(&buf[0]))), nil
}

type tlxmssEngine struct{}

// tlxmssCeremony is a running tlxmss_dkg handle.
type tlxmssCeremony struct {
	mu     sync.RWMutex // Close takes it exclusively, so no call races the free.
	h      *C.TlxmssDkg
	handle cgo.Handle
	ctx    *C.uintptr_t // C memory holding the cgo handle, passed as the callback context.
}

// pqSendCallback is the tlxmss send callback; ctx points to the cgo handle of the sendFunc.
//
//export pqSendCallback
func pqSendCallback(ctx unsafe.Pointer, peer C.uint32_t, tag C.uint64_t, words *C.uint64_t, wordsLen C.size_t) C.int {
	send, ok := cgo.Handle(*(*C.uintptr_t)(ctx)).Value().(sendFunc)
	if !ok {
		return 0
	}

	var slice []uint64
	if wordsLen > 0 {
		slice = unsafe.Slice((*uint64)(unsafe.Pointer(words)), int(wordsLen))
	}

	if send(int(peer), uint64(tag), slice) {
		return 1
	}

	return 0
}

func (tlxmssEngine) NewCeremony(params ceremonyParams, send sendFunc) (ceremony, error) {
	// TODO(tlxmss staging ABI): pass params.StagingDir as the new explicit staging directory once the header has it;
	// until then it is out_dir, which the library fills with the unencrypted share.
	dir := C.CString(params.StagingDir)
	defer C.free(unsafe.Pointer(dir))

	settings := C.TlxmssDkgSettings{
		batch_size:      C.uint32_t(params.BatchSize),
		concurrency:     C.uint32_t(params.BatchesInFlight),
		threads:         C.uint32_t(params.Threads),
		time_limit_secs: C.uint32_t(params.Timeout / time.Second),
	}

	if len(params.Ranges) == 0 {
		return nil, errors.New("no leaf ranges")
	}

	ranges := make([]C.TlxmssRange, 0, len(params.Ranges))
	for _, r := range params.Ranges {
		ranges = append(ranges, C.TlxmssRange{first: C.uint32_t(r.First), last: C.uint32_t(r.Last)})
	}

	handle := cgo.NewHandle(send)
	ctx := (*C.uintptr_t)(C.malloc(C.size_t(unsafe.Sizeof(C.uintptr_t(0)))))
	*ctx = C.uintptr_t(handle)

	var (
		h   *C.TlxmssDkg
		buf = make([]byte, errLen)
	)

	//nolint:gocritic,nlreturn // cgo expands the call into a closure: false findings.
	code := C.tlxmss_dkg_new_ranges(C.uint32_t(params.OperatorIdx), C.uint32_t(params.Operators), C.uint32_t(params.Threshold),
		&ranges[0], C.size_t(len(ranges)), C.uint32_t(params.VRFSlots), C.uint32_t(params.Session), dir, &settings,
		C.tlxmss_send_cb(C.pqSendCallback), unsafe.Pointer(ctx), &h, cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		handle.Delete()
		C.free(unsafe.Pointer(ctx))

		return nil, ffiError(code, buf)
	}

	return &tlxmssCeremony{h: h, handle: handle, ctx: ctx}, nil
}

func (c *tlxmssCeremony) Deliver(peer int, tag uint64, words []uint64) error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.h == nil {
		return errors.New("ceremony closed")
	}

	var ptr *C.uint64_t
	if len(words) > 0 {
		ptr = (*C.uint64_t)(unsafe.Pointer(&words[0]))
	}

	buf := make([]byte, errLen)
	if code := C.tlxmss_dkg_deliver(c.h, C.uint32_t(peer), C.uint64_t(tag), ptr, C.size_t(len(words)), cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ffiError(code, buf)
	}

	return nil
}

func (c *tlxmssCeremony) PeerGone(peer int) error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.h == nil {
		return nil
	}

	buf := make([]byte, errLen)
	if code := C.tlxmss_dkg_peer_gone(c.h, C.uint32_t(peer), cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ffiError(code, buf)
	}

	return nil
}

func (c *tlxmssCeremony) Wait(timeout time.Duration) (ceremonyResult, bool, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.h == nil {
		return ceremonyResult{}, false, errors.New("ceremony closed")
	}

	var (
		res C.TlxmssDkgResult
		buf = make([]byte, errLen)
	)

	if code := C.tlxmss_dkg_wait(c.h, C.uint64_t(timeout.Milliseconds()), &res, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ceremonyResult{}, false, ffiError(code, buf)
	}

	if res.status != C.TLXMSS_DKG_DONE {
		return ceremonyResult{}, false, nil
	}

	var resp ceremonyResult

	resp.HasVRFRoot = res.has_vrf_root != 0
	for i := range resp.PublicKey {
		resp.PublicKey[i] = byte(res.public_key[i])
		resp.VRFRoot[i] = byte(res.vrf_root[i])
	}

	return resp, true, nil
}

func (c *tlxmssCeremony) Stats() (ceremonyStats, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.h == nil {
		return ceremonyStats{}, errors.New("ceremony closed")
	}

	var (
		stats C.TlxmssDkgStats
		buf   = make([]byte, errLen)
	)

	if code := C.tlxmss_dkg_stats(c.h, &stats, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ceremonyStats{}, ffiError(code, buf)
	}

	return ceremonyStats{
		BytesSent:    uint64(stats.bytes_sent),
		Rounds:       uint64(stats.rounds),
		BatchesDone:  uint64(stats.batches_done),
		BatchesTotal: uint64(stats.batches_total),
		Elapsed:      time.Duration(stats.elapsed_ms) * time.Millisecond,
	}, nil
}

// Close frees the handle. The send callback may run during the free (abort frames), never after.
func (c *tlxmssCeremony) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.h == nil {
		return
	}

	C.tlxmss_dkg_free(c.h)
	c.h = nil
	c.handle.Delete()
	C.free(unsafe.Pointer(c.ctx))
}

func (tlxmssEngine) Export(params exportParams) ([32]byte, error) {
	strs := []*C.char{C.CString(params.StagingDir), C.CString(params.Keystore), C.CString(params.Cache)}
	defer func() {
		for _, s := range strs {
			C.free(unsafe.Pointer(s))
		}
	}()

	kdf, kdfParam := C.uint32_t(C.TLXMSS_KDF_SCRYPT), C.uint32_t(0)
	if params.FastKDF {
		kdf, kdfParam = C.TLXMSS_KDF_PBKDF2, 1000
	}

	var (
		pubkey [32]byte
		buf    = make([]byte, errLen)
	)

	code, err := withPassword(params.Password, func(password *C.char) C.int {
		return C.tlxmss_dkg_export(strs[0], password, kdf, kdfParam, strs[1], strs[2], (*C.uint8_t)(&pubkey[0]), cbuf(buf), errLen)
	})
	if err != nil {
		return pubkey, err
	} else if code != C.TLXMSS_OK {
		return pubkey, ffiError(code, buf)
	}

	return pubkey, nil
}

func (tlxmssEngine) CheckKeystore(keystore string, password []byte, cache string) ([32]byte, error) {
	records, err := os.MkdirTemp("", "pq-records-")
	if err != nil {
		return [32]byte{}, errors.Wrap(err, "create records dir")
	}
	defer os.RemoveAll(records)

	s, err := openSigner(keystore, password, cache, filepath.Join(records, "r"))
	if err != nil {
		return [32]byte{}, err
	}
	defer s.Close()

	return s.PublicKey, nil
}
