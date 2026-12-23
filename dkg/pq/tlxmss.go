// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package pq

/*
#cgo LDFLAGS: -ltlxmss -lm -ldl -lpthread
#include <stdint.h>
#include <stdlib.h>

// The key ceremony of tlxmss (include/tlxmss.h) over a transport of the host.
#define TLXMSS_OK 0
#define TLXMSS_DKG_DONE 1

typedef struct TlxmssDkg TlxmssDkg;

typedef struct TlxmssRange {
    uint32_t first;
    uint32_t last;
} TlxmssRange;

typedef int (*tlxmss_send_cb)(void *ctx, uint32_t peer, uint64_t tag, const uint64_t *words, size_t words_len);

typedef struct TlxmssDkgSettings {
    uint32_t batch_size;
    uint32_t concurrency;
    uint32_t time_limit_secs;
    uint32_t reshare;
    uint32_t threads;
} TlxmssDkgSettings;

typedef struct TlxmssDkgResult {
    uint32_t status;
    uint32_t has_vrf_root;
    uint8_t public_key[40];
    uint8_t vrf_root[40];
} TlxmssDkgResult;

typedef struct TlxmssDkgStats {
    uint64_t bytes_sent;
    uint64_t rounds;
    uint64_t batches_done;
    uint64_t batches_total;
    uint64_t elapsed_ms;
    uint32_t status;
} TlxmssDkgStats;

int tlxmss_dkg_check_shape(uint32_t n, uint32_t t, char *err, size_t err_len);
int tlxmss_dkg_new_ranges(uint32_t id, uint32_t n, uint32_t t, const TlxmssRange *ranges, size_t range_count,
                          uint32_t vrf_slots, uint32_t session, const char *staging_dir, const char *output_dir,
                          const TlxmssDkgSettings *settings, tlxmss_send_cb send_cb, void *cb_ctx, TlxmssDkg **out,
                          char *err, size_t err_len);
int tlxmss_dkg_deliver(const TlxmssDkg *dkg, uint32_t peer, uint64_t tag, const uint64_t *words, size_t words_len,
                       char *err, size_t err_len);
int tlxmss_dkg_peer_gone(const TlxmssDkg *dkg, uint32_t peer, char *err, size_t err_len);
int tlxmss_dkg_wait(const TlxmssDkg *dkg, uint64_t timeout_ms, TlxmssDkgResult *result, char *err, size_t err_len);
int tlxmss_dkg_stats(const TlxmssDkg *dkg, TlxmssDkgStats *stats, char *err, size_t err_len);
void tlxmss_dkg_free(TlxmssDkg *dkg);
int tlxmss_dkg_cleanup_staging(const char *dir, char *err, size_t err_len);

extern int pqSendCallback(void *ctx, uint32_t peer, uint64_t tag, uint64_t *words, size_t words_len);
*/
import "C"

import (
	"runtime/cgo"
	"sync"
	"time"
	"unsafe"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// Supported is true when charon is built with the pq build tag and the tlxmss library.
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

	return errors.New("tlxmss: "+string(buf[:n]), z.Int("code", int(code)))
}

func cbuf(buf []byte) *C.char {
	return (*C.char)(unsafe.Pointer(&buf[0]))
}

type tlxmssEngine struct{}

// tlxmssCeremony is a running tlxmss ceremony.
type tlxmssCeremony struct {
	mu     sync.RWMutex // Close takes it exclusively, so no call races the free.
	h      *C.TlxmssDkg
	handle cgo.Handle
	ctx    *C.uintptr_t // C memory holding the cgo handle, passed as the callback context.
}

// pqSendCallback is the send callback of tlxmss; ctx points to the cgo handle of the sendFunc.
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

func (tlxmssEngine) CheckShape(operators, threshold int) error {
	buf := make([]byte, errLen)
	if code := C.tlxmss_dkg_check_shape(C.uint32_t(operators), C.uint32_t(threshold), cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ffiError(code, buf)
	}

	return nil
}

func (tlxmssEngine) NewCeremony(params ceremonyParams, send sendFunc) (ceremony, error) {
	if params.Leaves <= 0 {
		return nil, errors.New("no leaves")
	}

	staging, output := C.CString(params.StagingDir), C.CString(params.OutputDir)
	defer C.free(unsafe.Pointer(staging))
	defer C.free(unsafe.Pointer(output))

	settings := C.TlxmssDkgSettings{
		concurrency:     C.uint32_t(params.BatchesInFlight),
		time_limit_secs: C.uint32_t(params.Timeout / time.Second),
	}
	leaves := C.TlxmssRange{first: 0, last: C.uint32_t(params.Leaves - 1)}

	handle := cgo.NewHandle(send)
	ctx := (*C.uintptr_t)(C.malloc(C.size_t(unsafe.Sizeof(C.uintptr_t(0)))))
	*ctx = C.uintptr_t(handle)

	var (
		h   *C.TlxmssDkg
		buf = make([]byte, errLen)
	)

	//nolint:gocritic,nlreturn // cgo expands the call into a closure: false findings.
	code := C.tlxmss_dkg_new_ranges(C.uint32_t(params.OperatorIdx), C.uint32_t(params.Operators), C.uint32_t(params.Threshold),
		&leaves, 1, 0, 1, staging, output, &settings,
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

func (c *tlxmssCeremony) Wait(timeout time.Duration) (bool, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.h == nil {
		return false, errors.New("ceremony closed")
	}

	var (
		res C.TlxmssDkgResult
		buf = make([]byte, errLen)
	)

	if code := C.tlxmss_dkg_wait(c.h, C.uint64_t(timeout.Milliseconds()), &res, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return false, ffiError(code, buf)
	}

	return res.status == C.TLXMSS_DKG_DONE, nil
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
		BatchesDone:  uint64(stats.batches_done),
		BatchesTotal: uint64(stats.batches_total),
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

func (tlxmssEngine) CleanupStaging(dir string) error {
	cdir := C.CString(dir)
	defer C.free(unsafe.Pointer(cdir))

	buf := make([]byte, errLen)
	if code := C.tlxmss_dkg_cleanup_staging(cdir, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ffiError(code, buf)
	}

	return nil
}
