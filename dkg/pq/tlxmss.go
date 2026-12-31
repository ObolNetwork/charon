// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package pq

/*
#cgo CFLAGS: -I${SRCDIR}
#cgo LDFLAGS: -ltlxmss -lm -ldl -lpthread
#include <stdlib.h>
#include <string.h>
#include "tlxmss.h"

extern int pqSendCallback(void *ctx, uint32_t peer, uint64_t tag, uint64_t *words, size_t words_len);
*/
import "C"

import (
	"os"
	"path/filepath"
	"runtime/cgo"
	"sync"
	"time"
	"unsafe"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/core/pqdv"
	"github.com/obolnetwork/charon/eth2util/dvlayout"
)

// Supported is true when charon is built with the `pq` build tag and the tlxmss library.
const Supported = true

const errLen = 512

// The sizes of the Go side are those of the C ABI.
var (
	_ [pqdv.PublicKeySize - C.TLXMSS_PUBLIC_KEY_SIZE]struct{}
	_ [C.TLXMSS_PUBLIC_KEY_SIZE - pqdv.PublicKeySize]struct{}
	_ [vrfRootSize - C.TLXMSS_VRF_ROOT_SIZE]struct{}
	_ [C.TLXMSS_VRF_ROOT_SIZE - vrfRootSize]struct{}
)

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
	case C.TLXMSS_ERASURE:
		return errors.New("tlxmss erasure failed: " + msg)
	default:
		return errors.New("tlxmss unknown error: " + msg)
	}
}

func cbuf(buf []byte) *C.char {
	return (*C.char)(unsafe.Pointer(&buf[0]))
}

// cpassword returns the password as the ABI's byte buffer (`const uint8_t *password, size_t password_len`). The Go
// memory is passed as is, pinned by cgo for the call: no copy, no C allocation. The library keeps no copy past the call;
// the caller owns the buffer and zeroes it.
func cpassword(password []byte) (*C.uint8_t, C.size_t, error) {
	if len(password) == 0 {
		return nil, 0, errors.New("empty password")
	}

	return (*C.uint8_t)(unsafe.SliceData(password)), C.size_t(len(password)), nil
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
	staging, output := C.CString(params.StagingDir), C.CString(params.OutputDir)
	defer C.free(unsafe.Pointer(staging))
	defer C.free(unsafe.Pointer(output))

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
		&ranges[0], C.size_t(len(ranges)), C.uint32_t(params.VRFSlots), C.uint32_t(params.Session), staging, output, &settings,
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

	var resp ceremonyResult

	code := C.tlxmss_dkg_wait(c.h, C.uint64_t(timeout.Milliseconds()), &res, cbuf(buf), errLen)
	switch {
	case code == C.TLXMSS_ERASURE:
		// The key is complete in the staging dir, but the MPC keys could not be erased: exportable, see ErasureFailed.
		resp.ErasureFailed = true
	case code != C.TLXMSS_OK:
		return ceremonyResult{}, false, ffiError(code, buf)
	case res.status != C.TLXMSS_DKG_DONE:
		return ceremonyResult{}, false, nil
	}

	resp.HasVRFRoot = res.has_vrf_root != 0
	for i := range resp.PublicKey {
		resp.PublicKey[i] = byte(res.public_key[i])
	}

	for i := range resp.VRFRoot {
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

func (tlxmssEngine) Export(params exportParams) ([pqdv.PublicKeySize]byte, error) {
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
		pubkey [pqdv.PublicKeySize]byte
		buf    = make([]byte, errLen)
	)

	password, passwordLen, err := cpassword(params.Password)
	if err != nil {
		return pubkey, err
	}

	var layout *C.char
	if params.Layout != "" {
		layout = C.CString(params.Layout)
		defer C.free(unsafe.Pointer(layout))
	}

	code := C.tlxmss_dkg_export_layout(strs[0], password, passwordLen, kdf, kdfParam, C.uint32_t(params.ChainID), layout, strs[1], strs[2],
		(*C.uint8_t)(&pubkey[0]), nil, cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return pubkey, ffiError(code, buf)
	}

	return pubkey, nil
}

func (tlxmssEngine) CheckKeystore(keystore string, password []byte, cache string) ([pqdv.PublicKeySize]byte, [32]byte, error) {
	records, err := os.MkdirTemp("", "pq-records-")
	if err != nil {
		return [pqdv.PublicKeySize]byte{}, [32]byte{}, errors.Wrap(err, "create records dir")
	}
	defer os.RemoveAll(records)

	s, err := openSigner(keystore, password, cache, filepath.Join(records, "r"), openProvision)
	if err != nil {
		return [pqdv.PublicKeySize]byte{}, [32]byte{}, err
	}
	defer s.Close()

	return s.PublicKey, s.CacheRoot, nil
}

func (tlxmssEngine) OpenOneOffSigner(keystore string, password []byte, cache, records string, pin pqdv.Pin) (oneOffSigner, error) {
	return pqdv.OpenSigner(keystore, password, cache, records, pqdv.OpenProvision, pin)
}

func (tlxmssEngine) Sizes(ranges []dvlayout.Range, batchSize int) (ceremonySizes, error) {
	if len(ranges) == 0 {
		return ceremonySizes{}, errors.New("no leaf ranges")
	}

	cr := make([]C.TlxmssRange, 0, len(ranges))
	for _, r := range ranges {
		cr = append(cr, C.TlxmssRange{first: C.uint32_t(r.First), last: C.uint32_t(r.Last)})
	}

	var (
		sizes C.TlxmssDkgSizes
		buf   = make([]byte, errLen)
	)

	if code := C.tlxmss_dkg_sizes(&cr[0], C.size_t(len(cr)), C.uint32_t(batchSize), &sizes, cbuf(buf), errLen); code != C.TLXMSS_OK {
		return ceremonySizes{}, ffiError(code, buf)
	}

	return ceremonySizes{
		Leaves:            uint64(sizes.leaves),
		StagedTreeBytes:   uint64(sizes.staged_tree_bytes),
		CacheBytes:        uint64(sizes.cache_bytes),
		ChainBatches:      uint64(sizes.chain_batches),
		CommitmentBatches: uint64(sizes.commitment_batches),
	}, nil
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

// deal makes one key with tlxmss_deal and writes operator i's files to dirs[i] (new or empty), its keystore under
// passwords[i].
func deal(spec dealSpec, dirs []string, passwords [][]byte) (dealResult, error) {
	if len(dirs) != spec.Operators || len(passwords) != spec.Operators {
		return dealResult{}, errors.New("a deal needs a directory and a password per operator")
	}

	cr := make([]C.TlxmssRange, 0, len(spec.Ranges))
	for _, r := range spec.Ranges {
		cr = append(cr, C.TlxmssRange{first: C.uint32_t(r.First), last: C.uint32_t(r.Last)})
	}

	if len(cr) == 0 {
		return dealResult{}, errors.New("no leaf ranges")
	}

	// The spec, the directories and the password pointers live in C memory: the call reads arrays of pointers, which
	// cgo does not allow in Go memory.
	cdirs := (*[1 << 16]*C.char)(C.calloc(C.size_t(len(dirs)), C.size_t(unsafe.Sizeof((*C.char)(nil)))))[:len(dirs):len(dirs)]
	cpass := (*[1 << 16]*C.uint8_t)(C.calloc(C.size_t(len(dirs)), C.size_t(unsafe.Sizeof((*C.uint8_t)(nil)))))[:len(dirs):len(dirs)]
	clens := (*[1 << 16]C.size_t)(C.calloc(C.size_t(len(dirs)), C.size_t(unsafe.Sizeof(C.size_t(0)))))[:len(dirs):len(dirs)]
	cranges := (*[1 << 16]C.TlxmssRange)(C.calloc(C.size_t(len(cr)), C.size_t(unsafe.Sizeof(C.TlxmssRange{}))))[:len(cr):len(cr)]

	defer func() {
		for i := range dirs {
			C.free(unsafe.Pointer(cdirs[i]))

			if cpass[i] != nil {
				C.memset(unsafe.Pointer(cpass[i]), 0, clens[i])
				C.free(unsafe.Pointer(cpass[i]))
			}
		}

		C.free(unsafe.Pointer(&cdirs[0]))
		C.free(unsafe.Pointer(&cpass[0]))
		C.free(unsafe.Pointer(&clens[0]))
		C.free(unsafe.Pointer(&cranges[0]))
	}()

	copy(cranges, cr)

	for i := range dirs {
		cdirs[i] = C.CString(dirs[i])

		if len(passwords[i]) == 0 {
			return dealResult{}, errors.New("empty password")
		}

		cpass[i] = (*C.uint8_t)(C.CBytes(passwords[i]))
		clens[i] = C.size_t(len(passwords[i]))
	}

	var layout, role *C.char
	if spec.Layout != "" {
		layout = C.CString(spec.Layout)
		defer C.free(unsafe.Pointer(layout))
	}

	if spec.Role != "" {
		role = C.CString(string(spec.Role))
		defer C.free(unsafe.Pointer(role))
	}

	cspec := (*C.TlxmssDealSpec)(C.calloc(1, C.size_t(unsafe.Sizeof(C.TlxmssDealSpec{}))))
	defer C.free(unsafe.Pointer(cspec))

	cspec.threshold = C.uint32_t(spec.Threshold)
	cspec.operators = C.uint32_t(spec.Operators)
	cspec.ranges = &cranges[0]
	cspec.range_count = C.size_t(len(cranges))
	cspec.layout = layout
	cspec.role = role

	if spec.Layout != "" {
		cspec.anchor_epoch = C.uint64_t(spec.AnchorEpoch)
		cspec.start_epoch = C.uint64_t(spec.StartEpoch)
		cspec.lifetime_epochs = C.uint64_t(spec.LifetimeEpochs)
	}

	if spec.VRFSlots > 0 {
		cspec.has_vrf = 1
		cspec.vrf_first_slot = 0
		cspec.vrf_last_slot = C.uint32_t(spec.VRFSlots - 1)
	}

	cspec.chain_id = C.uint32_t(spec.ChainID)
	cspec.kdf = C.TLXMSS_KDF_SCRYPT
	if spec.FastKDF {
		cspec.kdf, cspec.kdf_param = C.TLXMSS_KDF_PBKDF2, 1000
	}

	var (
		res C.TlxmssDealResult
		buf = make([]byte, errLen)
	)

	code := C.tlxmss_deal(cspec, &cdirs[0], &cpass[0], &clens[0], C.size_t(len(dirs)), &res, cbuf(buf), errLen)
	if code != C.TLXMSS_OK {
		return dealResult{}, ffiError(code, buf)
	}

	var out dealResult
	for i := range out.PublicKey {
		out.PublicKey[i] = byte(res.public_key[i])
	}

	for i := range out.CacheSHA256 {
		out.CacheSHA256[i] = byte(res.cache_sha256[i])
		out.CacheRoot[i] = byte(res.cache_root[i])
	}

	out.HasVRFRoot = res.has_vrf_root != 0
	for i := range out.VRFRoot {
		out.VRFRoot[i] = byte(res.vrf_root[i])
	}

	return out, nil
}

// DryRun runs the key ceremony work of one of operators in tlxmss for about duration, against peers that echo its
// messages (tlxmss_dkg_dry_run): no peer, no file, no key. threads 0 uses every core. The call blocks and cannot be
// stopped; each thread runs at least one batch, so it can take longer than duration.
func DryRun(operators, threads int, duration time.Duration) (DryRunResult, error) {
	if operators < 2 || operators > C.TLXMSS_DKG_DRY_RUN_MAX_OPERATORS || threads < 0 || duration <= 0 {
		return DryRunResult{}, errors.New("invalid dry run")
	}

	var (
		leaves, bytes, batchLeaves C.double
		batchRounds                C.uint64_t
		buf                        = make([]byte, errLen)
	)

	code := C.tlxmss_dkg_dry_run(C.uint32_t(operators), C.uint32_t(threads), C.uint64_t(duration.Milliseconds()),
		&leaves, &bytes, &batchLeaves, &batchRounds, cbuf(buf), C.size_t(len(buf)))
	if code != C.TLXMSS_OK {
		return DryRunResult{}, ffiError(code, buf)
	}

	return DryRunResult{
		LeavesPerSecond: float64(leaves),
		BytesPerLeaf:    float64(bytes),
		LeavesPerBatch:  float64(batchLeaves),
		RoundsPerBatch:  int(batchRounds),
	}, nil
}
