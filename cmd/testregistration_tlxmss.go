// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package cmd

/*
#cgo LDFLAGS: -ltlxmss -lm -ldl -lpthread
#include <stddef.h>
#include <stdint.h>

// From include/tlxmss.h of https://github.com/ObolNetwork/tlxmss.
int tlxmss_dkg_dry_run(uint32_t n, uint32_t threads, uint64_t millis, double *leaves_per_second, double *bytes_per_leaf,
                       double *leaves_per_batch, uint64_t *rounds_per_batch, char *err, size_t err_len);
*/
import "C"

import (
	"time"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/z"
)

// The pq build links the static library of tlxmss, which is built locally (it needs cargo):
//
//	git clone https://github.com/ObolNetwork/tlxmss
//	cd tlxmss && cargo build --release
//
// Then build charon with the pq build tag and the directory of the library:
//
//	CGO_LDFLAGS="-L<tlxmss>/target/release" go build -tags pq

// registrationSupported is true when charon is built with the pq build tag and the tlxmss library.
const registrationSupported = true

// measureRegistrationCeremony runs the key ceremony work of one of the operators in tlxmss on all threads for about the
// duration, against peers that echo its messages.
func measureRegistrationCeremony(operators int, duration time.Duration) (registrationSpeed, error) {
	var (
		leaves, bytes, batchLeaves C.double
		batchRounds                C.uint64_t
		reason                     [512]C.char
	)

	if operators < registrationMinOperators || operators > registrationMaxOperators || duration <= 0 {
		return registrationSpeed{}, errors.New("invalid dry run", z.Int("operators", operators), z.Any("duration", duration))
	}

	code := C.tlxmss_dkg_dry_run(C.uint32_t(operators), 0, C.uint64_t(duration.Milliseconds()),
		&leaves, &bytes, &batchLeaves, &batchRounds, &reason[0], C.size_t(len(reason)))
	if code != 0 {
		return registrationSpeed{}, errors.New("tlxmss dry run", z.Int("code", int(code)), z.Str("reason", C.GoString(&reason[0])))
	}

	return registrationSpeed{
		LeavesPerSecond: float64(leaves),
		BytesPerLeaf:    float64(bytes),
		LeavesPerBatch:  float64(batchLeaves),
		RoundsPerBatch:  int(batchRounds),
	}, nil
}
