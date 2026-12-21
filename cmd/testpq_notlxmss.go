// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package cmd

import (
	"time"

	"github.com/obolnetwork/charon/app/errors"
)

// pqSupported is false when charon is built without the pq build tag.
const pqSupported = false

func measurePQCeremony(int, time.Duration) (pqSpeed, error) {
	return pqSpeed{}, errors.New("charon is built without the pq build tag")
}
