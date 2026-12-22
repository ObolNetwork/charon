// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package cmd

import (
	"time"

	"github.com/obolnetwork/charon/app/errors"
)

// registrationSupported is false when charon is built without the pq build tag.
const registrationSupported = false

func measureRegistrationCeremony(int, time.Duration) (registrationSpeed, error) {
	return registrationSpeed{}, errors.New(registrationUnsupportedMsg)
}
