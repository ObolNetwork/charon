// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build !pq

package leanxmss

import (
	"context"

	"github.com/obolnetwork/charon/core/pqdv"
)

// Wire needs tlxmss: this build has no leanXMSS support.
func Wire(context.Context, Config) (*Node, error) {
	return nil, pqdv.ErrUnsupported
}
