// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cluster

import (
	"slices"
	"testing"
)

const (
	currentVersion = v1_12
	dkgAlgo        = "default"

	// v2_0 is the lock of a leanXMSS cluster (charon v2), see definitionv2.go. It is not in supportedVersions,
	// which lists the BLS versions that the v1 code paths and their tests iterate.
	v2_0 = VersionV2

	v1_12 = "v1.12.0" // Default
	v1_11 = "v1.11.0"
	v1_10 = "v1.10.0"
	v1_9  = "v1.9.0"
	v1_8  = "v1.8.0"
	v1_7  = "v1.7.0"
	v1_6  = "v1.6.0"
	v1_5  = "v1.5.0"
	v1_4  = "v1.4.0"
	v1_3  = "v1.3.0"
	v1_2  = "v1.2.0"
	v1_1  = "v1.1.0"
	v1_0  = "v1.0.0"

	zeroNonce = 0

	MinVersionForPartialDeposits = v1_8
)

var supportedVersions = map[string]bool{
	v1_12: true,
	v1_11: true,
	v1_10: true,
	v1_9:  true,
	v1_8:  true,
	v1_7:  true,
	v1_6:  true,
	v1_5:  true,
	v1_4:  true,
	v1_3:  true,
	v1_2:  true,
	v1_1:  true,
	v1_0:  true,
}

// VersionV2 is the definition and lock version of a leanXMSS cluster.
const VersionV2 = "v2.0.0"

// IsV2 returns whether a definition or lock version is a leanXMSS (v2) cluster's.
func IsV2(version string) bool {
	return version == v2_0
}

// knownVersion returns whether a definition or lock version can be loaded: a BLS version or v2.
func knownVersion(version string) bool {
	return supportedVersions[version] || IsV2(version)
}

func isAnyVersion(version string, versions ...string) bool {
	return slices.Contains(versions, version)
}

func isV1x3(version string) bool {
	return version == v1_3
}

// SupportedVersionsForT returns the supported definition versions for testing purposes only.
func SupportedVersionsForT(*testing.T) []string {
	var resp []string
	for version := range supportedVersions {
		resp = append(resp, version)
	}

	return resp
}

// SupportPregenRegistrations returns true if the version is v1.7 or later.
func SupportPregenRegistrations(version string) bool {
	return !isAnyVersion(version, v1_0, v1_1, v1_2, v1_3, v1_4, v1_5, v1_6)
}

// SupportNodeSignatures returns true if the version is v1.7 or later.
func SupportNodeSignatures(version string) bool {
	return !isAnyVersion(version, v1_0, v1_1, v1_2, v1_3, v1_4, v1_5, v1_6)
}
