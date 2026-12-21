// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package proposerconfig

import (
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/cluster"
	"github.com/obolnetwork/charon/testutil"
)

const (
	addrA = "0x000000000000000000000000000000000000000a"
	addrB = "0x000000000000000000000000000000000000000b"
)

func testLock(t *testing.T, vals int) cluster.Lock {
	t.Helper()

	lock, _, _ := cluster.NewForT(t, vals, 3, 4, 7, rand.New(rand.NewSource(7)), func(d *cluster.Definition) {
		d.Timestamp = "2026-01-01T00:00:00Z"
	}, cluster.WithVersion("v1.11.0")) // The golden files are of a v1.11 lock.

	return lock
}

func TestHashGolden(t *testing.T) {
	lock := testLock(t, 2)

	builder := &Builder{
		MinBid:              "0",
		BuilderBoostFactor:  "100",
		MaxExecutionPayment: "0",
		Builders:            []BuilderEntry{{URL: "https://b1.example"}, {URL: "https://b2.example"}},
	}

	cfg, err := NewConfig(lock, []string{addrA, addrB}, DefaultGasLimit, builder)
	require.NoError(t, err)

	doc := Document{Version: Version, LockHash: lock.LockHash, Revision: 1, Config: cfg}

	hash, err := doc.Hash()
	require.NoError(t, err)
	testutil.RequireGoldenJSON(t, "0x"+hex.EncodeToString(hash[:]))
}

func TestHashIgnoresSignatures(t *testing.T) {
	lock := testLock(t, 1)
	cfg, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, nil)
	require.NoError(t, err)

	doc := Document{Version: Version, LockHash: lock.LockHash, Revision: 1, Config: cfg}
	h1, err := doc.Hash()
	require.NoError(t, err)

	doc.Signatures = []Signature{{Operator: 1, Signature: []byte{1}}}
	doc.StoredHash = []byte{2}
	h2, err := doc.Hash()
	require.NoError(t, err)
	require.Equal(t, h1, h2)
}

func TestHashCaseInsensitiveInputs(t *testing.T) {
	lock := testLock(t, 1)
	checksummed := "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"

	c1, err := NewConfig(lock, []string{checksummed}, DefaultGasLimit, nil)
	require.NoError(t, err)
	c2, err := NewConfig(lock, []string{strings.ToLower(checksummed)}, DefaultGasLimit, nil)
	require.NoError(t, err)

	h1, err := Document{Version: Version, LockHash: lock.LockHash, Revision: 1, Config: c1}.Hash()
	require.NoError(t, err)
	h2, err := Document{Version: Version, LockHash: lock.LockHash, Revision: 1, Config: c2}.Hash()
	require.NoError(t, err)
	require.Equal(t, h1, h2)
}

func TestNewConfigMajority(t *testing.T) {
	lock := testLock(t, 3)
	pk := func(i int) string { return "0x" + hex.EncodeToString(lock.Validators[i].PubKey) }

	c, err := NewConfig(lock, []string{addrA, addrB, addrB}, DefaultGasLimit, nil)
	require.NoError(t, err)
	require.Equal(t, addrB, c.DefaultConfig.FeeRecipient)
	require.Equal(t, "200000000", c.DefaultConfig.GasLimit)
	require.Len(t, c.ProposerConfig, 1)
	require.Equal(t, Settings{FeeRecipient: addrA}, c.ProposerConfig[pk(0)])
	require.Equal(t, []string{addrA, addrB, addrB}, c.FeeRecipients(lock))
	require.Equal(t, addrA, c.FeeRecipient(pk(0)))
	require.Equal(t, addrB, c.FeeRecipient(pk(1)))

	gas, err := c.GasLimit()
	require.NoError(t, err)
	require.Equal(t, DefaultGasLimit, gas)

	// Tie: the first validator wins.
	lock2 := testLock(t, 2)
	c, err = NewConfig(lock2, []string{addrA, addrB}, DefaultGasLimit, nil)
	require.NoError(t, err)
	require.Equal(t, addrA, c.DefaultConfig.FeeRecipient)
	require.Len(t, c.ProposerConfig, 1)
}

func TestNewConfigErrors(t *testing.T) {
	lock := testLock(t, 2)

	_, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, nil)
	require.Error(t, err)

	_, err = NewConfig(lock, []string{addrA, "0x1234"}, DefaultGasLimit, nil)
	require.Error(t, err)

	_, err = NewConfig(lock, []string{addrA, "nothex"}, DefaultGasLimit, nil)
	require.Error(t, err)
}

func TestNewConfigEmptyLockFeeRecipients(t *testing.T) {
	lock := testLock(t, 3)
	pk := func(i int) string { return "0x" + hex.EncodeToString(lock.Validators[i].PubKey) }

	// A v1.0/v1.1 lock may have no fee recipients, empty means none.
	c, err := NewConfig(lock, []string{"", "", addrA}, DefaultGasLimit, nil)
	require.NoError(t, err)
	require.Empty(t, c.DefaultConfig.FeeRecipient)
	require.Equal(t, map[string]Settings{pk(2): {FeeRecipient: addrA}}, c.ProposerConfig)
	require.Equal(t, []string{"", "", addrA}, c.FeeRecipients(lock))

	// A minority empty fee recipient emits no entry and falls back to the default.
	c, err = NewConfig(lock, []string{addrA, "", addrA}, DefaultGasLimit, nil)
	require.NoError(t, err)
	require.Equal(t, addrA, c.DefaultConfig.FeeRecipient)
	require.Empty(t, c.ProposerConfig)
}

func TestNewConfigAddressValidation(t *testing.T) {
	lock := testLock(t, 1)
	good := "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"

	for _, addr := range []string{
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", // Wrong checksum.
		"0X" + good[2:],
		good[2:],
	} {
		_, err := NewConfig(lock, []string{addr}, DefaultGasLimit, nil)
		require.Error(t, err, addr)
	}

	var hashes [][32]byte

	for _, addr := range []string{good, strings.ToLower(good)} {
		c, err := NewConfig(lock, []string{addr}, DefaultGasLimit, nil)
		require.NoError(t, err)

		h, err := Document{Version: Version, LockHash: lock.LockHash, Config: c}.Hash()
		require.NoError(t, err)

		hashes = append(hashes, h)
	}

	require.Equal(t, hashes[0], hashes[1])
}

func TestHashNilEmptyBuilders(t *testing.T) {
	lock := testLock(t, 1)

	hash := func(builders []BuilderEntry) [32]byte {
		c, err := NewConfig(lock, []string{addrA}, DefaultGasLimit, &Builder{MinBid: "0", BuilderBoostFactor: "100", MaxExecutionPayment: "0", Builders: builders})
		require.NoError(t, err)

		h, err := Document{Version: Version, LockHash: lock.LockHash, Config: c}.Hash()
		require.NoError(t, err)

		return h
	}

	require.Equal(t, hash(nil), hash([]BuilderEntry{}))
}

func TestRevisionName(t *testing.T) {
	hash := [32]byte{0: 0x77, 1: 0xab, 30: 0x20, 31: 0xd4}

	require.Equal(t, "5:0x77ab…20d4", RevisionName(5, hash))
	// Revision 0 is unsigned and named by its number alone.
	require.Equal(t, "0", RevisionName(0, hash))
}
