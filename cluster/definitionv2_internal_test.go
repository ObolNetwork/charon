// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cluster

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// The fixtures and their hashes are computed independently with standard SSZ (remerkleable): the same reference
// script also reproduces charon's v1.12 hashes of cluster_definition_v1_12_0.json.
const (
	v2ConfigHash     = "0x530b6664ab63b57bae45590980542d4d006d791ce762572620e11b69e16b8064"
	v2DefinitionHash = "0x70728d6558a0325281d31c7770d0b3e0de52ce46f546e88d1f679b238d0a685e"
	v2LockHash       = "0x8f5d352cdb76fa2aca0e07df8b3150c6646e4a5f1779ac1d31ce7077b3cea86b"
)

func TestDefinitionV2Golden(t *testing.T) {
	b, err := os.ReadFile("testdata/cluster_definition_v2_0_0.json")
	require.NoError(t, err)

	var def Definition
	require.NoError(t, json.Unmarshal(b, &def))
	require.True(t, IsV2(def.Version))
	require.Equal(t, SchemeLeanXMSS, def.Scheme)
	require.Equal(t, LayoutOrbitV0, def.Layout)
	require.NoError(t, def.VerifyHashes())

	configHash, err := hashDefinition(def, true)
	require.NoError(t, err)
	require.Equal(t, v2ConfigHash, to0xHex(configHash[:]))

	defHash, err := hashDefinition(def, false)
	require.NoError(t, err)
	require.Equal(t, v2DefinitionHash, to0xHex(defHash[:]))

	out, err := json.Marshal(def)
	require.NoError(t, err)
	require.JSONEq(t, string(b), string(out))
}

func TestLockV2Golden(t *testing.T) {
	b, err := os.ReadFile("testdata/cluster_lock_v2_0_0.json")
	require.NoError(t, err)

	var lock Lock
	require.NoError(t, json.Unmarshal(b, &lock))
	require.Len(t, lock.Validators, 2)
	require.Len(t, lock.Validators[0].PubKey, 40)
	require.NoError(t, lock.VerifyHashes())
	require.Equal(t, v2LockHash, to0xHex(lock.LockHash))

	out, err := json.Marshal(lock)
	require.NoError(t, err)
	require.JSONEq(t, string(b), string(out))

	// The fixture's signatures are placeholders.
	require.Error(t, lock.VerifySignatures(nil))

	// Without definition signatures, the node signatures are what is checked.
	unsigned := lock
	unsigned.Creator.ConfigSignature = nil

	for i := range unsigned.Operators {
		unsigned.Operators[i].ConfigSignature, unsigned.Operators[i].ENRSignature = nil, nil
	}

	require.ErrorContains(t, unsigned.verifySignaturesV2(), "node signature")
}

func TestV2RefusesSpikeLock(t *testing.T) {
	b, err := os.ReadFile("testdata/cluster_lock_v2_0_0.json")
	require.NoError(t, err)

	var fields map[string]any
	require.NoError(t, json.Unmarshal(b, &fields))
	fields["pq_note"] = "experimental"
	spike, err := json.Marshal(fields)
	require.NoError(t, err)

	var lock Lock
	require.ErrorContains(t, json.Unmarshal(spike, &lock), "experimental PQ lock")

	def := fields["cluster_definition"].(map[string]any)
	def["definition_version"] = "v1.10.0"

	delete(fields, "pq_note")

	spike, err = json.Marshal(fields)
	require.NoError(t, err)
	require.ErrorContains(t, json.Unmarshal(spike, &lock), "experimental PQ lock")
}

func TestDefinitionV2Rules(t *testing.T) {
	b, err := os.ReadFile("testdata/cluster_definition_v2_0_0.json")
	require.NoError(t, err)

	for _, tc := range []struct{ field, value, err string }{
		{"scheme", "bls", "unsupported v2 scheme"},
		{"layout", "gasper-v0", "unsupported v2 leaf layout"},
		{"dkg_algorithm", "default", "unsupported v2 dkg algorithm"},
	} {
		var fields map[string]any
		require.NoError(t, json.Unmarshal(b, &fields))
		fields[tc.field] = tc.value
		mod, err := json.Marshal(fields)
		require.NoError(t, err)

		var def Definition
		require.ErrorContains(t, json.Unmarshal(mod, &def), tc.err, tc.field)
	}
}
