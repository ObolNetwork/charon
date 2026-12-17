// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cluster

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/core"
)

func TestDefinitionBuilders(t *testing.T) {
	urls := []string{"https://builder-a.example", "https://builder-b.example"}

	newDef := func(t *testing.T, version string, urls []string) Definition {
		t.Helper()

		def := baseDef(version)
		def.BuilderURLs = urls

		def, err := def.SetDefinitionHashes()
		require.NoError(t, err)

		return def
	}

	t.Run("round trip", func(t *testing.T) {
		def := newDef(t, v1_12, urls)

		b, err := json.Marshal(def)
		require.NoError(t, err)
		require.Contains(t, string(b), `"builders":[{"url":"https://builder-a.example"},{"url":"https://builder-b.example"}]`)

		var got Definition
		require.NoError(t, json.Unmarshal(b, &got))
		require.Equal(t, def.BuilderURLs, got.BuilderURLs)
		require.Equal(t, def.ConfigHash, got.ConfigHash)
		require.Equal(t, def.DefinitionHash, got.DefinitionHash)
		require.NoError(t, got.VerifyHashes())
	})

	t.Run("nil and empty are equal", func(t *testing.T) {
		nilDef := newDef(t, v1_12, nil)
		emptyDef := newDef(t, v1_12, []string{})
		require.Equal(t, nilDef.ConfigHash, emptyDef.ConfigHash)

		for _, def := range []Definition{nilDef, emptyDef} {
			b, err := json.Marshal(def)
			require.NoError(t, err)
			require.Contains(t, string(b), `"builders":[]`)
		}
	})

	t.Run("hash covers builders", func(t *testing.T) {
		require.NotEqual(t, newDef(t, v1_12, urls).ConfigHash, newDef(t, v1_12, urls[:1]).ConfigHash)
		require.NotEqual(t, newDef(t, v1_12, urls).ConfigHash, newDef(t, v1_12, []string{urls[1], urls[0]}).ConfigHash)
		require.NotEqual(t, newDef(t, v1_12, nil).ConfigHash, newDef(t, v1_12, urls).ConfigHash)
	})

	t.Run("hash limits", func(t *testing.T) {
		var many []string
		for i := range sszMaxBuilders + 1 {
			many = append(many, "https://b"+strconv.Itoa(i)+".example")
		}

		def := baseDef(v1_12)
		def.BuilderURLs = many
		_, err := def.SetDefinitionHashes()
		require.ErrorContains(t, err, "incorrect list size")

		def.BuilderURLs = many[:sszMaxBuilders]
		_, err = def.SetDefinitionHashes()
		require.NoError(t, err)

		def.BuilderURLs = []string{strings.Repeat("a", core.MaxBuilderURLSize+1)}
		_, err = def.SetDefinitionHashes()
		require.Error(t, err)

		def.BuilderURLs = []string{strings.Repeat("a", core.MaxBuilderURLSize)}
		_, err = def.SetDefinitionHashes()
		require.NoError(t, err)
	})

	t.Run("json forms", func(t *testing.T) {
		b, err := json.Marshal(newDef(t, v1_12, nil))
		require.NoError(t, err)

		for name, tt := range map[string]struct {
			builders string
			want     []string
		}{
			"absent":       {builders: "", want: nil},
			"null":         {builders: `"builders":null,`, want: nil},
			"empty":        {builders: `"builders":[],`, want: nil},
			"empty object": {builders: `"builders":[{}],`, want: []string{""}}, // Rejected when used, and by the hashes.
		} {
			t.Run(name, func(t *testing.T) {
				require.Contains(t, string(b), `"builders":[],`)

				var got Definition
				require.NoError(t, json.Unmarshal([]byte(strings.Replace(string(b), `"builders":[],`, tt.builders, 1)), &got))
				require.Equal(t, tt.want, got.BuilderURLs)

				if len(tt.want) == 0 {
					require.NoError(t, got.VerifyHashes())
				} else {
					require.Error(t, got.VerifyHashes())
				}
			})
		}
	})

	t.Run("v1.11 ignores builders", func(t *testing.T) {
		def := newDef(t, v1_11, nil)

		b, err := json.Marshal(def)
		require.NoError(t, err)
		require.NotContains(t, string(b), "builders")

		b = []byte(strings.Replace(string(b), `"compounding":`, `"builders":[{"url":"https://builder-a.example"}],"compounding":`, 1))

		var got Definition
		require.NoError(t, json.Unmarshal(b, &got))
		require.Nil(t, got.BuilderURLs)
		require.NoError(t, got.VerifyHashes())
	})
}

func TestNewDefinitionBuilders(t *testing.T) {
	newDef := func(opts ...func(*Definition)) (Definition, error) {
		return NewDefinition("test", 1, 3, []string{testAddr1}, []string{testAddr2}, "0x00001020", Creator{},
			baseDef(v1_12).Operators, nil, "", 30000000, false, strings.NewReader(strings.Repeat("a", 64)), opts...)
	}

	def, err := newDef(WithVersion(v1_12), WithBuilderURLs([]string{"https://builder-a.example"}))
	require.NoError(t, err)
	require.Equal(t, []string{"https://builder-a.example"}, def.BuilderURLs)

	_, err = newDef(WithVersion(v1_11), WithBuilderURLs([]string{"https://builder-a.example"}))
	require.ErrorContains(t, err, "version does not support builders")
}
