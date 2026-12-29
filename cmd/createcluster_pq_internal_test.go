// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

//go:build pq

package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/obolnetwork/charon/dkg/pq"
)

const (
	dealerWithdrawalA = "0x000000000000000000000000000000000000a11c"
	dealerWithdrawalB = "0x000000000000000000000000000000000000b0b0"
	dealerContract    = "0x00000000000000000000000000000000000d3905"
)

// TestPQDealerOfflineExamplePQ runs the offline journey of charon alpha pq deposit --help end to end, with no
// override and no rho file: a trusted dealer makes the keys with no deposit binding; all shares on one cold machine
// sign every binding of the batch; the same batch goes through the file flow (prepare, one bundle per operator,
// combine) to the same deposit_data; and charon alpha test registration validates it.
func TestPQDealerOfflineExamplePQ(t *testing.T) {
	dir := t.TempDir()

	// 1. Dealer keys with no deposit binding.
	stdout, code, err := runCLI(t, "create", "cluster", "--pq", "--dealer", "--pq-no-deposit", "--nodes", "4", "--threshold", "3",
		"--num-validators", "2", "--network", "hoodi", "--insecure-keys", "--cluster-dir", dir,
		"--pq-layout", "orbit-v0", "--pq-role", "core", "--pq-fork-epoch", "100", "--pq-start-epoch", "102",
		"--pq-lifetime-epochs", "8", "--pq-class-leaves", "1", "--pq-vrf-slots", "16")
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)
	require.Contains(t, stdout, "No deposit binding was signed")
	require.NoDirExists(t, filepath.Join(dir, "deposits"))

	node := func(i int) string { return filepath.Join(dir, "node"+strconv.Itoa(i)) }
	lockPath := func(i int) string { return filepath.Join(node(i), "pq", "cluster-lock.json") }
	keystores := func(ops ...int) string {
		var ks []string

		for _, op := range ops {
			files, err := filepath.Glob(filepath.Join(node(op), pq.ValidatorKeysDirName, "validator_*", "keystore.json"))
			require.NoError(t, err)

			ks = append(ks, files...)
		}

		return strings.Join(ks, ",")
	}

	lock, err := pq.ReadLock(lockPath(0), pq.ImportDealer)
	require.NoError(t, err)
	require.Len(t, lock.Validators, 2)

	for i := range 4 {
		b, err := os.ReadFile(lockPath(i))
		require.NoError(t, err)

		a, err := os.ReadFile(lockPath(0))
		require.NoError(t, err)
		require.Equal(t, string(a), string(b), "every operator holds the same lock")

		require.FileExists(t, filepath.Join(node(i), "charon-enr-private-key"))

		// charon's tree holds the public files only; the VC's tree the share, its password and the one-off files.
		require.NoError(t, pq.CheckNoSecrets(filepath.Join(node(i), "pq")))

		lockHash, err := os.ReadFile(filepath.Join(node(i), pq.ValidatorKeysDirName, pq.LockHashFile))
		require.NoError(t, err)
		require.Equal(t, lock.LockHash+"\n", string(lockHash))

		for v := range 2 {
			name := "validator_" + strconv.Itoa(v)
			for _, f := range []string{pq.PublicKeystoreName, "cache.ssz", "deal.json"} {
				require.FileExists(t, filepath.Join(node(i), "pq", name, f))
			}

			vdir := filepath.Join(node(i), pq.ValidatorKeysDirName, name)
			for _, f := range []string{"keystore.json", "keystore.txt", pq.OneOffRhoFile} {
				require.FileExists(t, filepath.Join(vdir, f))
			}

			records := pq.OneOffRecords(vdir, i)
			require.FileExists(t, filepath.Join(records, "leafguard-0"))
			require.FileExists(t, filepath.Join(records, pq.OneOffSidecarFile))

			public, err := os.ReadFile(filepath.Join(node(i), "pq", name, pq.PublicKeystoreName))
			require.NoError(t, err)
			require.NotContains(t, string(public), "crypto")
		}
	}

	// A dealer's lock is refused without --dealer.
	stdout, code, err = runCLI(t, "alpha", "pq", "deposit", "sign", "--enable-dormant-one-offs", "--offline", "--json", "--lock-file", lockPath(0),
		"--validator-private-keys", keystores(0, 1, 2), "--withdrawal-addresses", dealerWithdrawalA+","+dealerWithdrawalB,
		"--deposit-contract", dealerContract, "--sweep-threshold", "2048", "--output-dir", t.TempDir())
	require.Error(t, err)
	require.Equal(t, exitUsage, code)
	require.Contains(t, decodeCLIResult(t, stdout).Error.Message, "give --dealer")

	message := []string{
		"--withdrawal-addresses", dealerWithdrawalA + "," + dealerWithdrawalB,
		"--deposit-contract", dealerContract, "--sweep-threshold", "2048",
	}

	// 2. Every binding of the batch, signed on one cold machine with the shares of operators 0, 1 and 2.
	local := t.TempDir()
	stdout, code, err = runCLI(t, append([]string{
		"alpha", "pq", "deposit", "sign", "--enable-dormant-one-offs", "--offline", "--dealer", "--json", "--lock-file", lockPath(0),
		"--validator-private-keys", keystores(0, 1, 2), "--output-dir", local,
	}, message...)...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	signed := decodeCLIResult(t, stdout)
	require.Len(t, signed.Entries, 2)
	require.Len(t, signed.Files, 1)

	// 3. The same batch through files: prepare (rho from one_off_rho.json), one bundle per cold machine of operators 3,
	// 1 and 2, then combine.
	exchange := t.TempDir()
	request := filepath.Join(exchange, "request.json")
	stdout, code, err = runCLI(t, append([]string{
		"alpha", "pq", "deposit", "prepare", "--enable-dormant-one-offs", "--dealer", "--json", "--lock-file", lockPath(0), "--request", request,
	}, message...)...)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	for _, op := range []int{3, 1, 2} {
		stdout, code, err = runCLI(t, "alpha", "pq", "deposit", "sign", "--enable-dormant-one-offs", "--offline", "--dealer", "--json",
			"--lock-file", lockPath(op), "--request", request, "--partials-dir", exchange)
		require.NoError(t, err, stdout)
		require.Equal(t, exitOK, code)
	}

	combined := t.TempDir()
	stdout, code, err = runCLI(t, "alpha", "pq", "deposit", "combine", "--enable-dormant-one-offs", "--dealer", "--json", "--lock-file", lockPath(0),
		"--request", request, "--output-dir", combined)
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	res := decodeCLIResult(t, stdout)
	require.Len(t, res.Entries, 2)
	require.Len(t, res.Files, 1)

	for _, e := range res.Entries {
		require.Equal(t, []int{1, 2, 3}, e.OperatorsSigned)
	}

	// Both ways give the same deposit_data.
	a, err := os.ReadFile(signed.Files[0].Path)
	require.NoError(t, err)

	b, err := os.ReadFile(res.Files[0].Path)
	require.NoError(t, err)
	require.JSONEq(t, string(a), string(b))

	var entries []depositEntry
	require.NoError(t, json.Unmarshal(b, &entries))
	require.Len(t, entries, 2)

	for v, e := range entries {
		require.True(t, hexEqual(lock.Validators[v].XMSSPubKey, e.Pubkey))
		require.Equal(t, uint64(2048_000_000_000), e.SweepThreshold)
	}

	// 4. charon alpha test registration validates the file, entry by entry.
	stdout, code, err = runCLI(t, "alpha", "test", "registration", "--json", "--request", "deposit",
		"--registration-file", res.Files[0].Path, "--test-cases", "KeyMaterial,ChainID,Signature,SignatureVerify,Calldata,RegistrationFile")
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	check := decodeCLIResult(t, stdout)
	require.Len(t, check.Entries, 2)

	for _, e := range check.Entries {
		var names []string

		for _, c := range e.Checks {
			require.Equal(t, string(testVerdictOk), c.Verdict, c.Name)
			names = append(names, c.Name)
		}

		require.ElementsMatch(t, []string{"KeyMaterial", "ChainID", "Signature", "SignatureVerify", "Calldata", "RegistrationFile"}, names)
	}

	// A second, different binding is refused by the records the dealer provisioned.
	other := slices.Clone(message)
	other[1] = dealerWithdrawalB
	stdout, code, err = runCLI(t, append([]string{
		"alpha", "pq", "deposit", "sign", "--enable-dormant-one-offs", "--offline", "--dealer", "--json", "--lock-file", lockPath(0),
		"--validator-private-keys", keystores(0, 1, 2), "--output-dir", t.TempDir(),
	}, other...)...)
	require.Error(t, err, stdout)
	require.Equal(t, exitSafety, code)
}

// TestPQDealerWithDepositPQ makes dealer keys and signs every deposit binding at creation, to the lock's withdrawal
// addresses; the file passes charon alpha test registration and the records refuse another binding later.
func TestPQDealerWithDepositPQ(t *testing.T) {
	dir := t.TempDir()

	stdout, code, err := runCLI(t, "create", "cluster", "--pq", "--dealer", "--pq-enable-dormant-one-offs", "--pq-deposit-contract", dealerContract,
		"--pq-sweep-threshold", "32", "--withdrawal-addresses", dealerWithdrawalA, "--nodes", "3", "--num-validators", "1",
		"--network", "hoodi", "--insecure-keys", "--cluster-dir", dir, "--pq-layout", "orbit-v0", "--pq-role", "core",
		"--pq-fork-epoch", "100", "--pq-start-epoch", "102", "--pq-lifetime-epochs", "8", "--pq-class-leaves", "1",
		"--pq-vrf-slots", "16")
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	files, err := filepath.Glob(filepath.Join(dir, "deposits", "deposit_data-*.json"))
	require.NoError(t, err)
	require.Len(t, files, 1)

	stdout, code, err = runCLI(t, "alpha", "test", "registration", "--json", "--request", "deposit",
		"--registration-file", files[0], "--test-cases", "KeyMaterial,ChainID,Signature,SignatureVerify,Calldata,RegistrationFile")
	require.NoError(t, err, stdout)
	require.Equal(t, exitOK, code)

	var entries []depositEntry

	b, err := os.ReadFile(files[0])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &entries))
	require.Len(t, entries, 1)
	require.Contains(t, strings.ToLower(entries[0].WithdrawalCredentials), strings.TrimPrefix(dealerWithdrawalA, "0x"))

	keystores, err := filepath.Glob(filepath.Join(dir, "node*", pq.ValidatorKeysDirName, "validator_0", "keystore.json"))
	require.NoError(t, err)

	_, code, err = runCLI(t, "alpha", "pq", "deposit", "sign", "--enable-dormant-one-offs", "--offline", "--dealer", "--json",
		"--lock-file", filepath.Join(dir, "node0", "pq", "cluster-lock.json"), "--validator-private-keys", strings.Join(keystores, ","),
		"--withdrawal-addresses", dealerWithdrawalB, "--unsafe-change-withdrawal-credentials",
		"--deposit-contract", dealerContract, "--sweep-threshold", "32", "--output-dir", t.TempDir())
	require.Error(t, err)
	require.Equal(t, exitSafety, code, "the binding signed at creation is in every share's records")
}
