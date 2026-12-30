// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/z"
	pqreg "github.com/obolnetwork/charon/eth2util/pqregistration"
)

// charon create registration: the EIP-8483 registration of an existing BLS cluster's validators with the leanXMSS keys
// of a v2 lock, paired by validator order. Each registering validator's key signs the proof of possession at its fixed
// leaf 0; a consolidating validator gets an entry with no signature. Its subcommands sign, combine and fetch carry a
// --prepare request across separate machines. The output is ethstaker-deposit-cli's
// pq_registrations/pq_registration_data-<timestamp>.json, which the validators' withdrawal addresses send.

func newCreateRegistrationCmd(runFunc func(context.Context, pqDepositConfig) error, subcmds ...*cobra.Command) *cobra.Command {
	var (
		c              pqDepositConfig
		consolidations []string
	)

	cmd := &cobra.Command{
		Use:   "registration",
		Short: "Create the experimental EIP-8483 Izar registration of an existing BLS cluster",
		Long: `Create the EIP-8483 registration of the validators of an existing BLS cluster, for its withdrawal addresses to
send. The validators of the v1 BLS lock (--bls-lock-file) pair with those of the leanXMSS lock of charon dkg
(--lock-file) by order: the locks need as many validators, and nothing else links them. Each validator's threshold
leanXMSS key signs the proof of possession over (chain id, BLS key, leanXMSS key) at its fixed leaf 0, a canonical
message that is safe to sign again; pq_data is the leanXMSS key and its VRF root. A validator listed in --consolidations gets a consolidation entry into its target instead,
with no signature and no leaf used. It writes pq_registrations/pq_registration_data-<timestamp>.json in
ethstaker-deposit-cli's schema.
All shares on one machine: --validator-private-keys with at least threshold shares of each key. Separate cold
machines: --prepare writes request.json (and the consolidations file at once); sign it with charon create registration
sign --offline on each machine and combine the partials with charon create registration combine.
It takes every validator of the lock by default, or --validator-indices or --pubkeys, and writes one file for the
batch. A key with too few local shares fails alone (exit 3); a record refusal stops the run before anything signs
(exit 2). It never prompts.
Check the output with charon alpha test registration. Requires a charon built with the pq build tag. Not for use with
real funds.

` + exitCodesHelp,
		Example: `  # Register every validator with threshold many local shares of each key, as one JSON result.
  charon create registration --lock-file leanxmss/.charon/cluster-lock.json --bls-lock-file .charon/cluster-lock.json \
    --validator-private-keys op0/validator_0/keystore.json,op1/validator_0/keystore.json,op2/validator_0/keystore.json --json

  # Cold machines: write the request, sign it on each machine, combine.
  charon create registration --bls-lock-file .charon/cluster-lock.json --prepare request.json
  charon create registration sign --offline --request request.json
  charon create registration combine --request request.json --partials partial-0.json,partial-1.json,partial-2.json`,
		Args: cobra.NoArgs,
		RunE: pqDepositRunE(&c, "charon create registration", func(ctx context.Context, cfg pqDepositConfig) error {
			var err error
			if cfg.Consolidations, err = parseConsolidations(consolidations); err != nil {
				return usageErr(err)
			}

			return runFunc(ctx, cfg)
		}),
	}

	bindPQDepositLockFlags(cmd, &c)
	bindPQDepositSelectFlags(cmd, &c)
	bindPQDepositKeyFlags(cmd, &c)
	bindPQDepositOutputFlags(cmd, &c)
	bindLeanXMSSFormatFlag(cmd, &c)

	f := cmd.Flags()
	f.StringVar(&c.BLSLockFile, "bls-lock-file", ".charon/cluster-lock.json", "The v1 cluster lock of the BLS validators to register, paired with the leanXMSS lock's validators by order: the locks need as many validators.")
	f.Uint64Var(&c.SweepETH, "sweep-threshold", 0, "Sweep threshold in whole ETH, 0 for none or 32 to 2048 (EIP-8148). The proof of possession does not sign it.")
	f.StringSliceVar(&consolidations, "consolidations", nil, "Consolidations instead of registrations, <source BLS key>=<target BLS key>, comma separated. A source must be a validator of the cluster; its target must register its own PQ key.")
	f.StringVar(&c.RequestFile, "prepare", "", "Write the request of the registrations to this path for signers on separate machines, instead of signing with local shares.")
	f.StringVar(&c.RhoFile, "rho-file", "", "With --prepare: precomputed round-1 values of leaf 0, {\"<xmss_pubkey>\": {\"0\": \"<rho>\"}}, each checked against the cache; empty reads the one_off_rho.json files next to the keystores, which the key ceremony and the dealer write.")

	cmd.AddCommand(subcmds...)

	return cmd
}

// parseConsolidations parses <source>=<target> pairs of BLS public keys.
func parseConsolidations(pairs []string) (map[string]string, error) {
	out := make(map[string]string)

	for _, p := range pairs {
		src, dst, ok := strings.Cut(p, "=")

		var a, b [pqreg.BLSPubkeySize]byte
		if !ok || setHex(a[:], src) != nil || setHex(b[:], dst) != nil {
			return nil, errors.New("--consolidations takes <source BLS key>=<target BLS key>", z.Str("pair", p))
		}

		if a == b {
			return nil, errors.New("a validator cannot consolidate into itself: register it instead", z.Str("pair", p))
		}

		if _, dup := out[hx(a[:])]; dup {
			return nil, errors.New("--consolidations names a source twice", z.Str("source", src))
		}

		out[hx(a[:])] = hx(b[:])
	}

	for _, dst := range out {
		if _, ok := out[dst]; ok {
			return nil, errors.New("a consolidation target cannot consolidate itself", z.Str("target", dst))
		}
	}

	return out, nil
}

// runCreateRegistration signs the registrations of the cluster's validators with local shares, or writes their request,
// and writes the consolidations.
func runCreateRegistration(ctx context.Context, c pqDepositConfig) error {
	c = c.withResult()

	lock, err := loadOneOffLock(c)
	if err != nil {
		return err
	}

	all := make([]int, 0, len(lock.Validators))
	for i := range lock.Validators {
		all = append(all, i)
	}

	bls, err := blsLockPubkeys(c, lock)
	if err != nil {
		return err
	}

	sel, err := selectedValidators(c, lock)
	if err != nil {
		return err
	}

	// The consolidating validators: entries without a signature.
	register := make(map[int]bool)

	for i, key := range bls {
		if !slices.Contains(sel, i) {
			continue
		}

		target, ok := c.Consolidations[strings.ToLower(key)]
		if !ok {
			register[i] = true
			continue
		}

		r := &regRequest{Kind: regKindConsolidation, NetworkName: lock.NetworkName, ChainID: new(big.Int).SetUint64(lock.ChainID)}
		if err := setHex(r.BLSPubkey[:], key); err != nil {
			return err
		}

		if err := setHex(r.TargetPubkey[:], target); err != nil {
			return err
		}

		if r.Calldata, err = pqreg.ConsolidationCalldata(r.BLSPubkey, r.TargetPubkey); err != nil {
			return err
		}

		c.extra = append(c.extra, r)
	}

	for src := range c.Consolidations {
		if !slices.ContainsFunc(bls, func(k string) bool { return hexEqual(k, src) }) {
			return usageErr(errors.New("consolidation source is not a validator of the cluster", z.Str("source", src)))
		}
	}

	// The registering validators: their BLS keys by lock index.
	c.blsByIdx = make(map[int]string)
	c.ValidatorPubkeys, c.ValidatorIdxs = nil, nil

	var regIdxs []int

	for _, i := range all {
		if register[i] {
			regIdxs = append(regIdxs, i)
			c.blsByIdx[i] = bls[i]
			c.ValidatorPubkeys = append(c.ValidatorPubkeys, lock.Validators[i].XMSSPubKey)
		}
	}

	switch {
	case len(regIdxs) == 0:
		return writeExtra(ctx, c)
	case c.RequestFile != "":
		err := runPQDepositPrepare(ctx, c)
		if err != nil && ExitCode(err) != exitPartial {
			return err
		}

		if len(c.extra) > 0 {
			if werr := writeExtra(ctx, c); werr != nil {
				return werr
			}
		}

		return err
	default:
		c.Offline = true

		return runOneOffLocal(ctx, c)
	}
}

// writeExtra writes the requests that need no signature.
func writeExtra(ctx context.Context, c pqDepositConfig) error {
	now := time.Now
	if c.now != nil {
		now = c.now
	}

	paths, err := writeRegistrationFiles(c.OutputDir, c.extra, now())
	if err != nil {
		return err
	}

	for _, p := range paths {
		log.Info(ctx, "Wrote registration output file", z.Str("path", p))
		c.result.addFile(registrationFileKind(p), p)
	}

	addExtraEntries(c)

	return nil
}
