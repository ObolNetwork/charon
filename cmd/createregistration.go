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

// charon create registration: the EIP-8483 PQ registration of an existing BLS cluster. Each registering validator's
// PQ key signs the migration proof of possession at its fixed leaf 0, over the one-off engine of charon alpha pq
// deposit; a consolidating validator gets an entry with no signature. The output is ethstaker-deposit-cli's
// pq_registrations/pq_registration_data-<timestamp>.json, which the validators' withdrawal addresses send.

func newCreateRegistrationCmd(runFunc func(context.Context, pqDepositConfig) error) *cobra.Command {
	var (
		c              pqDepositConfig
		consolidations []string
	)

	cmd := &cobra.Command{
		Use:   "registration",
		Short: "Create the experimental EIP-8483 post-quantum registration of an existing BLS cluster",
		Long: `Create the EIP-8483 post-quantum registration of the validators of an existing BLS cluster, for its withdrawal
addresses to send: each validator's post-quantum (threshold leanXMSS) key, from the PQ lock of charon alpha pq dkg,
signs the migration proof of possession over (chain id, BLS key, PQ key) at its fixed leaf 0, a canonical message that
is safe to sign again. A validator listed in --consolidations gets a consolidation entry into its target instead,
with no signature and no leaf used. It writes pq_registrations/pq_registration_data-<timestamp>.json in
ethstaker-deposit-cli's schema.
All shares on one machine: --validator-private-keys with at least threshold shares of each key. Separate cold
machines: --prepare writes request.json (and the consolidations file at once); sign it with charon alpha pq deposit
sign --offline --request on each machine and combine it with charon alpha pq deposit combine.
It takes every validator of the lock by default, or --validator-indices or --pubkeys, and writes one file for the
batch. A key with too few local shares fails alone (exit 3); a record refusal stops the run before anything signs
(exit 2). It never prompts.
Check the output with charon alpha test registration. Requires a charon built with the pq build tag. Not for use with
real funds.

` + exitCodesHelp,
		Example: `  # Register every validator with threshold many local shares of each key, as one JSON result.
  charon create registration --lock-file .charon/pq/cluster-lock.json --bls-lock-file .charon/cluster-lock.json \
    --validator-private-keys op0/validator_0/keystore.json,op1/validator_0/keystore.json,op2/validator_0/keystore.json --json

  # Cold machines: write the request, sign it on each machine, combine.
  charon create registration --bls-lock-file .charon/cluster-lock.json --prepare request.json --rho-file one_off_rho.json
  charon alpha pq deposit sign --offline --request request.json
  charon alpha pq deposit combine --request request.json`,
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
	f.StringVar(&c.BLSLockFile, "bls-lock-file", ".charon/cluster-lock.json", "The v1 cluster lock of the BLS validators that the PQ keys register for, by validator index; it must be of the PQ lock's cluster definition.")
	f.StringSliceVar(&c.BLSPubkeys, "bls-public-keys", nil, "BLS public keys, one per PQ lock validator in lock order, instead of --bls-lock-file.")
	f.Uint64Var(&c.SweepETH, "sweep-threshold", 0, "Sweep threshold in whole ETH, 0 for none or 32 to 2048 (EIP-8148). The proof of possession does not sign it.")
	f.StringSliceVar(&consolidations, "consolidations", nil, "Consolidations instead of registrations, <source BLS key>=<target BLS key>, comma separated. A source must be a validator of the cluster; its target must register its own PQ key.")
	f.StringVar(&c.RequestFile, "prepare", "", "Write the request of the registrations to this path for signers on separate machines, instead of signing with local shares.")
	f.StringVar(&c.RhoFile, "rho-file", "", "With --prepare: precomputed round-1 values of the one-off leaves, as charon alpha pq deposit prepare takes them.")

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
	c.Message = regKindRegistration

	lock, err := loadOneOffLock(c)
	if err != nil {
		return err
	}

	all := make([]int, 0, len(lock.Validators))
	for i := range lock.Validators {
		all = append(all, i)
	}

	bls, err := blsPubkeysFor(c, lock, all)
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
