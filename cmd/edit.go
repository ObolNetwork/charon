// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package cmd

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/obolnetwork/charon/app"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/cluster/proposerconfig"
)

func newEditCmd(cmds ...*cobra.Command) *cobra.Command {
	root := &cobra.Command{
		Use:   "edit",
		Short: "Subcommands provide functionality to modify existing cluster configurations",
		Long:  "Subcommands allow users to modify existing distributed validator cluster configurations, such as adding, removing or replacing operators.",
	}

	root.AddCommand(cmds...)

	return root
}

// logProposerConfigOutput tells the operator the proposer config re-signed by a lock-changing edit replaces
// the current one; operators removed from the cluster get none.
func logProposerConfigOutput(ctx context.Context, outputDir string) {
	path := proposerconfig.FilePath(outputDir)
	if !app.FileExists(path) {
		return
	}

	log.Info(ctx, "The proposer config was re-signed for the new lock: "+path+", it replaces your current vc-config/proposer-config.json")
}

// newAlphaEditCmd returns the hidden, deprecated `charon alpha edit` alias of `charon edit`.
func newAlphaEditCmd(cmds ...*cobra.Command) *cobra.Command {
	root := newEditCmd(cmds...)
	root.Hidden = true
	root.Deprecated = "use 'charon edit' instead"

	for _, cmd := range cmds {
		cmd.Deprecated = "use 'charon edit " + cmd.Name() + "' instead"
	}

	return root
}
