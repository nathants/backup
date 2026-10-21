package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	backupapp "backup/internal/backup"
)

func runPull(ctx context.Context, arguments []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("pull", flag.ContinueOnError)
	common := addCommon(flags)
	if err := parseFlags(flags, arguments, stdout, "[OPTIONS]", "Fetch, validate, and fast-forward primary Git metadata. Requires primary access.\nRefuses unpublished preparation, pending transactions, and dirty metadata; never merges or discards edits."); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("pull accepts no positional arguments")
	}
	result, err := backupapp.Pull(ctx, common.options(stdout, stderr))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "previous\t%s\ncommit\t%s\nno-changes\t%t\n", result.PreviousCommit, result.CommitID, result.PreviousCommit == result.CommitID)
	return err
}
