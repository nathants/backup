package backup

import (
	"errors"
	"fmt"
	"os"

	"backup/internal/localconfig"
)

// Check the small control record before loading potentially large staged catalogs.
// This read cannot authorize publication: loadTransaction still validates the
// complete record and staging before any capture, upload, or transaction advance.
func (run *runtime) preflightCommitPrimary() error {
	var txn transaction
	if err := run.store.Read(transactionFilename, &txn); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read transaction state: %w", err)
	}
	return run.preflightPrimaryPublication(&txn)
}

func (run *runtime) preflightPrimaryPublication(txn *transaction) error {
	if txn == nil || txn.PushConfirmed {
		return nil
	}
	if txn.Resetting {
		return fmt.Errorf("transaction reset is in progress; run reset to finish it")
	}
	if run.preparation != nil && run.preparation.GitRemote == "" {
		config, err := localconfig.Load(run.options.ConfigPath)
		if err != nil {
			return err
		}
		// First publication must bind the same configuration that was probed,
		// not reread a potentially changed destination after staged validation.
		run.config = config
	}
	run.options.progress.phasef("checking primary Git access and publication base")
	tip, err := run.repo.AdvertisedHead(run.config.GitRemote, run.config.Branch)
	if err != nil {
		return fmt.Errorf("primary Git preflight failed; check supplied credentials, region, and remote availability: %w", err)
	}
	// A lost push response may already have published the candidate or an
	// ancestor of the current tip. The existing validated-history reconciliation
	// must decide that outcome; an advertised ref alone cannot confirm it.
	if txn.PushAttempted || tip == txn.BaseCommit {
		return nil
	}
	if txn.BaseCommit == "" {
		return fmt.Errorf("first publication requires an empty primary Git remote; found %s; local preparation is unchanged", tip)
	}
	return fmt.Errorf("primary Git head %q is not pending transaction base %s; staging retained. "+
		"Preserve and inspect both histories before acting. For a validated primary advance, reset unpublished work, pull, and restage with add or repair; "+
		"unexpected primary state loss or rollback is an operational recovery incident, not a stale-plan case", tip, txn.BaseCommit)
}
