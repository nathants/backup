package backup

import (
	"context"
	"fmt"
)

type PullResult struct {
	PreviousCommit string
	CommitID       string
}

// Pull is the explicit metadata-update boundary. It never merges local edits or
// changes the base beneath a pending plan or publication.
func Pull(ctx context.Context, options Options) (PullResult, error) {
	defer startProgress(&options, "pull")()
	if err := ctx.Err(); err != nil {
		return PullResult{}, err
	}
	run, err := openRuntime(options, true)
	if err != nil {
		return PullResult{}, err
	}
	defer func() { _ = run.close() }()
	if run.preparation != nil {
		return PullResult{}, fmt.Errorf("cannot pull into unpublished preparation; first publication must use commit")
	}
	txn, err := run.loadTransaction()
	if err != nil {
		return PullResult{}, err
	}
	if txn != nil {
		return PullResult{}, fmt.Errorf("cannot pull with a pending transaction; finish commit or explicitly reset it first")
	}
	previous, err := run.repo.Head()
	if err != nil {
		return PullResult{}, err
	}
	status, err := run.repo.Status()
	if err != nil {
		return PullResult{}, err
	}
	if !status.Clean {
		return PullResult{}, fmt.Errorf("cannot pull metadata over local changes %q; preserve edits separately and restore a clean worktree first", status.Paths)
	}
	tip, history, err := run.remoteHistory()
	if err != nil {
		return PullResult{}, err
	}
	defer func() { _ = history.Close() }()
	_, found, err := history.IndexOf(previous)
	if err != nil {
		return PullResult{}, err
	}
	if !found {
		return PullResult{}, fmt.Errorf("local metadata head %s is not an ancestor of validated remote head %s", previous, tip)
	}
	if previous != tip {
		// Recheck local edits after fetching, relative to local HEAD rather
		// than the fetched tree. ApplyCommit also guards the expected base.
		status, err := run.repo.Status()
		if err != nil {
			return PullResult{}, err
		}
		if !status.Clean {
			return PullResult{}, fmt.Errorf("cannot pull metadata over local changes %q; preserve edits separately and restore a clean worktree first", status.Paths)
		}
		if err := run.repo.ApplyCommit(tip, previous); err != nil {
			return PullResult{}, err
		}
	}
	return PullResult{PreviousCommit: previous, CommitID: tip}, nil
}
