package backup

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPullRefusesPendingWork(t *testing.T) {
	for _, progress := range []bool{false, true} {
		t.Run(fmt.Sprintf("capture-started=%t", progress), func(t *testing.T) {
			h := newFetchTestHarness(t)
			ctx := context.Background()
			if _, err := Add(ctx, h.options, false); err != nil {
				t.Fatal(err)
			}
			if progress {
				options := h.options
				options.failurePoint = func(point string) error {
					if point == "commit-capture-started" {
						return fmt.Errorf("interrupted capture")
					}
					return nil
				}
				if _, err := Commit(ctx, options); err == nil || !strings.Contains(err.Error(), "commit-capture-started") {
					t.Fatalf("capture fixture: %v", err)
				}
			}
			before := loadTestTransaction(t, h.options)
			path := filepath.Join(h.options.statePath(), transactionFilename)
			record, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// Refuse locally, even when contacting the primary would fail.
			if err := os.Rename(h.bare, h.bare+".offline"); err != nil {
				t.Fatal(err)
			}
			if _, err := Pull(ctx, h.options); err == nil || !strings.Contains(err.Error(), "pending transaction") {
				t.Fatalf("pull did not refuse pending work: %v", err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(record, after) {
				t.Fatalf("pull changed transaction: %v", err)
			}
			if head := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD")); head != before.BaseCommit {
				t.Fatalf("pull changed local head: %s", head)
			}
		})
	}
}

func TestPullNoOpAndDirtyUnchangedPrimary(t *testing.T) {
	h := newFetchTestHarness(t)
	ctx := context.Background()
	result, err := Pull(ctx, h.options)
	if err != nil || result.CommitID == "" || result.CommitID != result.PreviousCommit {
		t.Fatalf("unchanged pull: %+v %v", result, err)
	}
	if err := os.WriteFile(filepath.Join(h.options.repositoryPath(), "ignore"), []byte("^\\./local$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Pull(ctx, h.options); err == nil || !strings.Contains(err.Error(), "local changes") {
		t.Fatalf("pull accepted dirty metadata even though the primary was unchanged: %v", err)
	}
}

func TestPullRejectsUnpublishedPreparation(t *testing.T) {
	h := newIntegrationHarness(t)
	ctx := context.Background()
	if _, err := initWithKeys(ctx, h.options, h.publicKey); err != nil {
		t.Fatal(err)
	}
	if _, err := Pull(ctx, h.options); err == nil || !strings.Contains(err.Error(), "unpublished preparation") {
		t.Fatalf("pull into local preparation: %v", err)
	}
}

func TestPullRejectsUnvalidatedRemoteTree(t *testing.T) {
	h := newFetchTestHarness(t)
	before := snapshotTestMetadata(t, h.options.repositoryPath())
	base := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD"))
	writer := filepath.Join(t.TempDir(), "writer")
	runGit(t, "clone", "--no-hardlinks", h.bare, writer)
	if err := os.WriteFile(filepath.Join(writer, "unexpected"), []byte("not canonical metadata"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, "-C", writer, "add", "unexpected")
	runGit(t, "-C", writer, "-c", "user.name=test", "-c", "user.email=test@invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-m", "invalid remote tree")
	runGit(t, "-C", writer, "push", "origin", "main")
	if _, err := Pull(context.Background(), h.options); err == nil {
		t.Fatal("pull accepted an invalid remote tree")
	}
	if head := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD")); head != base {
		t.Fatalf("invalid remote moved local head: %s", head)
	}
	after := snapshotTestMetadata(t, h.options.repositoryPath())
	for name, expected := range before {
		if after[name] != expected {
			t.Errorf("invalid remote changed local metadata %s", name)
		}
	}
	if _, err := os.Lstat(filepath.Join(h.options.repositoryPath(), "unexpected")); !os.IsNotExist(err) {
		t.Fatalf("invalid remote exposed an extra path: %v", err)
	}
}
