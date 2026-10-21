package backup

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMetadataRepairWithoutPendingWorkKeepsLocalHistory(t *testing.T) {
	h := newFetchTestHarness(t)
	base, remote := advanceTestMetadataRemote(t, h)
	metadata := snapshotTestMetadata(t, h.options.repositoryPath())
	t.Setenv("GIT_REMOTE_AWS_SECRETKEY", fmt.Sprintf("%x", h.secretKey))
	result, err := RepairMetadataEdge(context.Background(), h.options, "local", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if result.TipCommit != base {
		t.Errorf("repair selected primary tip %s instead of local edge %s: %s", remote, base, result.TipCommit)
	}
	if head := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD")); head != base {
		t.Errorf("repair advanced local HEAD: %s", head)
	}
	if after := snapshotTestMetadata(t, h.options.repositoryPath()); !maps.Equal(metadata, after) {
		t.Error("repair rewrote the metadata worktree")
	}
	if _, err := os.Stat(filepath.Join(h.options.statePath(), transactionFilename)); !os.IsNotExist(err) {
		t.Fatalf("metadata repair created a transaction: %v", err)
	}
}

func TestMetadataRepairPreservesPendingPlanAcrossRemoteAdvance(t *testing.T) {
	for _, capturing := range []bool{false, true} {
		t.Run(fmt.Sprintf("capture-started=%t", capturing), func(t *testing.T) {
			h := newFetchTestHarness(t)
			ctx := context.Background()
			if _, err := Add(ctx, h.options, false); err != nil {
				t.Fatal(err)
			}
			if capturing {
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
			base, remote := advanceTestMetadataRemote(t, h)
			path := filepath.Join(h.options.statePath(), transactionFilename)
			record, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			metadata := snapshotTestMetadata(t, h.options.repositoryPath())
			t.Setenv("GIT_REMOTE_AWS_SECRETKEY", fmt.Sprintf("%x", h.secretKey))
			result, err := RepairMetadataEdge(ctx, h.options, "local", "HEAD")
			if err != nil {
				t.Fatal(err)
			}
			if result.TipCommit != base {
				t.Errorf("repair retargeted from local base %s to %s (primary %s)", base, result.TipCommit, remote)
			}
			if head := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD")); head != base {
				t.Errorf("repair moved local HEAD: %s", head)
			}
			if after := snapshotTestMetadata(t, h.options.repositoryPath()); !maps.Equal(metadata, after) {
				t.Error("repair rewrote the metadata worktree")
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(record, after) {
				t.Errorf("repair changed the pending plan: %v", err)
			}
			// Loading also checks that the saved plan and its staged files still
			// agree, not just that the small transaction record was preserved.
			if pending := loadTestTransaction(t, h.options); pending.BaseCommit != base || pending.Plan == nil || (pending.Capture != nil) != capturing {
				t.Fatal("repair changed the pending transaction's base or capture state")
			}
			if _, err := Pull(ctx, h.options); err == nil || !strings.Contains(err.Error(), "pending transaction") {
				t.Fatalf("pending work no longer blocks explicit pull: %v", err)
			}
		})
	}
}

func TestMetadataRepairRejectsUnpublishedPlanHistory(t *testing.T) {
	for _, when := range []string{"no pending transaction", "before add", "after add", "after local acceptance"} {
		t.Run(when, func(t *testing.T) {
			h := newFetchTestHarness(t)
			ctx := context.Background()
			if when == "after add" || when == "after local acceptance" {
				if _, err := Add(ctx, h.options, false); err != nil {
					t.Fatal(err)
				}
			}
			if when == "after local acceptance" {
				options := h.options
				options.failurePoint = func(point string) error {
					if point == "local-commit-accepted" {
						return fmt.Errorf("interrupted publication")
					}
					return nil
				}
				if _, err := Commit(ctx, options); err == nil || !strings.Contains(err.Error(), "local-commit-accepted") {
					t.Fatalf("local acceptance fixture: %v", err)
				}
			}
			// A valid local metadata commit is not evidence of publication,
			// whether add was based on it or HEAD moved after the plan was saved.
			if err := os.WriteFile(filepath.Join(h.options.repositoryPath(), "ignore"), []byte("^\\./unpublished$\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			runGit(t, "-C", h.options.repositoryPath(), "-c", "user.name=test", "-c", "user.email=test@invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-am", "unpublished local metadata")
			if when == "before add" {
				if _, err := Add(ctx, h.options, false); err != nil {
					t.Fatal(err)
				}
			}
			head := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD"))
			path := filepath.Join(h.options.statePath(), transactionFilename)
			record, readErr := os.ReadFile(path)
			if when == "no pending transaction" && !os.IsNotExist(readErr) || when != "no pending transaction" && readErr != nil {
				t.Fatalf("read saved transaction: %v", readErr)
			}
			t.Setenv("GIT_REMOTE_AWS_SECRETKEY", fmt.Sprintf("%x", h.secretKey))
			options := withWriterTransport(h, func(base http.RoundTripper) http.RoundTripper {
				return &faultRoundTripper{base: base, match: func(request *http.Request) bool {
					t.Errorf("unpublished metadata reached mirror I/O: %s", request.Method)
					return true
				}}
			})
			for _, revision := range []string{"HEAD", "HEAD~1"} {
				if _, err := RepairMetadataEdge(ctx, options, "local", revision); err == nil || !strings.Contains(err.Error(), "resolve primary publication") {
					t.Fatalf("unpublished plan history was eligible for metadata repair at %s: %v", revision, err)
				}
			}
			if after := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD")); after != head {
				t.Fatalf("failed repair moved local HEAD: %s", after)
			}
			if after, err := os.ReadFile(path); !bytes.Equal(record, after) || os.IsNotExist(err) != os.IsNotExist(readErr) || err != nil && !os.IsNotExist(err) {
				t.Fatalf("failed repair changed the pending plan: %v", err)
			}
		})
	}
}

func TestMetadataRepairStillRequiresPendingPublicationProof(t *testing.T) {
	h, pending, _ := pendingMetadataFixture(t, "local-commit-accepted")
	path := filepath.Join(h.options.statePath(), transactionFilename)
	record, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RepairMetadataEdge(context.Background(), h.options, "local", "HEAD"); err == nil || !strings.Contains(err.Error(), "resolve primary publication") {
		t.Fatalf("unpublished local tip was eligible for metadata repair: %v", err)
	}
	if head := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD")); head != pending.LocalCommit {
		t.Fatalf("publication check moved local HEAD: %s", head)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(record, after) {
		t.Fatalf("failed publication check changed the pending transaction: %v", err)
	}
}
