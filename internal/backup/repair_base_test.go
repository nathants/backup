package backup

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"backup/internal/repository"
)

func TestDataRepairRefusesStaleBaseWithoutChangingWork(t *testing.T) {
	for _, operation := range []struct {
		name   string
		staged int
		part   int
	}{
		{name: "new repair"},
		{name: "extend repair", staged: 1, part: 1},
		{name: "resume staged part", staged: 1},
	} {
		t.Run(operation.name, func(t *testing.T) {
			h, parts := stageRepairFixture(t, operation.staged)
			base, _ := advanceTestMetadataRemote(t, h)
			metadata := snapshotTestMetadata(t, h.options.repositoryPath())
			path := filepath.Join(h.options.statePath(), transactionFilename)
			record, readErr := os.ReadFile(path)
			if operation.staged == 0 && !os.IsNotExist(readErr) || operation.staged != 0 && readErr != nil {
				t.Fatalf("read repair control: %v", readErr)
			}
			options := withWriterTransport(h, func(base http.RoundTripper) http.RoundTripper {
				return &faultRoundTripper{base: base, match: func(request *http.Request) bool {
					t.Errorf("stale repair reached mirror I/O: %s", request.Method)
					return true
				}}
			})
			part := parts[operation.part]
			if _, err := RepairDataPart(context.Background(), options, "local", part.PackHash, part.PartNumber); err == nil || !strings.Contains(err.Error(), "primary") {
				t.Errorf("stale repair base was not rejected: %v", err)
			}
			if head := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD")); head != base {
				t.Errorf("repair advanced local HEAD: %s", head)
			}
			if after := snapshotTestMetadata(t, h.options.repositoryPath()); !maps.Equal(metadata, after) {
				t.Error("repair rewrote the metadata worktree")
			}
			if after, err := os.ReadFile(path); !bytes.Equal(record, after) || os.IsNotExist(err) != os.IsNotExist(readErr) || err != nil && !os.IsNotExist(err) {
				t.Errorf("repair changed saved work: %v", err)
			}
			if operation.staged != 0 {
				pending := loadTestTransaction(t, h.options)
				if pending.BaseCommit != base || pending.DataPartCount != uint64(operation.staged) {
					t.Fatal("stale repair lost or changed its validated staging")
				}
			}
		})
	}
}

func TestForwardRepairRefusesMovedLocalHeadWithoutChangingWork(t *testing.T) {
	for _, checkpoint := range []string{"git-push-intent-recorded", "git-push-confirmed"} {
		t.Run(checkpoint, func(t *testing.T) {
			h, pending, _ := pendingMetadataFixture(t, checkpoint)
			head, history := testReadHead(t, h.options)
			part := firstTestPackPart(t, head.State)
			blobs := testStateBlobs(t, head.State)
			_ = history.Close()
			// Model an operator moving HEAD outside backup while leaving its
			// pending transaction and checkout intact.
			blobs["ignore"] = []byte("^\\./unpublished$\n")
			repo := &repository.Managed{Directory: h.options.repositoryPath()}
			moved, err := repo.CreateCommit(head.CommitID, blobs, "unpublished local change")
			if err != nil {
				t.Fatal(err)
			}
			runGit(t, "-C", repo.Directory, "update-ref", "refs/heads/main", moved, pending.LocalCommit)
			metadata := snapshotTestMetadata(t, h.options.repositoryPath())
			path := filepath.Join(h.options.statePath(), transactionFilename)
			record, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			options := withWriterTransport(h, func(base http.RoundTripper) http.RoundTripper {
				return &faultRoundTripper{base: base, match: func(request *http.Request) bool {
					t.Errorf("moved repair head reached mirror I/O: %s", request.Method)
					return true
				}}
			})
			if _, err := RepairDataPart(context.Background(), options, "local", part.PackHash, part.PartNumber); err == nil || !strings.Contains(err.Error(), "moved") {
				t.Errorf("moved local head was not rejected: %v", err)
			}
			if head := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "rev-parse", "HEAD")); head != moved {
				t.Errorf("repair changed local HEAD: %s", head)
			}
			if after := snapshotTestMetadata(t, h.options.repositoryPath()); !maps.Equal(metadata, after) {
				t.Error("repair rewrote the metadata worktree")
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(record, after) {
				t.Errorf("repair changed saved work: %v", err)
			}
			if after := loadTestTransaction(t, h.options); after.LocalCommit != pending.LocalCommit || after.Metadata.ManifestHash != pending.Metadata.ManifestHash {
				t.Fatal("repair lost its validated pending staging")
			}
		})
	}
}
