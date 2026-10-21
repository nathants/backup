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

func TestLocalMetadataOperationsWithoutPrimary(t *testing.T) {
	h := newIntegrationHarness(t)
	ctx := context.Background()
	if _, err := initializePublished(ctx, h.options, h.publicKey); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.root, "payload"), []byte("saved content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Add(ctx, h.options, false); err != nil {
		t.Fatal(err)
	}
	published, err := Commit(ctx, h.options)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(h.bare, h.bare+".offline"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_REMOTE_AWS_SECRETKEY", fmt.Sprintf("%x", h.secretKey))
	t.Run("no-op commit", func(t *testing.T) {
		result, err := Commit(ctx, h.options)
		if err != nil || !result.NoChanges || result.CommitID != published.CommitID {
			t.Fatalf("no-op commit: %+v %v", result, err)
		}
	})
	t.Run("find", func(t *testing.T) {
		count, err := Find(h.options, `^\./payload$`, "HEAD", nil, nil)
		if err != nil || count != 1 {
			t.Fatalf("local find: %d %v", count, err)
		}
	})
	t.Run("verify", func(t *testing.T) {
		result, err := Verify(ctx, h.options, 1, "HEAD")
		if err != nil || result.CommitID != published.CommitID || result.Passed != 1 {
			t.Fatalf("local-metadata verify: %+v %v", result, err)
		}
	})
	t.Run("restore", func(t *testing.T) {
		target := t.TempDir()
		result, err := Restore(ctx, h.options, RestoreRequest{Pattern: `^\./payload$`, Revision: "HEAD", TargetRoot: target})
		if err != nil || result.Published != 1 {
			t.Fatalf("local-metadata restore: %+v %v", result, err)
		}
		if content, err := os.ReadFile(filepath.Join(target, "payload")); err != nil || string(content) != "saved content" {
			t.Fatalf("restored content: %q %v", content, err)
		}
	})
	t.Run("add and diff", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(h.root, "new"), []byte("new content"), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := Add(ctx, h.options, false)
		if err != nil || result.BaseCommit != published.CommitID {
			t.Fatalf("local add: %+v %v", result, err)
		}
		found := false
		if _, err := DiffCandidate(h.options, func(d Diff) error {
			found = found || d.New != nil && d.New.Path == "./new"
			return nil
		}); err != nil || !found {
			t.Fatalf("local diff: found=%t %v", found, err)
		}
	})
}

func TestCommitChecksPrimaryBeforeCapture(t *testing.T) {
	for _, failure := range []string{"unavailable", "advanced"} {
		t.Run(failure, func(t *testing.T) {
			h := newFetchTestHarness(t)
			ctx := context.Background()
			if _, err := Add(ctx, h.options, false); err != nil {
				t.Fatal(err)
			}
			txnPath := filepath.Join(h.options.statePath(), transactionFilename)
			before, err := os.ReadFile(txnPath)
			if err != nil {
				t.Fatal(err)
			}
			if failure == "unavailable" {
				if err := os.Rename(h.bare, h.bare+".offline"); err != nil {
					t.Fatal(err)
				}
			} else {
				advanceTestMetadataRemote(t, h)
			}
			options := h.options
			captured := false
			options.failurePoint = func(point string) error {
				if point == "commit-capture-started" {
					captured = true
					return fmt.Errorf("unexpected capture reached")
				}
				return nil
			}
			if _, err := Commit(ctx, options); err == nil || !strings.Contains(err.Error(), "primary") {
				t.Errorf("missing primary preflight failure: %v", err)
			}
			if captured {
				t.Error("capture began before rejecting the primary")
			}
			if after, err := os.ReadFile(txnPath); err != nil || !bytes.Equal(before, after) {
				t.Errorf("preflight failure changed the pending plan: %v", err)
			}
		})
	}
}

func TestConfirmedCommitFinishesWithoutPrimary(t *testing.T) {
	h := newFetchTestHarness(t)
	ctx := context.Background()
	if _, err := Add(ctx, h.options, false); err != nil {
		t.Fatal(err)
	}
	options := h.options
	options.failurePoint = func(point string) error {
		if point == "git-push-confirmed" {
			return fmt.Errorf("interrupted before mirror completion")
		}
		return nil
	}
	if _, err := Commit(ctx, options); err == nil || !strings.Contains(err.Error(), "git-push-confirmed") {
		t.Fatalf("did not stop after publication: %v", err)
	}
	txn := loadTestTransaction(t, h.options)
	if !txn.PushConfirmed {
		t.Fatal("fixture has not confirmed publication")
	}
	if err := os.Rename(h.bare, h.bare+".offline"); err != nil {
		t.Fatal(err)
	}
	result, err := Commit(ctx, h.options)
	if err != nil || result.CommitID != txn.LocalCommit || len(result.CompleteMirrors) != 1 {
		t.Fatalf("mirror finalization required the primary: %+v %v", result, err)
	}
}

func TestConfirmedGenesisChecksPrimaryBeforeDataCapture(t *testing.T) {
	for _, failure := range []string{"unavailable", "advanced"} {
		t.Run(failure, func(t *testing.T) {
			h := newIntegrationHarness(t)
			ctx := context.Background()
			if _, err := initWithKeys(ctx, h.options, h.publicKey); err != nil {
				t.Fatal(err)
			}
			if _, err := Add(ctx, h.options, false); err != nil {
				t.Fatal(err)
			}
			options := h.options
			options.failurePoint = func(point string) error {
				if point == "git-push-confirmed" {
					return fmt.Errorf("interrupted confirmed genesis")
				}
				return nil
			}
			if _, err := Commit(ctx, options); err == nil || !strings.Contains(err.Error(), "git-push-confirmed") {
				t.Fatalf("genesis fixture: %v", err)
			}
			genesis := loadTestTransaction(t, h.options)
			if genesis.Kind != "genesis" || !genesis.PushConfirmed {
				t.Fatal("fixture has not confirmed genesis")
			}
			if failure == "unavailable" {
				if err := os.Rename(h.bare, h.bare+".offline"); err != nil {
					t.Fatal(err)
				}
			} else {
				advanceTestMetadataRemote(t, h)
			}
			captured := false
			options.failurePoint = func(point string) error {
				if point == "commit-capture-started" {
					captured = true
					return fmt.Errorf("unexpected data capture reached")
				}
				return nil
			}
			if _, err := Commit(ctx, options); err == nil || !strings.Contains(err.Error(), "primary") {
				t.Fatalf("missing data-publication preflight failure: %v", err)
			}
			pending := loadTestTransaction(t, h.options)
			if captured || pending.Kind != "ordinary" || pending.BaseCommit != genesis.LocalCommit || pending.Plan == nil || pending.Capture != nil {
				t.Fatalf("genesis handoff did not preserve an uncaptured data plan: captured=%t kind=%s base=%s", captured, pending.Kind, pending.BaseCommit)
			}
		})
	}
}

func TestInitialPublicationUsesPreflightConfiguration(t *testing.T) {
	h := newIntegrationHarness(t)
	ctx := context.Background()
	if _, err := initWithKeys(ctx, h.options, h.publicKey); err != nil {
		t.Fatal(err)
	}
	if _, err := Add(ctx, h.options, false); err != nil {
		t.Fatal(err)
	}
	run, err := openRuntime(h.options, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = run.close() }()
	txn, err := run.loadTransaction()
	if err != nil {
		t.Fatal(err)
	}
	if err := run.startGenesis(ctx, txn); err == nil {
		t.Fatal("genesis accepted the unconfigured runtime")
	}
	if preparation, err := readPreparation(run.options); err != nil || preparation == nil || preparation.GitRemote != "" || preparation.Branch != "" {
		t.Fatalf("unconfigured genesis damaged preparation: %+v %v", preparation, err)
	}
	if err := run.preflightCommitPrimary(); err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(h.configPath)
	if err != nil {
		t.Fatal(err)
	}
	// A concurrent configuration edit must not change the primary between the
	// read-only access check and the durable first-publication pin.
	replacement := filepath.Join(t.TempDir(), "unchecked-primary.git")
	config = bytes.ReplaceAll(config, []byte(h.bare), []byte(replacement))
	if err := os.WriteFile(h.configPath, config, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run.startGenesis(ctx, txn); err != nil {
		t.Fatal(err)
	}
	if run.preparation.GitRemote != h.bare || run.config.GitRemote != h.bare {
		t.Fatalf("publication changed primary after preflight: pin=%s runtime=%s", run.preparation.GitRemote, run.config.GitRemote)
	}
	if origin := strings.TrimSpace(runGit(t, "-C", h.options.repositoryPath(), "config", "--get", "remote.origin.url")); origin != h.bare {
		t.Fatalf("origin differs from the checked primary: %s", origin)
	}
}

func TestInitialPrimaryFailureLeavesPreparationUnbound(t *testing.T) {
	for _, failure := range []string{"unavailable", "occupied", "helper authentication"} {
		t.Run(failure, func(t *testing.T) {
			h := newIntegrationHarness(t)
			ctx := context.Background()
			config, err := os.ReadFile(h.configPath)
			if err != nil {
				t.Fatal(err)
			}
			switch failure {
			case "unavailable":
				if err := os.Rename(h.bare, h.bare+".offline"); err != nil {
					t.Fatal(err)
				}
			case "occupied":
				owner := newFetchTestHarness(t)
				config = bytes.ReplaceAll(config, []byte(h.bare), []byte(owner.bare))
			case "helper authentication":
				// Inject a transport authentication failure at the real Git/helper
				// boundary, without credentials or requests to an external service.
				bin := t.TempDir()
				script := "#!/bin/sh\nprintf '%s\\n' 'missing supplied AWS credentials' >&2\nexit 1\n"
				if err := os.WriteFile(filepath.Join(bin, "git-remote-aws"), []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
				config = bytes.ReplaceAll(config, []byte(h.bare), []byte("aws://test-bucket+test-table/repository"))
			}
			if err := os.WriteFile(h.configPath, config, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := initWithKeys(ctx, h.options, h.publicKey); err != nil {
				t.Fatal(err)
			}
			if _, err := Add(ctx, h.options, false); err != nil {
				t.Fatal(err)
			}
			before := map[string][]byte{}
			for _, path := range []string{
				filepath.Join(h.options.statePath(), preparationFilename),
				filepath.Join(h.options.statePath(), transactionFilename),
				filepath.Join(h.options.repositoryPath(), ".git", "config"),
				filepath.Join(h.options.repositoryPath(), ".git", "HEAD"),
			} {
				before[path], err = os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			options := h.options
			options.failurePoint = func(point string) error {
				t.Errorf("primary failure reached publication checkpoint %s", point)
				return fmt.Errorf("unexpected publication")
			}
			_, err = Commit(ctx, options)
			if err == nil || !strings.Contains(err.Error(), "primary") {
				t.Fatalf("missing startup primary failure: %v", err)
			}
			if failure == "helper authentication" && !strings.Contains(err.Error(), "missing supplied AWS credentials") {
				t.Errorf("helper authentication error was lost: %v", err)
			}
			for path, expected := range before {
				if actual, err := os.ReadFile(path); err != nil || !bytes.Equal(actual, expected) {
					t.Errorf("failed startup changed %s: %v", path, err)
				}
			}
			if err := Reset(h.options); err != nil {
				t.Fatalf("failed preflight made local preparation unresettable: %v", err)
			}
		})
	}
}
