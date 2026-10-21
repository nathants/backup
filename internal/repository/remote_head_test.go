package repository

import (
	"path/filepath"
	"testing"
)

func TestAdvertisedHeadDoesNotFetchOrBind(t *testing.T) {
	remote := filepath.Join(t.TempDir(), "primary.git")
	if err := InitializeBareSHA256(remote); err != nil {
		t.Fatal(err)
	}
	probe, err := InitializeLocal(filepath.Join(t.TempDir(), "probe"))
	if err != nil {
		t.Fatal(err)
	}
	if head, err := probe.AdvertisedHead(remote, "archive/home"); err != nil || head != "" {
		t.Fatalf("empty primary: %s %v", head, err)
	}
	writer, err := Initialize(filepath.Join(t.TempDir(), "writer"), remote, "archive/home")
	if err != nil {
		t.Fatal(err)
	}
	commit, err := writer.CreateCommit("", validGenesisBlobs(t), "genesis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.run(nil, 64<<10, "push", "origin", commit+":refs/heads/archive/home"); err != nil {
		t.Fatal(err)
	}
	if head, err := probe.AdvertisedHead(remote, "archive/home"); err != nil || head != commit {
		t.Fatalf("advertised primary: %s %v", head, err)
	}
	if _, err := probe.run(nil, 1024, "cat-file", "-e", commit); err == nil {
		t.Fatal("advertisement imported a remote object")
	}
	if remotes, err := probe.run(nil, 1024, "remote"); err != nil || len(remotes) != 0 {
		t.Fatalf("advertisement bound origin: %q %v", remotes, err)
	}
	if refs, err := probe.run(nil, 1024, "for-each-ref"); err != nil || len(refs) != 0 {
		t.Fatalf("advertisement changed local refs: %q %v", refs, err)
	}
	if _, err := probe.AdvertisedHead(remote, "main"); err == nil {
		t.Fatal("wrong configured branch looked like an empty repository")
	}
	if _, err := writer.run(nil, 64<<10, "push", "origin", commit+":refs/heads/second"); err != nil {
		t.Fatal(err)
	}
	if _, err := probe.AdvertisedHead(remote, "archive/home"); err == nil {
		t.Fatal("multiple published branches were accepted")
	}
}
