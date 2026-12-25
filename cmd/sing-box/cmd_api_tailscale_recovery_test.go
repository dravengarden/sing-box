//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryPrivateOutput(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	files := map[string][]byte{"record.json": []byte("signed")}
	if err := saveRecoverySnapshot(dir, files); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "record.json")
	if saveRecoverySnapshot(dir, files) == nil || writeRecoveryFile(path, []byte("replacement")) == nil {
		t.Fatal("overwrote existing state")
	}
	for name, mode := range map[string]os.FileMode{dir: 0700, path: 0600} {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal("unexpected permissions", err)
		}
	}
}

func TestRecoverySnapshotPath(t *testing.T) {
	t.Chdir(t.TempDir())
	files := map[string][]byte{"record.json": []byte("signed")}
	for _, dir := range []string{"", ".", "./", "/", "//"} {
		if err := saveRecoverySnapshot(dir, files); err == nil || !strings.Contains(err.Error(), "new directory") {
			t.Fatalf("%q: %v", dir, err)
		}
	}
	for _, dir := range []string{"state/", filepath.Join(t.TempDir(), "state") + "//"} {
		if err := saveRecoverySnapshot(dir, files); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "record.json")); err != nil {
			t.Fatal(err)
		}
	}
}
