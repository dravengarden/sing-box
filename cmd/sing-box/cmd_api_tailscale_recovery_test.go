//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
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
