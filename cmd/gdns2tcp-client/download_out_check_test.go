package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestCheckOutputAbsent guards audit F-2 (early destination refusal): a
// download to an existing -out must fail before any DNS round-trip. Lstat
// (not Stat) matches the late os.Link semantics — a dangling symlink counts
// as existing. The refusal must match os.ErrExist so downloadFile's
// spool-clear path can recognize a publish refusal.
func TestCheckOutputAbsent(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.bin")
	if err := checkOutputAbsent(missing); err != nil {
		t.Fatalf("missing output refused: %v", err)
	}
	existing := filepath.Join(dir, "exists.bin")
	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := checkOutputAbsent(existing)
	if err == nil {
		t.Fatal("existing output accepted")
	}
	if want := "output file already exists: " + existing; err.Error() != want {
		t.Fatalf("err text=%q, want %q", err.Error(), want)
	}
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("err does not match os.ErrExist: %v", err)
	}
	dangling := filepath.Join(dir, "dangling.bin")
	if err := os.Symlink(missing, dangling); err != nil {
		t.Skip("symlinks unavailable")
	}
	if err := checkOutputAbsent(dangling); err == nil {
		t.Fatal("dangling symlink accepted (Lstat must match os.Link)")
	}
}

// TestPublishOutputNoOverwriteMatchesErrExist guards the typed publish
// refusal: downloadFile clears the resume spool on this error (report
// N.3.2 root cause), so it must keep matching os.ErrExist while preserving
// the user-visible text.
func TestPublishOutputNoOverwriteMatchesErrExist(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp.bin")
	if err := os.WriteFile(tmp, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := publishOutputNoOverwrite(tmp, target)
	if err == nil {
		t.Fatal("publish to existing target succeeded")
	}
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("err does not match os.ErrExist: %v", err)
	}
	if want := "output file already exists: " + target; err.Error() != want {
		t.Fatalf("err text=%q, want %q", err.Error(), want)
	}
}
