package dnsserver

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"gdns2tcp/internal/protocol"
)

func TestShutdownClosesTransferFilesAndPreservesDownloadCache(t *testing.T) {
	dataDir := t.TempDir()
	configure := func(cfg *Config) { cfg.DataDir = dataDir }
	s := newTestServer(t, configure)
	path := filepath.Join(dataDir, "download.bin")
	if err := os.WriteFile(path, []byte("cached download survives shutdown"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	key, entry, err := s.prepareDownloadCache(path, info, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer entry.spoolFile.Close()
	want, err := s.readCacheChunks(key, 0, entry.chunkCount, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	const sid = "0123456789abcdef"
	labels, err := protocol.EncodeFilenameLabels("unfinished.bin")
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{sid, "2", "180", "base64"}, labels...)
	if got := s.handleTXT(signedName("uinit", args), "127.0.0.1"); len(got) != 1 || got[0] != "Ready to file uploading" {
		t.Fatalf("upload init: %v", got)
	}
	upload := s.uploads[sid]
	uploadFile := upload.spool
	defer uploadFile.Close()

	s.Shutdown()
	s.Shutdown()
	// Stat can return Windows' native invalid-handle error after Close.
	// An actual I/O operation consistently reports os.ErrClosed instead.
	var probe [1]byte
	if _, err := entry.spoolFile.ReadAt(probe[:], 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("download cache descriptor remains open after shutdown: %v", err)
	}
	if _, err := uploadFile.ReadAt(probe[:], 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("upload descriptor remains open after shutdown: %v", err)
	}
	if _, err := os.Stat(upload.spoolPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unfinished upload remains after shutdown: %v", err)
	}
	for _, cached := range []string{entry.spoolPath, entry.metaPath} {
		if _, err := os.Stat(cached); err != nil {
			t.Fatalf("shutdown removed durable cache %s: %v", cached, err)
		}
	}

	restarted := newTestServer(t, configure)
	got, err := restarted.readCacheChunks(key, 0, entry.chunkCount, time.Now())
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("cached bytes changed across restart: got %v, want %v, err %v", got, want, err)
	}
}
