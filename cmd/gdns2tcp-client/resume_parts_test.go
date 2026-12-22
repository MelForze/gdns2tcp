package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestResumeSplitBatchPublishesBitOnlyAfterAllParts(t *testing.T) {
	root := t.TempDir()
	c := newResumeCache(root, "files.test", "split.bin", true)
	if _, err := c.open(5, 4, "source", 5*codecTXTChunkSize); err != nil {
		t.Fatal(err)
	}
	if err := c.saveBatchPart(0, 0, 2, strings.Repeat("a", 2*codecTXTChunkSize)); err != nil {
		t.Fatal(err)
	}
	if err := c.close(); err != nil {
		t.Fatal(err)
	}
	c = newResumeCache(root, "files.test", "split.bin", true)
	done, err := c.open(5, 4, "source", 5*codecTXTChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if len(done) != 0 {
		t.Fatal("partial batch was trusted after restart")
	}
	if err := c.saveBatchPart(0, 0, 2, strings.Repeat("a", 2*codecTXTChunkSize)); err != nil {
		t.Fatal(err)
	}
	if err := c.saveBatchPart(0, 2, 2, strings.Repeat("b", 2*codecTXTChunkSize)); err != nil {
		t.Fatal(err)
	}
	from, count, complete, err := c.nextBatchPart(0, 1)
	if err != nil || !complete {
		t.Fatalf("complete batch still pending %d/%d: %v", from, count, err)
	}
	if _, _, _, err := c.nextBatchPart(2, 1); err == nil {
		t.Fatal("out-of-range batch accepted")
	}
	if err := c.saveBatchPart(0, 4, 1, strings.Repeat("x", codecTXTChunkSize)); err == nil {
		t.Fatal("write crossed logical batch boundary")
	}
	if filepath.Base(c.spoolPath) != "payload.b64" || c.meta.BatchSize != 4 {
		t.Fatal("resume representation changed")
	}
}
