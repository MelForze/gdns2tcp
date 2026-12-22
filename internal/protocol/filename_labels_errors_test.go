package protocol

import (
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// These tests pin the "decode filename: illegal base32 data at input byte
// N" signatures of DecodeFilenameLabels — including the dual-decoder
// fallback (lowercase first, uppercase legacy second) which must not
// shift the reported byte index.

func assertFilenameBase32CorruptAt(t *testing.T, err error, wantIdx int) {
	t.Helper()
	if err == nil {
		t.Fatal("expected decode error")
	}
	var corrupt base32.CorruptInputError
	if !errors.As(err, &corrupt) {
		t.Fatalf("want base32.CorruptInputError, got %T: %v", err, err)
	}
	if int(corrupt) != wantIdx {
		t.Fatalf("corrupt index = %d, want %d (err %v)", int(corrupt), wantIdx, err)
	}
	want := fmt.Sprintf("decode filename: illegal base32 data at input byte %d", wantIdx)
	if err.Error() != want {
		t.Fatalf("wrapped fingerprint mismatch:\n got %q\nwant %q", err.Error(), want)
	}
}

func TestDecodeFilenameLabelsIllegalCharIndexIsExact(t *testing.T) {
	name := "report-2026-10-25.tar.gz"
	labels, err := EncodeFilenameLabels(name)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(labels[1:], "")
	for _, mut := range []string{"+", "/", "=", "-", "_", "0", "1", "8", "9"} {
		for _, pos := range []int{0, 5, 17} {
			input := joined[:pos] + mut + joined[pos+1:]
			_, derr := DecodeFilenameLabels(append([]string{labels[0]}, input))
			assertFilenameBase32CorruptAt(t, derr, pos)
		}
	}
}

func TestDecodeFilenameLabelsMixedCaseKeepsIndex(t *testing.T) {
	name := "report-2026-10-25.tar.gz"
	labels, err := EncodeFilenameLabels(name)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(labels[1:], "")
	upper := strings.ToUpper(joined)
	mixed := upper[:len(upper)/2] + joined[len(upper)/2:]
	input := mixed[:9] + "-" + mixed[10:]
	_, derr := DecodeFilenameLabels(append([]string{labels[0]}, input))
	assertFilenameBase32CorruptAt(t, derr, 9)
}

// TestDecodeFilenameLabelsCaseVariantsDecode: legacy uppercase senders,
// new lowercase senders and 0x20-randomized middleboxes all decode.
func TestDecodeFilenameLabelsCaseVariantsDecode(t *testing.T) {
	name := "MixedCase.txt"
	labels, err := EncodeFilenameLabels(name)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(labels[1:], "")
	variants := map[string]string{
		"lower":       joined,
		"upper":       strings.ToUpper(joined),
		"mixed":       strings.ToUpper(joined[:len(joined)/2]) + joined[len(joined)/2:],
		"padded-kept": strings.ToUpper(joined),
	}
	for variant, input := range variants {
		t.Run(variant, func(t *testing.T) {
			got, derr := DecodeFilenameLabels(append([]string{labels[0]}, input))
			if derr != nil || got != name {
				t.Fatalf("got %q err %v, want %q", got, derr, name)
			}
		})
	}
}

// TestDecodeFilenameLabelsTruncationIsSilent: the NoPadding fallback
// decoders accept a cut tail and yield a SHORTER filename without error.
// A dropped DNS label therefore corrupts the file name silently; the
// server-side filename validation is the backstop, not the decoder.
// Pinned here so a stdlib behavior change is caught.
func TestDecodeFilenameLabelsTruncationIsSilent(t *testing.T) {
	name := "ascii-only-name.bin"
	labels, err := EncodeFilenameLabels(name)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(labels[1:], "")
	for _, tail := range []int{1, 3, 6} {
		input := joined[:len(joined)-tail]
		got, derr := DecodeFilenameLabels(append([]string{labels[0]}, input))
		if derr != nil {
			t.Fatalf("tail cut %d unexpectedly errored: %v", tail, derr)
		}
		if got == name {
			t.Fatalf("tail cut %d decoded to the full original name", tail)
		}
		if got == "" {
			t.Fatalf("tail cut %d decoded to an empty name", tail)
		}
	}
}
