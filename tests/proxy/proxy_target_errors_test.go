package proxy_test

import (
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"testing"

	"gdns2tcp/internal/proxy"
)

// DecodeTarget error signatures are wrapped as
// "decode target: illegal base32 data at input byte N" and end up in
// agent/server logs verbatim. The byte index N is the user-facing
// diagnostic, so the tests below pin it exactly for every mutation class.

func assertTargetBase32CorruptAt(t *testing.T, err error, wantIdx int) {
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
	want := fmt.Sprintf("decode target: illegal base32 data at input byte %d", wantIdx)
	if err.Error() != want {
		t.Fatalf("wrapped fingerprint mismatch:\n got %q\nwant %q", err.Error(), want)
	}
}

func TestDecodeTargetIllegalCharIndexIsExact(t *testing.T) {
	labels, err := proxy.EncodeTarget("10.0.0.5", 8080)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(labels, "")
	for _, mut := range []string{"+", "/", "=", "-", "_", "0", "1", "8", "9"} {
		for _, pos := range []int{0, 7, 11} {
			input := joined[:pos] + mut + joined[pos+1:]
			_, _, derr := proxy.DecodeTarget([]string{input})
			assertTargetBase32CorruptAt(t, derr, pos)
		}
	}
}

func TestDecodeTargetMultiLabelCorruptionKeepsIndex(t *testing.T) {
	target := "a-very-very-long-internal-hostname.corp.example.test"
	labels, err := proxy.EncodeTarget(target, 8080)
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) < 2 {
		t.Fatalf("fixture produced %d label(s), want a split target", len(labels))
	}
	// Corrupt one character inside the second label; the reported index
	// is relative to the joined decode buffer.
	joined := strings.Join(labels, "")
	pos := len(labels[0]) + 3
	input := joined[:pos] + "-" + joined[pos+1:]
	broken := append(append([]string{}, labels[:len(labels)-1]...), "")
	last := len(broken) - 1
	offset := 0
	for i := 0; i < last; i++ {
		offset += len(broken[i])
	}
	broken[last] = input[offset:]
	if strings.Join(broken, "") != input {
		t.Fatalf("label re-split mangled the fixture")
	}
	_, _, derr := proxy.DecodeTarget(broken)
	assertTargetBase32CorruptAt(t, derr, pos)
}

// TestDecodeTargetCaseAndTruncationSemantics: DecodeTarget up-cases before
// decoding, so 0x20 randomization and legacy uppercase senders are safe.
// A truncated label stream decodes silently to a shorter string (stdlib
// NoPadding semantics) and fails later on the host:port grammar instead.
func TestDecodeTargetCaseAndTruncationSemantics(t *testing.T) {
	labels, err := proxy.EncodeTarget("127.0.0.1", 22)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(labels, "")

	t.Run("uppercase", func(t *testing.T) {
		host, port, derr := proxy.DecodeTarget([]string{strings.ToUpper(joined)})
		if derr != nil || host != "127.0.0.1" || port != 22 {
			t.Fatalf("got %q:%d err %v", host, port, derr)
		}
	})
	t.Run("mixed-case", func(t *testing.T) {
		mixed := strings.ToUpper(joined[:len(joined)/2]) + joined[len(joined)/2:]
		host, port, derr := proxy.DecodeTarget([]string{mixed})
		if derr != nil || host != "127.0.0.1" || port != 22 {
			t.Fatalf("got %q:%d err %v", host, port, derr)
		}
	})
	t.Run("truncated-tail-is-grammar-error", func(t *testing.T) {
		// 11 of 18 chars decode to 6 bytes "127.0." — no colon left.
		cut := joined[:11]
		_, _, derr := proxy.DecodeTarget([]string{cut})
		if derr == nil {
			t.Fatal("truncated target decoded without error")
		}
		if !strings.Contains(derr.Error(), "target missing host:port separator") {
			t.Fatalf("loss of the ':' must surface as grammar error, got %v", derr)
		}
	})
}
