package dnshelpers

import "testing"

// dns.go helpers carry real invariants documented in their own comments --
// wrap-around that skips id 0, ownership-checked deletion (the readLoop race),
// and 63-byte chunking for label-safe payloads -- none of which were covered
// before this file. Every boundary is pinned here directly.

func TestReserveDNSIDLockedWrapsAndSkipsZero(t *testing.T) {
	pending := map[uint16]chan []byte{}
	next := uint16(65535) // next increment wraps to 0, which must be skipped
	ch := make(chan []byte)
	id, err := ReserveDNSIDLocked(pending, &next, ch)
	if err != nil {
		t.Fatal(err)
	}
	if id == 0 {
		t.Fatal("id 0 is reserved by convention and must never be handed out")
	}
	if id != 1 {
		t.Fatalf("want first non-reserved id 1 after wrap, got %d", id)
	}
	if pending[id] != ch {
		t.Fatalf("reserved id %d not registered to caller", id)
	}
}

func TestReserveDNSIDLockedSkipsBusyIDs(t *testing.T) {
	busy := make(chan []byte)
	pending := map[uint16]chan []byte{1: busy, 2: busy}
	next := uint16(0)
	ch := make(chan []byte)
	id, err := ReserveDNSIDLocked(pending, &next, ch)
	if err != nil {
		t.Fatal(err)
	}
	if id != 3 {
		t.Fatalf("busy ids 1,2 must be skipped, got %d", id)
	}
	if pending[id] != ch {
		t.Fatalf("reserved id %d not registered to caller", id)
	}
	if pending[1] != busy || pending[2] != busy {
		t.Fatal("existing registrations must not be disturbed")
	}
}

func TestReserveDNSIDLockedExhausted(t *testing.T) {
	// Fill the entire 65535-entry id space (ids 1..65535) with foreign
	// owners so every id is busy for our caller.
	pending := make(map[uint16]chan []byte, 65535)
	foreign := make(chan []byte)
	for id := uint16(1); id != 0; id++ {
		pending[id] = foreign
		if len(pending) == 65535 {
			break
		}
	}
	next := uint16(0)
	ch := make(chan []byte)
	if _, err := ReserveDNSIDLocked(pending, &next, ch); err == nil {
		t.Fatal("want an error when every transaction id is already taken")
	}
}

func TestChunkStringSplitsAtLabelBudget(t *testing.T) {
	if got := ChunkString("abcdefgh", 3); len(got) != 3 || got[0] != "abc" ||
		got[1] != "def" || got[2] != "gh" {
		t.Fatalf("bad split: %#v", got)
	}
	// Exact multiple: no phantom trailing empty chunk.
	if got := ChunkString("abcdef", 3); len(got) != 2 || got[0] != "abc" || got[1] != "def" {
		t.Fatalf("exact-multiple split: %#v", got)
	}
	// Empty input: empty (but allocated) slice, not nil-with-len-panic.
	if got := ChunkString("", 5); got == nil || len(got) != 0 {
		t.Fatalf("empty input: %#v", got)
	}
	// size <= 0 is documented to return nil (caller guards against a
	// zero-value budget elsewhere).
	if got := ChunkString("abc", 0); got != nil {
		t.Fatalf("size=0 must return nil, got %#v", got)
	}
	if got := ChunkString("abc", -1); got != nil {
		t.Fatalf("size=-1 must return nil, got %#v", got)
	}
	// Chunk larger than input: one chunk, whole string.
	if got := ChunkString("ab", 10); len(got) != 1 || got[0] != "ab" {
		t.Fatalf("oversized chunk: %#v", got)
	}
}

func TestDeletePendingIfOwnedLockedRefusesForeignSlot(t *testing.T) {
	owner := make(chan []byte)
	other := make(chan []byte)

	// Opposite owner now holds the id (readLoop already recycled it) --
	// deleting here must NOT clear someone else's fresh registration.
	pending := map[uint16]chan []byte{7: other}
	DeletePendingIfOwnedLocked(pending, 7, owner)
	if _, ok := pending[7]; !ok {
		t.Fatal("deleted a slot owned by another channel: race guard not working")
	}

	// Matching owner's slot is cleared as expected.
	pending[7] = owner
	DeletePendingIfOwnedLocked(pending, 7, owner)
	if _, ok := pending[7]; ok {
		t.Fatal("matching owner's slot was not deleted")
	}

	// Unknown id: no-op (must not panic).
	DeletePendingIfOwnedLocked(pending, 99, owner)
}
