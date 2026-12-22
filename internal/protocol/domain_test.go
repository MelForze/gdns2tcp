package protocol

import (
	"strings"
	"testing"
)

// ParseDomainCSV and ValidateDomain are the shared DNS-name gates every
// binary entry point runs user input through (server, agent, file client),
// yet they had 0% direct in-package coverage -- only exercised indirectly by
// the external fuzz harnesses. The exact DNS wire limits and the documented
// ParseDomainCSV invariants (empty input keeps len==1, CSV first-is-canonical,
// case-insensitive dedup, longest-tracking) are pinned here.

func TestValidateDomainAcceptsRealNames(t *testing.T) {
	for _, ok := range []string{
		"example.com",
		"files.example.com",
		"a.b",                            // 1-char labels
		"a-b.example.com",                // inner hyphen fine
		"EXAMPLE.COM",                    // case-insensitive
		"example.com.",                   // one trailing dot stripped
		"  example.com  ",                // outer whitespace trimmed
		"xn--bcher-kva.example",          // punycode-style labels
		strings.Repeat("a", 63) + ".com", // 63-char label at the limit
		buildMaxDomain(),                 // exactly 253 bytes
	} {
		if err := ValidateDomain(ok); err != nil {
			t.Fatalf("ValidateDomain(%q) = %v, want nil", ok, err)
		}
	}
}

// buildMaxDomain returns a valid domain of exactly 253 bytes (the largest
// that still fits the terminating root label in the 255-byte wire limit).
func buildMaxDomain() string {
	// 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
	return strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
}

func TestValidateDomainRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"whitespace only", "   "},
		{"trailing dot only", "."},
		{"double dot", "a..b"},
		{"leading dot", ".example.com"},
		{"label over 63", strings.Repeat("a", 64) + ".com"},
		{"over 253 bytes", buildMaxDomain() + "x"}, // 254
		{"underscore", "my_host.example.com"},
		{"space inner", "exa mple.com"},
		{"nul byte", "exa\x00mple.com"},
		{"unicode", "пример.com"},
		{"at sign", "a@b.com"},
		{"leading hyphen label", "-foo.example.com"},
		{"trailing hyphen label", "foo-.example.com"},
		{"hyphen-only label", "foo.-.com"},
	}
	for _, c := range cases {
		if err := ValidateDomain(c.in); err == nil {
			t.Fatalf("ValidateDomain(%q) (%s) = nil, want error", c.in, c.name)
		}
	}
}

func TestValidateDomainBoundaryExact(t *testing.T) {
	// 253 bytes OK, 254 rejected: must be byte-exact, not "around there".
	if err := ValidateDomain(buildMaxDomain()); err != nil {
		t.Fatalf("253-byte domain rejected: %v", err)
	}
	if err := ValidateDomain(buildMaxDomain() + "x"); err == nil {
		t.Fatal("254-byte domain accepted")
	}
	// 63-char label OK, 64 rejected.
	ok := strings.Repeat("a", 63) + ".com"
	if err := ValidateDomain(ok); err != nil {
		t.Fatalf("63-char label rejected: %v", err)
	}
	bad := strings.Repeat("a", 64) + ".com"
	if err := ValidateDomain(bad); err == nil {
		t.Fatal("64-char label accepted")
	}
}

func TestParseDomainCSVSingleDomainBackwardCompat(t *testing.T) {
	canonical, shards, auth, longest, err := ParseDomainCSV("files.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if canonical != "files.example.com" {
		t.Fatalf("canonical: %q", canonical)
	}
	if len(shards) != 1 || shards[0] != "files.example.com" {
		t.Fatalf("single-domain must yield exactly one shard: %#v", shards)
	}
	if len(auth) != 1 || auth[0] != "files.example.com" {
		t.Fatalf("auth shards: %#v", auth)
	}
	if longest != "files.example.com" {
		t.Fatalf("longest: %q", longest)
	}
}

func TestParseDomainCSVEmptyKeepsLenOneInvariant(t *testing.T) {
	// Documented: empty raw yields ("", [""], [""], "", nil) -- callers rely
	// on len(shards)==1 for the single-domain fast path even when empty.
	for _, raw := range []string{"", "   ", ",", " , , ", "."} {
		canonical, shards, auth, longest, err := ParseDomainCSV(raw)
		if err != nil {
			t.Fatalf("ParseDomainCSV(%q) err: %v", raw, err)
		}
		if canonical != "" || longest != "" {
			t.Fatalf("ParseDomainCSV(%q): canonical=%q longest=%q, want both empty", raw, canonical, longest)
		}
		if len(shards) != 1 || shards[0] != "" {
			t.Fatalf("ParseDomainCSV(%q): len==1 invariant broken: %#v", raw, shards)
		}
		if len(auth) != 1 || auth[0] != "" {
			t.Fatalf("ParseDomainCSV(%q): auth len==1 invariant broken: %#v", raw, auth)
		}
	}
}

func TestParseDomainCSVShardSemantics(t *testing.T) {
	raw := " First.Example.COM. , second.example.com ,, FIRST.example.com ,  third-long-domain.example.com  "
	canonical, shards, auth, longest, err := ParseDomainCSV(raw)
	if err != nil {
		t.Fatal(err)
	}
	// First (trimmed, dot-stripped) is canonical verbatim.
	if canonical != "First.Example.COM" {
		t.Fatalf("canonical: %q", canonical)
	}
	// Dedup is case-insensitive: "FIRST.example.com" must not reappear.
	want := []string{"First.Example.COM", "second.example.com", "third-long-domain.example.com"}
	if len(shards) != len(want) {
		t.Fatalf("shard count: %#v", shards)
	}
	for i := range want {
		if shards[i] != want[i] {
			t.Fatalf("shards[%d]=%q want %q (all: %#v)", i, shards[i], want[i], shards)
		}
	}
	// shardAuthDomains are AuthDomain-folded (lowercase, dot-stripped).
	for i, a := range auth {
		if a != strings.ToLower(want[i]) {
			t.Fatalf("auth[%d]=%q want lowercase %q", i, a, want[i])
		}
	}
	if longest != "third-long-domain.example.com" {
		t.Fatalf("longest: %q", longest)
	}
}

func TestParseDomainCSVRejectsInvalidEntries(t *testing.T) {
	// One bad entry poisons the whole parse (returns error + empty tuple).
	canonical, shards, auth, longest, err := ParseDomainCSV("good.example.com, bad_domain.example.com")
	if err == nil {
		t.Fatal("invalid entry must error")
	}
	if canonical != "" || shards != nil || auth != nil || longest != "" {
		t.Fatalf("on error the tuple must be empty: %q %#v %#v %q", canonical, shards, auth, longest)
	}
}
