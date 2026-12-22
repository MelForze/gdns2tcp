package clihelp

import (
	"strings"
	"testing"
)

// clihelp had no tests at all (0.0% coverage) even though every binary's -h
// page renders through it. These are byte-exact golden checks of the layout
// contract: section order, column alignment, the 34-char width cap, the
// long-name wrap path, and multi-line description continuation.

func TestPrintGoldenPage(t *testing.T) {
	var sb strings.Builder
	Print(&sb, "gdagent", "-d <domain> -p <pass> [flags]", []string{
		"gdagent -d files.example.com -p secret",
	}, []Group{
		{Title: "Required", Flags: []Flag{
			{Names: "-d, -domain", Description: "authoritative domain"},
			{Names: "-p, -password", Description: "shared secret"},
		}},
		{Title: "Optional", Flags: []Flag{
			{Names: "-tcp", Description: "force TCP transport"},
		}},
	}, []string{
		"the first domain is canonical",
	})

	want := "Usage:\n" +
		"  gdagent -d <domain> -p <pass> [flags]\n" +
		"\n" +
		"Examples:\n" +
		"  gdagent -d files.example.com -p secret\n" +
		"\n" +
		"Required:\n" +
		"  -d, -domain    authoritative domain\n" +
		"  -p, -password  shared secret\n" +
		"\n" +
		"Optional:\n" +
		"  -tcp           force TCP transport\n" +
		"\n" +
		"Notes:\n" +
		"  - the first domain is canonical\n"
	if got := sb.String(); got != want {
		t.Fatalf("usage page drift:\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestPrintOmitsEmptySections(t *testing.T) {
	var sb strings.Builder
	Print(&sb, "tool", "[flags]", nil, nil, nil)
	want := "Usage:\n  tool [flags]\n"
	if got := sb.String(); got != want {
		t.Fatalf("empty sections must be omitted: %q", got)
	}
	// Groups with zero flags render nothing (no bare headers).
	sb.Reset()
	Print(&sb, "tool", "[flags]", nil, []Group{{Title: "Empty"}}, nil)
	if got := sb.String(); got != want {
		t.Fatalf("empty group leaked into output: %q", got)
	}
}

func TestWriteFlagWidthCapAt34(t *testing.T) {
	// A 40-char name column must be capped at 34: names longer than the
	// width take their own line and descriptions get width+4 indentation.
	long := strings.Repeat("n", 40)
	var sb strings.Builder
	Print(&sb, "tool", "[flags]", nil, []Group{{Title: "G", Flags: []Flag{
		{Names: long, Description: "desc"},
	}}}, nil)

	lines := strings.Split(sb.String(), "\n")
	// Layout: "Usage:" "  tool [flags]" "" "G:" "  <long>" "<38 spaces>desc" ""
	if lines[4] != "  "+long {
		t.Fatalf("long names must sit on their own line, got %q", lines[4])
	}
	prefix := strings.Repeat(" ", 34+4)
	if lines[5] != prefix+"desc" {
		t.Fatalf("description indentation wrong:\n got %q\nwant %q", lines[5], prefix+"desc")
	}

	// A 34-char name column exactly hits the cap and stays inline.
	sb.Reset()
	name34 := strings.Repeat("n", 34)
	Print(&sb, "tool", "[flags]", nil, []Group{{Title: "G", Flags: []Flag{
		{Names: name34, Description: "desc"},
	}}}, nil)
	if !strings.Contains(sb.String(), "  "+name34+"  desc\n") {
		t.Fatalf("34-char names must stay inline:\n%s", sb.String())
	}
}

func TestWriteFlagMultiLineDescription(t *testing.T) {
	var sb strings.Builder
	Print(&sb, "tool", "[flags]", nil, []Group{{Title: "G", Flags: []Flag{
		{Names: "-x", Description: "first line\nsecond line\nthird line"},
	}}}, nil)
	// Continuation lines align to the description column of the first.
	want := "G:\n  -x  first line\n      second line\n      third line\n"
	if !strings.Contains(sb.String(), want) {
		t.Fatalf("multi-line alignment drift:\n%s", sb.String())
	}
}

func TestPrintWidthIsMaxNameAcrossGroups(t *testing.T) {
	// The column width is the widest name across ALL groups, so groups after
	// a wide one stay aligned with it.
	var sb strings.Builder
	Print(&sb, "tool", "[flags]", nil, []Group{
		{Title: "A", Flags: []Flag{{Names: "-very-wide-name", Description: "a"}}},
		{Title: "B", Flags: []Flag{{Names: "-x", Description: "b"}}},
	}, nil)
	wide := len("-very-wide-name")
	pad := strings.Repeat(" ", wide-len("-x"))
	if !strings.Contains(sb.String(), "  -x"+pad+"  b\n") {
		t.Fatalf("cross-group alignment broken:\n%s", sb.String())
	}
}
