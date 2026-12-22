package main

import (
	"bytes"
	"flag"
	"strings"
	"testing"
)

// installUsage (the server's -h page) rendered untested before; smoke-render
// it end-to-end and pin splitCSV's small contract together.

func TestInstallUsageRendersAllSections(t *testing.T) {
	saved := flag.CommandLine
	t.Cleanup(func() { flag.CommandLine = saved })

	flag.CommandLine = flag.NewFlagSet("gdns2tcp", flag.ContinueOnError)
	var buf bytes.Buffer
	flag.CommandLine.SetOutput(&buf)

	installUsage()
	flag.CommandLine.Usage()

	out := buf.String()
	for _, want := range []string{
		"Usage:",
		"-domain <zone> -password <secret> [options]",
		"Examples:",
		"Required:",
		"DNS listener:",
		"-password, -p <secret>", // the secret flag must be documented
		"Notes:",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("usage page missing %q:\n%s", want, out)
		}
	}
	// The page must never leak a built-in Go flag dump (that would mean the
	// custom Usage didn't take over).
	if strings.Contains(out, "  -h\t") || strings.Contains(out, "  -help\t") {
		t.Fatalf("custom usage did not take over the flag default:\n%s", out)
	}
}

func TestSplitCSV(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"a", []string{"a"}},
		{"a,b", []string{"a", "b"}},
		{" a , b ,, c ", []string{"a", "b", "c"}},
		{",,,", nil},
		{",", nil},
	}
	for _, c := range cases {
		got := splitCSV(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("splitCSV(%q) = %#v, want %#v", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("splitCSV(%q) = %#v, want %#v", c.in, got, c.want)
			}
		}
	}
}
