package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

// aliasGroups: these flag names all write one cfg field, so if ANY of them was
// given explicitly on the command line, none of the others may be overwritten
// from the environment (the user's explicit choice wins over env).
var aliasGroups = [][]string{
	{"domain", "d"},
	{"password", "p", "pass"},
	{"dns-server", "ds"},
	{"dns-port", "dp"},
	{"dns-server-2", "ds2"},
	{"dns-port-2", "dp2"},
}

// applyEnvOverrides implements D1's precedence: explicit flag > env > default.
// For every registered flag the user did NOT set on the command line, a
// GDNS2TCP_<FLAG_NAME> variable (dashes -> underscores, uppercased) replaces the
// built-in default when present. Parsing reuses each flag's own Value.Set, so
// env values accept exactly the same syntax as the command line (durations as
// "8s", ints, bools, raw strings). Unrecognized or malformed values only warn
// and are ignored, never abort startup.
func applyEnvOverrides(set *flag.FlagSet) {
	explicit := map[string]bool{}
	set.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	for _, group := range aliasGroups {
		anySet := false
		for _, n := range group {
			if explicit[n] {
				anySet = true
				break
			}
		}
		if anySet {
			for _, n := range group {
				explicit[n] = true
			}
		}
	}
	set.VisitAll(func(f *flag.Flag) {
		if explicit[f.Name] {
			return
		}
		key := envKey(f.Name)
		v, ok := os.LookupEnv(key)
		if !ok {
			return
		}
		// flag.Value.Set mutates the target EVEN when parsing fails (the stdlib
		// stores the zero value before returning the error), so a malformed
		// env var would otherwise silently zero out a default. Snapshot the
		// current value and restore it if parsing rejects the new one.
		prev := f.Value.String()
		if err := f.Value.Set(v); err != nil {
			_ = f.Value.Set(prev) // restore, ignore: prev was already valid
			fmt.Fprintf(os.Stderr, "WARNING: %s=%q ignored: %v\n", key, v, err)
		}
	})
}

func envKey(flagName string) string {
	return "GDNS2TCP_" + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}
