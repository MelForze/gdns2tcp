//go:build race

package soak

// soakRaceBinaries matches e2e's raceBinaries contract: when the harness
// itself runs under -race, the spawned gdns2tcp binaries are race-built
// too, so instrumented checks see inside the real processes' code paths.
const soakRaceBinaries = true
