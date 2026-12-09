//go:build race

package main

// sealedCustodyRaceBuild says whether this test binary was built with the
// race detector. TestSealedCustodyOffBuild builds and runs the off test the
// same way, so that a run with the detector checks the off state with it.
const sealedCustodyRaceBuild = true
