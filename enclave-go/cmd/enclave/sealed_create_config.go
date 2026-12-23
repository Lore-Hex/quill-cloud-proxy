package main

// sealedCreateMode is the compiled switch of the sealed create (first
// launch design, "The switches"): "off" refuses a create with a seal
// block exactly as an unknown field is refused today; "test" takes one
// from the test workspace only (sealed_test_workspace.go) and refuses
// everyone else's as "off" does; "accept" takes one from every caller.
//
// It moves to "accept" once what the design's "Conditions" ask before
// "accept" holds. Moved back to "off" it stops new sealed creates and
// nothing else: workers still run and finish the jobs there are, and
// reads still answer them.
const sealedCreateMode = "test" // "off", "test" or "accept"
