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

// sealedPoolCreateMode is the compiled switch of the sealed create with a pool
// block (docs/design/sealed-pool-orders.md, "The switch"): "off" takes one from
// nobody, "test" from the test workspace only, and "accept" from every caller.
// Anyone else is answered 400 sealed_pool_unavailable. The switch is asked
// after sealedCreateMode, and only about a caller whom that one takes, so it
// never lets in more than sealedCreateMode does.
//
// It decides about creates only. Workers run and finish the sealed Pool jobs
// that there are, and reads answer them, whatever it says.
const sealedPoolCreateMode = "off" // "off", "test" or "accept"
