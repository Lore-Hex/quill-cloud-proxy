package main

// sealedCreateMode is the compiled switch of the sealed create (first
// launch design, "The switches"): "off" refuses a create with a seal
// block exactly as an unknown field is refused today; "test" takes one
// from the test workspace only (sealed_test_workspace.go) and refuses
// everyone else's as "off" does; "accept" takes one from every caller.
//
// Moved back, it stops new sealed creates, at "off" everyone's and at
// "test" everyone's but the test workspace's, and nothing else: workers
// still run and finish the jobs there are, and reads still answer them.
const sealedCreateMode = "accept" // "off", "test" or "accept"
