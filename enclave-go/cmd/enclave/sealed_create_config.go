package main

// sealedCreateMode is the compiled switch of the sealed create (first
// launch design, "The switches"): "off" refuses a create with a seal
// block exactly as an unknown field is refused today; "test" will take
// one from the test workspace only; "accept" takes one from every caller.
//
// It stays "off" until the lines of "The order of work" that a sealed job
// needs after its create have shipped: execution (line 6), finishing and
// the read path (line 7), deletion (line 8), and for "test" the test
// admission and the stand-in (line 9). Lines 7 and 8 also complete what
// the create looks for under an id before it answers: the deletion marker
// and the final summary, in front of the lost marker. Until line 9,
// "test" behaves as "off".
const sealedCreateMode = "off" // "off", "test" or "accept"
