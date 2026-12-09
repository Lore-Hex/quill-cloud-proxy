package main

// auctionGrantsEnabled is intentionally part of the measured binary.
// Auction grants change where prompts are sent (to a pre-matched provider
// route, confidential unless the batch allows open) and how they are paid for
// (aggregate grant settlement instead of per-item control-plane holds), so
// mutable instance metadata and environment variables must never be able to
// change it. It is on: Pool is compiled into the image, and whether an order
// is accepted or a grant handed out is the control plane's decision (while it
// does not serve Pool the worker makes one quiet poll a minute and a `pool`
// batch is refused). Turning it off again requires a reviewed source change
// and a new attested image digest.
const auctionGrantsEnabled = true
