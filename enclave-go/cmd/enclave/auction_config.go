package main

// auctionGrantsEnabled is intentionally part of the measured binary.
// Auction grants change where prompts are sent (to a pre-matched confidential
// provider route) and how they are paid for (aggregate grant settlement
// instead of per-item control-plane holds), so mutable instance metadata and
// environment variables must never be able to enable them. Activation requires
// a reviewed source change and a new attested image digest.
const auctionGrantsEnabled = false
