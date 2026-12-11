package main

// sealedCustodyMode is intentionally part of the measured binary. No
// environment variable, instance attribute, or bootstrap value can change it;
// turning it on or off requires a reviewed source change and a new attested
// image digest.
//
// Only the exact value "dark" enables key custody: the manager runs in the
// background and GET /sealing-key and /sealing-key/proof answer, while the gateway
// does not use the key yet.
// "off" and any other value behave as off: nothing of key custody is
// constructed or started and both sealing routes are unknown on every
// hostname tier.
const sealedCustodyMode = "dark" // "off" or "dark" (only "dark" enables custody)
