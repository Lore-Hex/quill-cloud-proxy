package main

// sealedCustodyMode is intentionally part of the measured binary. No
// environment variable, instance attribute, or bootstrap value can change it;
// turning it on or off requires a reviewed source change and a new attested
// image digest.
//
// "off" means nothing of key custody is constructed or started and
// /sealing-key is an unknown route on every hostname tier.
// "dark" means key custody runs in the background and GET /sealing-key answers,
// while nothing else in the gateway depends on the key yet.
const sealedCustodyMode = "off" // "off" or "dark"
