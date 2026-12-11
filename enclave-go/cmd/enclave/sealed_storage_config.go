package main

// sealedStorageMode is part of the measured binary, like sealedCustodyMode.
// Only "shadow" and "held" wire the held keyring into the batch service.
// "off" constructs nothing and keeps today's request paths. The service's
// format 3 paths and shadow side fields are the next piece; this switch
// currently supplies only their keyring. "closed" belongs to a later release.
const sealedStorageMode = "off" // "off", "shadow" or "held"
