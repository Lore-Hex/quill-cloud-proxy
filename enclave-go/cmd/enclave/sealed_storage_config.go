package main

// sealedStorageMode is part of the measured binary, like sealedCustodyMode.
// It selects how the new job of an ordinary create is stored; a sealed create
// stores its job in format 3 whatever this switch says. configureSealedStorage
// hands it to the batch service with the held keyring, which is wired whenever
// custody runs, whatever this switch says: an existing job is handled as the
// job itself says. "off" keeps today's creates and adds nothing beside any job.
// "shadow" stores new jobs as today and writes beside them what format 3
// would have had. "held" creates format 3 jobs under a usable custody epoch.
const sealedStorageMode = "off" // "off", "shadow" or "held"
