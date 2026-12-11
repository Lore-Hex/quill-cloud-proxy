package main

// sealedStorageMode is part of the measured binary, like sealedCustodyMode.
// It decides only what a new batch job gets. configureSealedStorage hands it
// to the batch service with the held keyring, which is wired whenever custody
// runs, whatever this switch says: an existing job is handled as the job
// itself says. "off" keeps today's creates and adds nothing beside any job.
// "shadow" stores new jobs as today and writes beside them what format 3
// would have had. "held" is not built yet: the batch service refuses it, and
// "closed" belongs to a later release.
const sealedStorageMode = "off" // "off", "shadow" or "held"
