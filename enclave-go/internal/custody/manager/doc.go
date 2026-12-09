// Package manager drives the pure-logic custody core with goroutines, timers,
// the drop storage protocol, the attestation token and custody list schedules,
// and the published /sealing-key answer.
//
// It interacts with the outside world exclusively through the interfaces in
// Options and Store, reads nothing from the environment, and enforces every
// compiled budget from docs/design/sealed-batches.md ("Step 1: key custody").
//
// The request path may reach only SealingKey (a single atomic pointer load)
// and AskPeers (an atomic flag and non-blocking wake).
package manager
