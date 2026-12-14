// Package custody is the pure core of key custody for sealed batches.
//
// It holds the deterministic logic and nothing else: epochs and the keys
// derived from them, the keyring, strict parsing and acceptance of the
// custody list, the hand-off messages with both verification procedures, the
// rule by which an epoch starts to be offered to clients, and the published
// sealing-key document. It performs no I/O, reads nothing from the
// environment, starts no goroutine and never logs. A manager loop supplies
// the token verifier, the custody list's signature check, the platform clock
// and the randomness source, and moves message bytes between instances.
//
// The specification is docs/design/sealed-batches.md, "Step 1: key custody"
// and its Appendix A. Its verification orders are followed exactly; a check
// that cannot be made is a refusal, never a hand-off without the check.
//
// Three things hold throughout:
//
//   - Every time decision uses a clock that does not go back. An instance
//     has one such clock: the list state makes it, and the keyring and the
//     hand-off made with that list state read it too.
//   - List acceptance, epoch creation, export, import, request building and
//     document building each run as one step under the custody lock owned by
//     the list state. Lock order is always custody lock first, then the
//     keyring's lock; nothing takes the custody lock while holding the
//     keyring's lock. The one outside thing read under the custody lock is
//     the clock the caller supplied (one reading per step), which must
//     behave as a clock and must not call back into this package; the
//     randomness source, the verifiers, RefreshList, HPKE and signing never
//     run under it.
//   - A deadline is checked where a key is used, not only by a sweep.
//   - Nothing prints, encodes or returns a seed or a private key, and no
//     error holds anything read from a message. Errors carry fixed text.
//
// The files: canonical.go is the whole canonical encoding; wire.go the one
// strict decoder of every message; limits.go every limit; seed.go, epoch.go
// and keyring.go the key material and its operations; spread.go the rule for
// advertising an epoch; custodylist.go the list and its acceptance;
// identity.go and handoff.go the hand-off; bundle.go the one function that
// serializes a seed; document.go and possession.go what an instance
// publishes and proves; shadowfacts.go the signed snapshots of a boot's
// shadow facts, their names and their sample minutes; boothold.go the
// protected per-replacement boot-hold interlock.
package custody
