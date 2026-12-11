// Package shadowfacts keeps the shadow facts of one process lifetime, a boot
// (docs/design/sealed-batches.md, "What shadow reports", with the owner's
// decisions C1 and C2 accepted; Appendix B, "Shadow fact snapshot").
//
// A fact starts at no and can become yes once; nothing sets it back. The facts
// and the boot's local readiness are kept in one atomic 64-bit word:
//
//	bits 0-11   seen, one for each of the twelve cells
//	bits 12-23  ok, for the same cells in the same order
//	bit 24      disqualified
//	bit 25      closed
//	bits 26-31  never set: reserved on the wire
//	bit 32      ready: local to the boot, never exported
//
// The cells are the operations create, read, claim, rewrite, finishing and
// recovery after a stop, each for a managed and then a Pool job: cell
// 2*operation + kind.
//
// The callers pass fixed values of their call site only. Nothing here takes a
// string, allocates, reads a clock, locks or waits: every update is one atomic
// operation on the word, or a compare-and-swap loop on it. A snapshot is one
// atomic load, masked to the 26 exported bits.
package shadowfacts

import "sync/atomic"

// Operation is the operation of a cell.
type Operation uint8

const (
	Create Operation = iota
	Read
	Claim
	Rewrite
	Finishing
	// Recovery is the recovery of a job after a stop.
	Recovery
	operations
)

// Kind is the kind of job of a cell.
type Kind uint8

const (
	Managed Kind = iota
	Pool
	kinds
)

// cells is the number of operation and kind cells, twelve.
const cells = uint(operations) * uint(kinds)

// The exported bits of a snapshot (Appendix B): Disqualified, Closed, and
// Exported, the mask of all 26. SeenBit and OKBit give the cell bits.
const (
	Disqualified uint32 = 1 << (2 * cells)
	Closed       uint32 = 1 << (2*cells + 1)
	Exported     uint32 = 1<<(2*cells+2) - 1
)

// ready is the local readiness of the boot. It lies outside the 32 bits a
// snapshot can carry.
const ready uint64 = 1 << 32

// cell returns the number of the cell of an operation and a kind, and false
// for a value outside the enums.
func cell(op Operation, kind Kind) (uint, bool) {
	if op >= operations || kind >= kinds {
		return 0, false
	}
	return uint(op)*uint(kinds) + uint(kind), true
}

// SeenBit returns the seen bit of a cell, or 0 for a value outside the enums.
func SeenBit(op Operation, kind Kind) uint32 {
	n, ok := cell(op, kind)
	if !ok {
		return 0
	}
	return 1 << n
}

// OKBit returns the ok bit of a cell, or 0 for a value outside the enums.
func OKBit(op Operation, kind Kind) uint32 {
	n, ok := cell(op, kind)
	if !ok {
		return 0
	}
	return 1 << (cells + n)
}

// Facts are the facts of one boot. The zero value has every fact at no and
// the boot not ready. A process keeps one and never copies it. Every method
// is safe for concurrent use.
type Facts struct {
	word atomic.Uint64
}

// Seen records that a check of the cell was entered, before its result is
// known.
func (f *Facts) Seen(op Operation, kind Kind) { seen(&f.word, op, kind) }

// OK records that a check of the cell agreed. The cell's ok bit and its seen
// bit are set in one atomic update, so no snapshot holds the ok bit without
// the seen bit.
func (f *Facts) OK(op Operation, kind Kind) { agreed(&f.word, op, kind) }

// Ready records that a create found an epoch usable for it, before its
// manifest is written. It is local to the boot: no snapshot carries it, and
// nothing clears it.
func (f *Facts) Ready() { setReady(&f.word) }

// Disqualify records an observation that disqualifies the boot whenever it
// happens.
func (f *Facts) Disqualify() { disqualify(&f.word) }

// DisqualifyIfReady records an observation that disqualifies the boot only
// when it is ordered after the boot's readiness (C1 and C2). It is ordered by
// a successful compare-and-swap on the word, made even when no bit is added.
func (f *Facts) DisqualifyIfReady() { disqualifyIfReady(&f.word) }

// SetClosed records that the boot's batch work has ended (closed): every
// request and worker has joined and no observation can follow. Only the
// process's orderly exit calls it, after the batch service's Stop has
// returned true; nothing clears it.
func (f *Facts) SetClosed() { setClosed(&f.word) }

// Snapshot returns the 26 exported facts as Appendix B numbers them, from one
// atomic load. Bits 26 to 31 are zero.
func (f *Facts) Snapshot() uint32 {
	return uint32(f.word.Load() & uint64(Exported)) // #nosec G115 -- masked to 26 bits.
}

// word is what the facts are updated through: in a process the atomic word
// of Facts, in tests a word that keeps every value it takes.
type word interface {
	Load() uint64
	Or(mask uint64) (old uint64)
	CompareAndSwap(old, new uint64) (swapped bool)
}

func seen[W word](w W, op Operation, kind Kind) {
	if bit := SeenBit(op, kind); bit != 0 {
		w.Or(uint64(bit))
	}
}

func agreed[W word](w W, op Operation, kind Kind) {
	if bits := SeenBit(op, kind) | OKBit(op, kind); bits != 0 {
		w.Or(uint64(bits))
	}
}

func setReady[W word](w W) { w.Or(ready) }

func disqualify[W word](w W) { w.Or(uint64(Disqualified)) }

func setClosed[W word](w W) { w.Or(uint64(Closed)) }

// disqualifyIfReady reads ready from the word it compares against and adds
// disqualified only if ready is there, keeping every other bit. A word that
// changed in between is read again. Readiness is never read on its own and
// acted on later.
func disqualifyIfReady[W word](w W) {
	for {
		old := w.Load()
		next := old
		if old&ready != 0 {
			next |= uint64(Disqualified)
		}
		if w.CompareAndSwap(old, next) {
			return
		}
	}
}
