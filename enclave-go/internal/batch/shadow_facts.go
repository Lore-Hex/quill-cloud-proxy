package batch

import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowfacts"

// ShadowFactsObserver returns the observer that keeps a boot's shadow facts
// (design, "What shadow reports", with C1 and C2): the service tells it every
// observation, on the goroutine that makes it and before its count moves
// (shadowRuntime.observe). It is handed to ConfigureHeldStorage as
// HeldRuntime.Shadow, and the service tells it anything only in shadow: with
// the switch off there is no shadow runtime and nothing is observed.
func ShadowFactsObserver(facts *shadowfacts.Facts) ShadowObserver {
	if facts == nil {
		return nil
	}
	return shadowFactsObserver{facts: facts}
}

type shadowFactsObserver struct {
	facts *shadowfacts.Facts
}

// ShadowFacts returns the facts the service keeps its shadow observations
// in: those of the observer from ShadowFactsObserver that ConfigureHeldStorage
// was handed. It returns nil when the service is not in shadow, so with the
// switch off it is always nil.
func (s *Service) ShadowFacts() *shadowfacts.Facts {
	if s.shadow == nil {
		return nil
	}
	if observer, ok := s.shadow.observer.(shadowFactsObserver); ok {
		return observer.facts
	}
	return nil
}

// ObserveShadow updates the facts for one observation. The operation and the
// kind only choose the cell; the outcome decides the fact:
//
//   - a check entered, a note made in place of a field, or a create begun
//     (the count created): seen;
//   - a check that agreed (side_ok): ok, with seen in the same update;
//   - a usable epoch found at a create, before its manifest is written:
//     ready, which is local and never exported;
//   - no usable epoch at a create (C1), and a note of not_usable, met or
//     written (C2): disqualified, only when ordered after ready;
//   - side_missing, side_failed, self_stopped and would_give_up:
//     disqualified;
//   - a failed manifest write at a create, a note of no_epoch or
//     no_manifest, and a field of an unknown schema: nothing beyond the seen
//     bit their check, or their create, has set.
//
// A value outside the enums is ignored, as the service's counts ignore it.
func (o shadowFactsObserver) ObserveShadow(observed ShadowObservation) {
	if observed.Operation >= shadowOperations || observed.Kind >= shadowKinds || observed.Outcome >= shadowOutcomes {
		return
	}
	op, inCell := shadowFactsOperation(observed.Operation)
	kind := shadowfacts.Managed
	if observed.Kind == ShadowPool {
		kind = shadowfacts.Pool
	}
	switch observed.Outcome {
	case ShadowEntered, ShadowCreated:
		if inCell {
			o.facts.Seen(op, kind)
		}
	case ShadowOK:
		if inCell {
			o.facts.OK(op, kind)
		}
	case ShadowReady:
		o.facts.Ready()
	case ShadowNoEpochAtCreate, ShadowNoneNotUsable:
		o.facts.DisqualifyIfReady()
	case ShadowMissing, ShadowFailed, ShadowSelfStopped, ShadowWouldGiveUp:
		o.facts.Disqualify()
	case ShadowNoManifestAtCreate, ShadowNoneNoEpoch, ShadowNoneNoManifest, ShadowUnknownSchema:
	}
}

// shadowFactsOperation is the operation of a fact cell, and false for the
// search for jobs, which has no cell.
func shadowFactsOperation(op ShadowOperation) (shadowfacts.Operation, bool) {
	switch op {
	case ShadowCreate:
		return shadowfacts.Create, true
	case ShadowRead:
		return shadowfacts.Read, true
	case ShadowClaim:
		return shadowfacts.Claim, true
	case ShadowRewrite:
		return shadowfacts.Rewrite, true
	case ShadowFinishing:
		return shadowfacts.Finishing, true
	case ShadowRecovery:
		return shadowfacts.Recovery, true
	default:
		return 0, false
	}
}
