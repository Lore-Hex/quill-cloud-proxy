package batch

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The terms of a sealed Pool order of the first version
// (docs/design/sealed-pool-orders.md, "What is taken"), as its manifest says
// them. They are spelled here a second time, beside the Pool's own constants,
// because the held files refer to nothing of the Pool's.
const (
	sealedPoolOnDeadline = "cancel"
	sealedPoolMinPrivacy = "confidential"

	sealedPoolMinLifetimeSeconds = 60
	// sealedPoolMaxLifetimeSeconds is three days. A job ends at the latest 25
	// hours after its order's life, and its first answer can be almost as old
	// as the job: with 25 days for reading, every object of the job is still
	// inside the bucket's 30 days.
	sealedPoolMaxLifetimeSeconds = 3 * 24 * 60 * 60
)

// sealedPoolTerms reports whether terms are those of a sealed Pool order of
// the first version: confidential, ended at its deadline, not instant, and
// with a life between a minute and three days.
func sealedPoolTerms(terms *format3.PoolTerms) bool {
	return terms != nil && !terms.Instant &&
		terms.OnDeadline == sealedPoolOnDeadline &&
		terms.MinPrivacy == sealedPoolMinPrivacy &&
		terms.LifetimeSeconds >= sealedPoolMinLifetimeSeconds &&
		terms.LifetimeSeconds <= sealedPoolMaxLifetimeSeconds
}

// sealedJobManifest reports whether a manifest is that of a sealed job of a
// kind that this image serves: a managed one without Pool terms, or a Pool
// job with terms of the first version. Each has its seal.
func sealedJobManifest(m sealedfmt.Manifest) bool {
	if !m.Sealed || m.Seal == nil {
		return false
	}
	switch m.Kind {
	case format3.KindManaged:
		return m.Pool == nil
	case format3.KindPool:
		return sealedPoolTerms(m.Pool)
	default:
		return false
	}
}
