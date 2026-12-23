package batch

import (
	"context"
	"fmt"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// heldItemStateName is the name that a managed job's item state for index is
// sealed under, whether it stands in a stored answer or, for a job that is not
// sealed, in an object of that name: the same layout that itemStateName builds.
func heldItemStateName(batchID string, index int) (string, error) {
	if index < 0 || index >= sealedfmt.MaxRequests {
		return "", format3.ErrValue
	}
	return fmt.Sprintf("%s%s/states/%08d.enc", artifactPrefix, batchID, index), nil
}

// sealItemState seals an item state's plaintext for one index of a format 3
// job, as seal does, under that index's name (heldItemStateName), and returns
// it as an artifact, for a stored answer's state member.
func (p *heldProtector) sealItemState(job *heldJob, index int, plaintext []byte) (format3.Artifact, error) {
	if job == nil {
		return format3.Artifact{}, errHeldArtifact
	}
	name, err := heldItemStateName(job.batchID, index)
	if err != nil {
		return format3.Artifact{}, err
	}
	stored, err := p.seal(job, name, plaintext)
	if err != nil {
		return format3.Artifact{}, err
	}
	return format3.ParseArtifact(stored)
}

// openItemState opens, as open does, the item state of one index of job that
// a stored answer's state member holds.
func (p *heldProtector) openItemState(job *heldJob, index int, artifact format3.Artifact) ([]byte, error) {
	if job == nil {
		return nil, errHeldArtifact
	}
	name, err := heldItemStateName(job.batchID, index)
	if err != nil {
		return nil, errHeldArtifact
	}
	stored, err := artifact.Encode()
	if err != nil {
		return nil, errHeldArtifact
	}
	// A standing answer already read still counts after the worker stops
	// sending. Opening its state uses just the verified job's epoch and
	// checks that epoch's permission at each key act.
	return p.open(heldFor(context.Background(), job.epoch), job, name, stored)
}
