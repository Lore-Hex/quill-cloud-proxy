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

// heldRunStateName is the name that a Pool job's item state for index is
// sealed under, which names the run whose answer it stands in: the same
// layout that auctionItemStateName builds.
func heldRunStateName(batchID string, index int, run string) (string, error) {
	if index < 0 || index >= sealedfmt.MaxRequests || !sealedfmt.ValidRun(run) {
		return "", format3.ErrValue
	}
	return fmt.Sprintf("%s%s/states/%08d.%s.enc", auctionArtifactPrefix, batchID, index, run), nil
}

// heldStateName is the name of an item state of either kind of job. run is
// empty exactly for a managed job.
func heldStateName(job *heldJob, index int, run string) (string, error) {
	if (job.manifest.Kind == format3.KindPool) != (run != "") {
		return "", format3.ErrValue
	}
	if run == "" {
		return heldItemStateName(job.batchID, index)
	}
	return heldRunStateName(job.batchID, index, run)
}

// sealItemState seals an item state's plaintext for one index of a managed
// format 3 job, as seal does, under that index's name (heldItemStateName),
// and returns it as an artifact, for a stored answer's state member.
func (p *heldProtector) sealItemState(job *heldJob, index int, plaintext []byte) (format3.Artifact, error) {
	return p.sealRunState(job, index, "", plaintext)
}

// sealRunState is sealItemState for the answer of a run, whose name is empty
// for a managed job.
func (p *heldProtector) sealRunState(job *heldJob, index int, run string, plaintext []byte) (format3.Artifact, error) {
	if job == nil {
		return format3.Artifact{}, errHeldArtifact
	}
	name, err := heldStateName(job, index, run)
	if err != nil {
		return format3.Artifact{}, err
	}
	stored, err := p.seal(job, name, plaintext)
	if err != nil {
		return format3.Artifact{}, err
	}
	return format3.ParseArtifact(stored)
}

// openItemState opens, as open does, the item state of one index of a managed
// job that a stored answer's state member holds.
func (p *heldProtector) openItemState(job *heldJob, index int, artifact format3.Artifact) ([]byte, error) {
	return p.openRunState(job, index, "", artifact)
}

// openRunState is openItemState for the answer of a run, whose name is empty
// for a managed job. A state opens only under its own run's name.
func (p *heldProtector) openRunState(job *heldJob, index int, run string, artifact format3.Artifact) ([]byte, error) {
	if job == nil {
		return nil, errHeldArtifact
	}
	name, err := heldStateName(job, index, run)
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
