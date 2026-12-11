package batch

import (
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The full names that the formats of sealed batches give a job's objects
// stand where this package stores a job's objects: a managed job's answers
// under its artifact prefix, a Pool job's under the Pool artifact prefix, and
// the stored receipt, the final summary and the deletion marker beside the
// active records, the finished records and the lost markers. Nothing in this
// package uses sealedfmt yet; this test keeps the two layouts the same.
func TestSealedFormatNamesStandWhereThisPackageStores(t *testing.T) {
	if sealedfmt.ManagedArtifactPrefix != artifactPrefix {
		t.Errorf("sealedfmt stores a managed job's answers under %q, this package its artifacts under %q",
			sealedfmt.ManagedArtifactPrefix, artifactPrefix)
	}
	if sealedfmt.PoolArtifactPrefix != auctionArtifactPrefix {
		t.Errorf("sealedfmt stores a Pool job's answers under %q, this package its artifacts under %q",
			sealedfmt.PoolArtifactPrefix, auctionArtifactPrefix)
	}
	for _, beside := range []string{activePrefix, terminalPrefix, lostPrefix} {
		if dir, _ := strings.CutSuffix(beside, "/"); dir[:strings.LastIndex(dir, "/")+1] != sealedfmt.ObjectRoot {
			t.Errorf("%q is not beside sealedfmt's objects under %q", beside, sealedfmt.ObjectRoot)
		}
	}
	for name, prefix := range map[string]string{
		"stored receipt":  sealedfmt.StoredReceiptPrefix,
		"final summary":   sealedfmt.SummaryPrefix,
		"deletion marker": sealedfmt.DeletionMarkerPrefix,
	} {
		rest, ok := strings.CutPrefix(prefix, sealedfmt.ObjectRoot)
		if !ok || strings.Count(rest, "/") != 1 || !strings.HasSuffix(rest, "/") {
			t.Errorf("the %s is under %q, not one directory under %q", name, prefix, sealedfmt.ObjectRoot)
		}
	}
}
