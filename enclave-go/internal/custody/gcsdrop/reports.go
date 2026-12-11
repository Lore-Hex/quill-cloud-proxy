package gcsdrop

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// ReportBucket is the reporting bucket of shadow fact snapshots, a compiled
// constant (docs/design/sealed-batches.md, "What shadow reports"). It is
// separate from the batch bucket and the collector's archive; the workload
// may only create objects in it.
const ReportBucket = "quill-cloud-proxy-shadow-facts-v1"

const (
	// reportPrefix begins the name of every snapshot in the reporting bucket.
	reportPrefix = "trustedrouter-custody/v1/shadow/"

	// maxReportBytes bounds a snapshot, as its reader does (Appendix B).
	maxReportBytes = 96 << 10

	// maxReportMinute is the largest sample minute, 2^53.
	maxReportMinute int64 = 1 << 53
)

// Reports creates one boot's shadow fact snapshots in the reporting bucket.
// Its one operation is Create, with ifGenerationMatch=0, and it creates only
// that boot's own names, in Appendix B's form: the periodic
// <prefix>/<boot id>/hour/<minute>.json and the closed
// <prefix>/<boot id>/closed.json. It has no list, read, replacement or
// delete; Prepare only fetches a credential. It keeps the drop store's fixed
// API host, its refusal of redirects, its one attempt per call and its
// 15-second limit per request, with a client and a token gate of its own.
type Reports struct {
	store  *Store
	prefix string
}

// NewReports returns the reporting client of one boot. tokens must be its
// own, shared with no other client.
func NewReports(boot custody.BootID, tokens TokenSource) (*Reports, error) {
	return newReports(boot, tokens, nil)
}

func newReports(boot custody.BootID, tokens TokenSource, httpc *http.Client) (*Reports, error) {
	store, err := New(ReportBucket, tokens, httpc)
	if err != nil {
		return nil, err
	}
	return &Reports{store: store, prefix: reportPrefix + boot.String() + "/"}, nil
}

// Create creates a new object under one of this boot's snapshot names,
// conditional on the name being unused. A name that is not one of them, and
// data over a snapshot's limit, are refused before any request. HTTP 412
// returns manager.ErrExists. Create never retries.
func (r *Reports) Create(ctx context.Context, name string, data []byte) (int64, error) {
	if !r.ownName(name) {
		return 0, errors.New("gcsdrop: report: not a snapshot name of this boot")
	}
	if len(data) == 0 || len(data) > maxReportBytes {
		return 0, errors.New("gcsdrop: report: snapshot size out of range")
	}
	return r.store.Create(ctx, name, data)
}

// Prepare fetches a credential for the next Create through the client's own
// token gate, so that a write that follows does not wait for the fetch: the
// token source keeps it. It sends nothing to the bucket, and its error, like
// every error of the client, carries no text of the token source.
func (r *Reports) Prepare(ctx context.Context) error {
	if _, err := r.store.acquireToken(ctx); err != nil {
		return contextOrFixedError(ctx, "report", err, "credential unavailable")
	}
	return nil
}

// ownName reports whether name is one of this boot's snapshot names: the
// closed one, or a periodic one whose minute is in canonical decimal, from 0
// to 2^53, and a multiple of 60.
func (r *Reports) ownName(name string) bool {
	rest, ok := strings.CutPrefix(name, r.prefix)
	if !ok {
		return false
	}
	if rest == "closed.json" {
		return true
	}
	digits, ok := strings.CutPrefix(rest, "hour/")
	if !ok {
		return false
	}
	digits, ok = strings.CutSuffix(digits, ".json")
	if !ok || digits == "" || len(digits) > 16 || (len(digits) > 1 && digits[0] == '0') {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	minute, err := strconv.ParseInt(digits, 10, 64)
	return err == nil && minute <= maxReportMinute && minute%60 == 0
}
