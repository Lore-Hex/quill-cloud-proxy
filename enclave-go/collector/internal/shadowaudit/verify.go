// Package shadowaudit checks one restricted shadow object at its original
// receipt time. A checked sample alone says nothing about fleet completeness.
package shadowaudit

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"regexp"
	"strconv"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
)

// Interval comes from the independently verified lifecycle ledger. Bounds
// include the provider's clock uncertainty. An open span has a zero End.
type Interval struct {
	Instance, Zone, Digest string
	Start, End             time.Time
}

// Object is the first receipt of one immutable generation. For replay,
// authenticate this record and the source of issuer keys before calling Verify.
type Object struct {
	Name       string
	Generation int64
	Received   time.Time
	Raw        []byte
}

// Sample belongs only in the restricted index. Retain the original Object
// separately, including refused objects. Never print either record.
type Sample struct {
	BodyHash, TokenHash             [32]byte
	Project, Instance, Zone, Digest string
	Binding                         [32]byte
	Boot                            custody.BootID
	Minute                          int64
	Facts                           uint32
	FreshOpen                       bool
	IssuerID                        string
	IssuerDER                       []byte
	Issued, Expires                 time.Time
}

// Records may contain restricted infrastructure data.
func (Object) String() string     { return "[shadow object]" }
func (Object) GoString() string   { return "[shadow object]" }
func (Sample) String() string     { return "[shadow evidence]" }
func (Sample) GoString() string   { return "[shadow evidence]" }
func (Interval) String() string   { return "[shadow interval]" }
func (Interval) GoString() string { return "[shadow interval]" }

type capture struct {
	source cstoken.KeySource
	id     string
	der    []byte
}

var (
	ErrObject      = errors.New("shadow_object")
	ErrSnapshot    = errors.New("shadow_snapshot")
	ErrAttestation = errors.New("shadow_attestation")
	ErrInterval    = errors.New("shadow_interval")
	decimal        = regexp.MustCompile("^[1-9][0-9]{0,19}$")
	zone           = regexp.MustCompile("^[a-z]+-[a-z]+[0-9]+-[a-z]$")
)

func (c *capture) Key(ctx context.Context, id string) (*rsa.PublicKey, error) {
	public, err := c.source.Key(ctx, id)
	if err != nil || public == nil || public.N == nil {
		return nil, ErrAttestation
	}
	c.id = id
	c.der = x509.MarshalPKCS1PublicKey(public)
	return x509.ParsePKCS1PublicKey(c.der)
}

// Verify checks both signatures, the signed card's binding and the object
// name. The source is the trusted issuer resolver at collection or the
// corresponding material from the verified archive during offline replay.
// Match the entire boot history and the run digest separately.
func Verify(ctx context.Context, obj Object, vm Interval, source cstoken.KeySource) (Sample, error) {
	if obj.Generation <= 0 || obj.Received.IsZero() || len(obj.Raw) > 96<<10 || ctx.Err() != nil {
		return Sample{}, ErrObject
	}
	// Save the authenticated bytes before any call into the resolver.
	raw := bytes.Clone(obj.Raw)
	signed, err := custody.VerifyShadowSnapshot(raw)
	if err != nil || custody.CheckShadowSnapshotName(obj.Name, signed) != nil {
		return Sample{}, ErrSnapshot
	}
	if source == nil {
		return Sample{}, ErrAttestation
	}
	resolver := &capture{source: source}
	verifier := cstoken.Verifier{Keys: resolver, Policy: cstoken.ProductionPolicy(),
		Now: func() time.Time { return obj.Received }}
	claims, err := verifier.Verify(ctx, signed.Card.Token, custody.AudiencePeer)
	if err != nil || claims.Nonce != signed.Binding || ctx.Err() != nil {
		return Sample{}, ErrAttestation
	}
	earliest, latest, valid := custody.ShadowSampleBounds(signed.SampleMinute)
	_, numeric := strconv.ParseUint(vm.Instance, 10, 64)
	if !valid || numeric != nil || !decimal.MatchString(vm.Instance) || !zone.MatchString(vm.Zone) ||
		claims.InstanceID != vm.Instance || claims.Zone != vm.Zone || claims.ImageDigest != vm.Digest ||
		vm.Start.IsZero() || obj.Received.Before(vm.Start) ||
		time.Unix(latest, 0).Before(vm.Start) || time.Unix(earliest, 0).After(obj.Received) ||
		(!vm.End.IsZero() && (vm.End.Before(vm.Start) || time.Unix(earliest, 0).After(vm.End))) {
		return Sample{}, ErrInterval
	}
	return Sample{
		BodyHash: sha256.Sum256(raw), TokenHash: sha256.Sum256(signed.Card.Token),
		Project: claims.ProjectNumber, Instance: claims.InstanceID, Zone: claims.Zone, Digest: claims.ImageDigest,
		Binding: signed.Binding, Boot: signed.Card.BootID,
		Minute: signed.SampleMinute, Facts: signed.Facts,
		FreshOpen: signed.Facts&(1<<25) == 0 && custody.ShadowSnapshotFresh(signed.SampleMinute, obj.Received),
		IssuerID:  resolver.id, IssuerDER: resolver.der, Issued: claims.IssuedAt, Expires: claims.ExpiresAt,
	}, nil
}

// archiveSource is for replay only. The caller authenticates the original
// issuer resolution, receipt and policy through the archive before replay.
type archiveSource struct {
	id  string
	der []byte
}

func (a archiveSource) Key(_ context.Context, id string) (*rsa.PublicKey, error) {
	if id != a.id || len(a.der) > 2048 {
		return nil, ErrAttestation
	}
	return x509.ParsePKCS1PublicKey(a.der)
}

// Replay verifies one snapshot at its authenticated first receipt using
// the saved issuer resolution. It does not establish trust in the archive.
func Replay(ctx context.Context, obj Object, vm Interval, issuerID string, issuerDER []byte) (Sample, error) {
	return Verify(ctx, obj, vm, archiveSource{issuerID, issuerDER})
}

// VerifyReceipt checks the entire clock interval at first receipt. Replay uses
// the same function with an authenticated archiveSource. The clock bound comes
// from a separate trusted measurement. Time and VM membership comparisons in
// Verify are intervals, so testing both edges covers every possible instant.
// Resolve the issuer once and keep the exact same bytes for the second edge.
func VerifyReceipt(ctx context.Context, obj Object, uncertainty time.Duration, vm Interval, source cstoken.KeySource) (Sample, error) {
	if uncertainty < 0 || len(obj.Raw) > 96<<10 || ctx.Err() != nil {
		return Sample{}, ErrObject
	}
	earliest, latest := obj.Received.Add(-uncertainty), obj.Received.Add(uncertainty)
	if earliest.Before(time.Unix(0, 0)) || latest.After(time.Unix(0, 1<<63-1)) {
		return Sample{}, ErrObject
	}
	obj.Raw = bytes.Clone(obj.Raw)
	obj.Received = earliest
	first, err := Verify(ctx, obj, vm, source)
	if err != nil {
		return Sample{}, err
	}
	obj.Received = latest
	last, err := Replay(ctx, obj, vm, first.IssuerID, first.IssuerDER)
	if err != nil {
		return Sample{}, err
	}
	first.FreshOpen = first.FreshOpen && last.FreshOpen
	return first, nil
}

// ReplayReceipt requires the verified original index, issuer material, clock
// bound and first receipt. It never evaluates a later copy at a new timestamp.
func ReplayReceipt(ctx context.Context, obj Object, uncertainty time.Duration, vm Interval, issuerID string, issuerDER []byte) (Sample, error) {
	return VerifyReceipt(ctx, obj, uncertainty, vm, archiveSource{issuerID, issuerDER})
}
