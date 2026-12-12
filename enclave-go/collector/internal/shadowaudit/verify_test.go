package shadowaudit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
)

type resolver struct {
	public *rsa.PublicKey
	cancel context.CancelFunc
}

func (r resolver) Key(_ context.Context, kid string) (*rsa.PublicKey, error) {
	if r.cancel != nil {
		r.cancel()
	}
	if kid != "unit" {
		return nil, errors.New("unexpected issuer")
	}
	return r.public, nil
}

func TestFirstReceipt(t *testing.T) {
	id, err := custody.NewIdentity(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub := resolver{public: &priv.PublicKey}
	now := time.Unix(1800000000, 0).UTC()
	vm := Interval{"42", "us-west1-a", "sha256:" + strings.Repeat("a", 64), now.Add(-2 * time.Hour), time.Time{}}
	policy := cstoken.ProductionPolicy()
	segment := func(v any) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	sign := func(why string, minute int64, facts uint32) Object {
		nonce := id.Binding()
		gce := map[string]string{"instance_id": vm.Instance, "zone": vm.Zone, "project_number": policy.ProjectNumber}
		c := map[string]any{
			"iss": policy.Issuer, "aud": custody.AudiencePeer, "iat": now.Unix() - 60,
			"exp": now.Unix() + 3600, "eat_nonce": hex.EncodeToString(nonce[:]),
			"dbgstat": "disabled-since-boot", "swname": "CONFIDENTIAL_SPACE", "hwmodel": "GCP_INTEL_TDX",
			"google_service_accounts": []string{policy.ServiceAccount},
			"submods": map[string]any{
				"container":          map[string]string{"image_digest": vm.Digest},
				"confidential_space": map[string]any{"support_attributes": []string{"STABLE"}},
				"gce":                gce,
			},
		}
		switch why {
		case "activation":
			c["nbf"] = now.Unix() + 60
		case "longer":
			c["exp"] = now.Unix() + 3*3600
		case "extended":
			c["iat"] = now.Unix() - 600
			c["exp"] = now.Unix() + 3*3600
		case "blank-zone":
			delete(gce, "zone")
		case "number":
			gce["instance_id"] = "18446744073709551616"
		case "noncanonical":
			gce["instance_id"] = "042"
		case "nonce":
			c["eat_nonce"] = strings.Repeat("0", 64)
		case "zone":
			delete(gce, "zone")
		case "audience":
			c["aud"] = "other"
		case "issuer":
			c["iss"] = "other"
		case "expiry":
			c["exp"] = now.Unix()
		case "project":
			gce["project_number"] = "999"
		case "principal":
			c["google_service_accounts"] = []string{"other"}
		case "hardware":
			c["hwmodel"] = "GCP_SHIELDED_VM"
		}
		input := segment(map[string]string{"kid": "unit", "alg": "RS256", "typ": "JWT"}) + "." + segment(c)
		h := sha256.Sum256([]byte(input))
		sig, e := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
		if e != nil {
			t.Fatal(e)
		}
		if why == "signature" {
			sig[0] ^= 1
		}
		raw, e := custody.BuildShadowSnapshot(id, []byte(input+"."+base64.RawURLEncoding.EncodeToString(sig)), minute, facts)
		if e != nil {
			t.Fatal(e)
		}
		name, e := custody.ShadowSnapshotName(id.BootID(), minute, facts)
		if e != nil {
			t.Fatal(e)
		}
		return Object{name, 1, now, raw}
	}
	minute := now.Unix() / 60
	obj := sign("", minute, 1)
	signed, err := custody.VerifyShadowSnapshot(obj.Raw)
	if err != nil {
		t.Fatal(err)
	}
	checked, err := Verify(t.Context(), obj, vm, pub)
	if err != nil || checked.Boot != id.BootID() || checked.Binding != id.Binding() || checked.BodyHash != sha256.Sum256(obj.Raw) ||
		checked.TokenHash != sha256.Sum256(signed.Card.Token) || checked.Project != policy.ProjectNumber ||
		checked.Instance != vm.Instance || checked.Zone != vm.Zone || checked.Digest != vm.Digest ||
		checked.Minute != minute || checked.Facts != 1 || !checked.FreshOpen || checked.IssuerID != "unit" ||
		!bytes.Equal(checked.IssuerDER, x509.MarshalPKCS1PublicKey(pub.public)) || checked.Issued.Unix() != now.Unix()-60 ||
		checked.Expires.Unix() != now.Unix()+3600 {
		t.Fatal("incomplete first receipt", err)
	}
	replay, err := Replay(t.Context(), obj, vm, checked.IssuerID, checked.IssuerDER)
	if err != nil || !reflect.DeepEqual(replay, checked) {
		t.Fatal("replay mismatch")
	}
	if fmt.Sprintf("%v %+v %#v", obj, vm, checked) != "[shadow object] [shadow interval] [shadow evidence]" {
		t.Fatal("unrestricted representation")
	}
	t.Run("framed receipt", func(t *testing.T) { checkFrames(t, obj, vm, pub, checked) })
	t.Run("receipt interval", func(t *testing.T) {
		check := func(name string, o Object, window time.Duration, span Interval, want error) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				got, e := VerifyReceipt(t.Context(), o, window, span, pub)
				if e != want || !reflect.DeepEqual(got, Sample{}) {
					t.Fatalf("%s returned evidence or the wrong refusal", name)
				}
			})
		}
		check("negative margin", obj, -1, vm, ErrObject)
		check("size bound", Object{obj.Name, 1, now, make([]byte, 96<<10+1)}, 0, vm, ErrObject)
		check("receipt too early", obj, time.Duration(now.UnixNano())+1, vm, ErrObject)
		edge := obj
		edge.Received = time.Unix(0, 1<<63-1)
		check("receipt too late", edge, 1, vm, ErrObject)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if got, e := VerifyReceipt(ctx, obj, 0, vm, pub); e != ErrObject || !reflect.DeepEqual(got, Sample{}) {
			t.Fatal("cancelled receipt returned evidence")
		}
		session := vm
		session.Start = now
		check("VM start uncertain", obj, time.Nanosecond, session, ErrInterval)
		check("future issue at lower edge", obj, 120*time.Second+1, vm, ErrAttestation)
		check("not active at lower edge", sign("activation", minute, 1), 1, vm, ErrAttestation)
		late := obj
		late.Received = now.Add(time.Hour - 1)
		check("expiry at upper edge", late, 1, vm, ErrAttestation)
		aged := sign("longer", minute, 1)
		aged.Received = now.Add(119 * time.Minute)
		check("too old at upper edge", aged, 1, vm, ErrAttestation)

		o := obj
		o.Raw = bytes.Clone(obj.Raw)
		calls := 0
		mutable := resolver{pub.public, func() {
			calls++
			clear(o.Raw)
		}}
		both, e := VerifyReceipt(t.Context(), o, 120*time.Second, vm, mutable)
		if e != nil || calls != 1 || !reflect.DeepEqual(both, checked) {
			t.Fatal("receipt changed across its valid interval", e)
		}
		again, e := ReplayReceipt(t.Context(), obj, 120*time.Second, vm, both.IssuerID, both.IssuerDER)
		if e != nil || !reflect.DeepEqual(again, both) {
			t.Fatal("interval replay changed")
		}
		if _, e := ReplayReceipt(t.Context(), late, 1, vm, both.IssuerID, both.IssuerDER); e != ErrAttestation {
			t.Fatal("replay ignored receipt uncertainty")
		}
		for _, receipt := range []time.Time{now.Add(-5 * time.Minute), now.Add(66 * time.Minute)} {
			o := sign("extended", minute, 1)
			o.Received = receipt
			at, e := VerifyReceipt(t.Context(), o, 0, vm, pub)
			if e != nil || !at.FreshOpen {
				t.Fatal("exact boundary must be fresh", e)
			}
			if receipt.Before(now) {
				check("sample ahead of possible receipt", o, 1, vm, ErrInterval)
				continue
			}
			around, e := VerifyReceipt(t.Context(), o, 1, vm, pub)
			if e != nil || around.FreshOpen {
				t.Fatal("oldest possible sample is stale", e)
			}
		}
	})
	t.Run("reuse", func(t *testing.T) {
		o := obj
		o.Raw = bytes.Clone(obj.Raw)
		r := resolver{pub.public, func() { clear(o.Raw) }}
		got, e := Verify(t.Context(), o, vm, r)
		if e != nil || !reflect.DeepEqual(got, checked) {
			t.Fatal("verification depended on reused input")
		}
	})
	refused := func(t *testing.T, o Object, v Interval, k cstoken.KeySource, want error) {
		t.Helper()
		got, e := Verify(t.Context(), o, v, k)
		if e != want || got.Boot != (custody.BootID{}) || len(got.IssuerDER) > 0 {
			t.Fatal("unexpected verification result", e)
		}
	}
	for _, why := range []string{"nonce", "signature", "audience", "issuer", "expiry", "hardware", "project", "principal", "zone"} {
		t.Run(why, func(t *testing.T) {
			want := ErrAttestation
			if why == "zone" {
				want = ErrInterval
			}
			refused(t, sign(why, minute, 1), vm, pub, want)
		})
	}
	for _, why := range []string{"generation", "receipt", "no-start", "cap", "path", "bytes", "owner", "image", "blank-zone", "number", "noncanonical", "other-zone", "start", "end", "reversed", "discovery", "future"} {
		t.Run(why, func(t *testing.T) {
			v, o := vm, obj
			want := ErrInterval
			switch why {
			case "no-start":
				v.Start = time.Time{}
			case "cap":
				o.Raw = make([]byte, (96<<10)+1)
				want = ErrObject
			case "blank-zone":
				v.Zone = ""
				o = sign(why, minute, 1)
			case "noncanonical":
				v.Instance = "042"
				o = sign(why, minute, 1)
			case "number":
				v.Instance = "18446744073709551616"
				o = sign(why, minute, 1)
			case "generation":
				o.Generation = 0
				want = ErrObject
			case "receipt":
				o.Received = time.Time{}
				want = ErrObject
			case "path":
				o.Name += "x"
				want = ErrSnapshot
			case "bytes":
				o.Raw = bytes.Replace(o.Raw, []byte("00000001"), []byte("00000003"), 1)
				want = ErrSnapshot
			case "owner":
				v.Instance = "43"
			case "image":
				v.Digest = "sha256:" + strings.Repeat("b", 64)
			case "other-zone":
				v.Zone = "us-west1-b"
			case "start":
				v.Start = now.Add(-10 * time.Minute)
				o = sign("", minute-60, 1)
			case "end":
				v.End = now.Add(-5*time.Minute - time.Nanosecond)
			case "reversed":
				v.Start = now.Add(-time.Minute)
				v.End = now.Add(-2 * time.Minute)
			case "discovery":
				v.Start = now.Add(time.Nanosecond)
			case "future":
				o = sign("", minute+6, 1<<25)
			}
			refused(t, o, v, pub, want)
		})
	}
	t.Run("closed", func(t *testing.T) {
		old, e := Verify(t.Context(), sign("", minute-120, 1), vm, pub)
		end, x := Verify(t.Context(), sign("", minute, 1<<25), vm, pub)
		if e != nil || x != nil || old.FreshOpen || end.FreshOpen {
			t.Fatal("historical or closed sample used as fresh")
		}
	})
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if _, e := Verify(ctx, obj, vm, resolver{pub.public, cancel}); e != ErrAttestation {
			t.Fatal("late authority")
		}
		if _, e := Verify(ctx, obj, vm, pub); e != ErrObject {
			t.Fatal("cancelled read")
		}
	})
	t.Run("first-at-expiry", func(t *testing.T) {
		late := obj
		late.Received = checked.Expires
		refused(t, late, vm, pub, ErrAttestation)
	})
	t.Run("wrong-issuer", func(t *testing.T) {
		refused(t, obj, vm, archiveSource{"another", checked.IssuerDER}, ErrAttestation)
	})
	t.Run("no-source", func(t *testing.T) {
		refused(t, obj, vm, nil, ErrAttestation)
	})
	t.Run("unresolved", func(t *testing.T) {
		refused(t, obj, vm, resolver{}, ErrAttestation)
	})
}
