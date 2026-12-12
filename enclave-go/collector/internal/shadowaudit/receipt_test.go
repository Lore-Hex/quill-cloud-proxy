package shadowaudit

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

func checkFrames(t *testing.T, obj Object, vm Interval, pub resolver, checked Sample) {
	t.Helper()
	clock := sha256.Sum256([]byte("clock"))
	header := fmt.Sprintf("receipt1\n%d\n%d\n1\n%d\n-\n%s\n%s\n%s\n%s\n",
		obj.Generation, obj.Received.UnixNano(), vm.Start.UnixNano(), vm.Instance, vm.Zone, vm.Digest, obj.Name)
	frame := append(append([]byte(header), clock[:]...), obj.Raw...)
	hash := sha256.Sum256(frame)
	expected := bytes.Join([][]byte{[]byte(fmt.Sprintf("verified1\n%s\n4\n%d\n", checked.Project, len(checked.IssuerDER))), hash[:], checked.Binding[:],
		checked.TokenHash[:], checked.Boot[:], []byte("unit"), checked.IssuerDER}, nil)
	seal := func(data []byte) []byte {
		h := sha256.Sum256(data)
		return append(bytes.Clone(data), h[:]...)
	}
	expected = seal(expected)
	got, err := VerifyFrame(t.Context(), frame, pub)
	if err != nil || !bytes.Equal(expected, got) {
		t.Fatal("wrong first verification")
	}
	if replay, err := ReplayFrame(t.Context(), frame, expected); err != nil || !bytes.Equal(expected, replay) {
		t.Fatal("wrong replay")
	}
	change := func(match, value string) []byte { return bytes.Replace(frame, []byte(match), []byte(value), 1) }
	closing := change("\n-\n", fmt.Sprintf("\n%d\n", obj.Received.UnixNano()))
	if reply, err := VerifyFrame(t.Context(), closing, pub); err != nil || bytes.Equal(reply, expected) {
		t.Fatal("closed interval")
	}
	if got, err := VerifyFrame(t.Context(), frame, nil); err != ErrAttestation || got != nil {
		t.Fatal("missing issuer")
	}
	cases := map[string][]byte{
		"short": frame[:3], "empty": frame[:len(header)+32], "version": change("receipt1", "receipt2"),
		"generation": change("\n1\n", "\n01\n"), "negative": change("\n1\n", "\n-1\n"),
		"time": change("\n1800000000000000000\n", "\n-1\n"), "uncertainty": change("000\n1\n", "000\n+1\n"),
		"start": change(fmt.Sprint(vm.Start.UnixNano()), "01"), "end": change("\n-\n", "\n-01\n"),
		"bound": append(bytes.Clone(frame), make([]byte, MaxFrame+1-len(frame))...),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, ok := readFrame(data); ok {
				t.Fatal("parsed malformed frame")
			}
			if got, err := VerifyFrame(t.Context(), data, pub); err != ErrObject || got != nil {
				t.Fatal("accepted malformed frame")
			}
		})
	}
	for name, data := range map[string][]byte{
		"uncertain": change("000\n1\n", fmt.Sprintf("000\n%d\n", int64(121*time.Second))),
		"interval":  change("\n-\n", fmt.Sprintf("\n%d\n", obj.Received.Add(-10*time.Minute).UnixNano())), "different": change(vm.Instance+"\n"+vm.Zone, "43\n"+vm.Zone),
		"path": change(obj.Name, "other"), "extra": append(bytes.Clone(frame), 'x'),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := VerifyFrame(t.Context(), data, pub); err == nil || got != nil {
				t.Fatal("unverified object")
			}
		})
	}
	refuse := func(name string, data, archive []byte, want error) {
		t.Run(name, func(t *testing.T) {
			if got, err := ReplayFrame(t.Context(), data, archive); err != want || got != nil {
				t.Fatal("bad replay", err)
			}
		})
	}
	refuse("wrong generation", change("\n1\n", "\n2\n"), got, ErrAttestation)
	refuse("wrong clock", change(string(clock[:]), string(make([]byte, 32))), got, ErrAttestation)
	refuse("wrong interval", closing, got, ErrAttestation)
	refuse("invalid request", frame[:4], got, ErrObject)
	// Keep the envelope well formed so only the overall cap rejects
	// it before issuer resolution.
	over := bytes.Replace(got[:len(got)-sha256.Size], []byte("\n4\n"), []byte("\n70000\n"), 1)
	over = bytes.Replace(over, []byte("unit"), bytes.Repeat([]byte{'a'}, 70000), 1)
	refuse("oversize", frame, seal(over), ErrObject)
	refuse("empty result", frame, nil, ErrObject)
	content := got[:len(got)-sha256.Size]
	prefix := len(content) - len(checked.IssuerDER) - 4
	refuse("short result", frame, got[:prefix], ErrObject)
	refuse("no public data", frame, seal(content[:prefix+4]), ErrObject)
	refuse("changed byte", frame, bytes.Replace(got, []byte("unit"), []byte("fake"), 1), ErrObject)
	refuse("truncated", frame, got[:len(got)-1], ErrObject)
	refuse("extra byte", frame, append(bytes.Clone(got), 1), ErrObject)
	refuse("DER length", frame, seal(content[:len(content)-1]), ErrObject)
	derLine := fmt.Sprintf("\n%d\n", len(checked.IssuerDER))
	refuse("DER spelling", frame, seal(bytes.Replace(content, []byte(derLine), []byte("\n0"+derLine[1:]), 1)), ErrObject)
	refuse("changed issuer", frame, seal(bytes.Replace(content, []byte("unit"), []byte("fake"), 1)), ErrAttestation)
	refuse("changed policy", frame, seal(bytes.Replace(content, []byte("verified1"), []byte("verified2"), 1)), ErrAttestation)
	refuse("changed binding", frame, seal(bytes.Replace(content, checked.Binding[:], make([]byte, 32), 1)), ErrAttestation)
	for _, value := range []string{"0", "04", "9223372036854775807"} {
		refuse("issuer length "+value, frame, seal(bytes.Replace(content, []byte("\n4\n"), []byte("\n"+value+"\n"), 1)), ErrObject)
	}
	late := change("000\n1\n", fmt.Sprintf("000\n%d\n", int64(121*time.Second)))
	lateHash := sha256.Sum256(late)
	refuse("recheck lower edge", late, seal(bytes.Replace(content, hash[:], lateHash[:], 1)), ErrAttestation)
}
