package shadowaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strconv"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
)

// Frames travel only on a private channel to the trusted collector. A receipt
// is the ten lines below, SHA-256 of the clock evidence, then the signed object.
// Times are inclusive Unix nanoseconds. A dash means an open process interval.
// A reply is not a certificate. The collector must authenticate the entire
// archive, original clock, verifier identity and policy before replay.
const (
	MaxFrame    = 98 << 10
	MaxMaterial = 67 << 10
	prefixBytes = 32 + 32 + 32 + 16 // request, binding, signed card token, boot
)

func number(field []byte) (int64, bool) {
	n, err := strconv.ParseInt(string(field), 10, 64)
	return n, err == nil && n >= 0 && strconv.FormatInt(n, 10) == string(field)
}

type receipt struct {
	object Object
	window time.Duration
	vm     Interval
	hash   [32]byte
}

func readFrame(data []byte) (receipt, bool) {
	if len(data) > MaxFrame {
		return receipt{}, false
	}
	fields := bytes.SplitN(data, []byte{'\n'}, 11)
	if len(fields) != 11 || string(fields[0]) != "receipt1" || len(fields[10]) <= 32 {
		return receipt{}, false
	}
	generation, g := number(fields[1])
	received, r := number(fields[2])
	window, w := number(fields[3])
	start, s := number(fields[4])
	if !g || !r || !w || !s {
		return receipt{}, false
	}
	var end time.Time
	if string(fields[5]) != "-" {
		ns, ok := number(fields[5])
		if !ok {
			return receipt{}, false
		}
		end = time.Unix(0, ns).UTC()
	}
	vm := Interval{Instance: string(fields[6]), Zone: string(fields[7]), Digest: string(fields[8]),
		Start: time.Unix(0, start).UTC(), End: end}
	obj := Object{Name: string(fields[9]), Generation: generation,
		Received: time.Unix(0, received).UTC(), Raw: fields[10][32:]}
	return receipt{obj, time.Duration(window), vm, sha256.Sum256(data)}, true
}

func material(hash [32]byte, s Sample) []byte {
	buf := []byte("verified1\n" + s.Project + "\n" + strconv.Itoa(len(s.IssuerID)) + "\n" + strconv.Itoa(len(s.IssuerDER)) + "\n")
	buf = append(buf, hash[:]...)
	buf = append(buf, s.Binding[:]...)
	buf = append(buf, s.TokenHash[:]...)
	buf = append(buf, s.Boot[:]...)
	buf = append(buf, s.IssuerID...)
	buf = append(buf, s.IssuerDER...)
	// Detect truncation and corruption on the private channel. The checksum
	// provides no authentication of the channel or the archive.
	digest := sha256.Sum256(buf)
	return append(buf, digest[:]...)
}

// VerifyFrame always resolves the production issuer through the collector's
// trusted resolver. It takes no archived issuer data from the object.
func VerifyFrame(ctx context.Context, data []byte, source cstoken.KeySource) ([]byte, error) {
	rec, ok := readFrame(data)
	if !ok {
		return nil, ErrObject
	}
	s, err := VerifyReceipt(ctx, rec.object, rec.window, rec.vm, source)
	if err != nil {
		return nil, err
	}
	return material(rec.hash, s), nil
}

// ReplayFrame uses only the original, independently authenticated issuer
// resolution. Require a full reproduction of the first verification result.
func ReplayFrame(ctx context.Context, data, prior []byte) ([]byte, error) {
	rec, ok := readFrame(data)
	if !ok || len(prior) > MaxMaterial {
		return nil, ErrObject
	}
	parts := bytes.SplitN(prior, []byte{'\n'}, 5)
	if len(parts) != 5 || len(parts[4]) <= prefixBytes+sha256.Size {
		return nil, ErrObject
	}
	n, valid := number(parts[2])
	size, derOK := number(parts[3])
	body := parts[4]
	rest := body[prefixBytes : len(body)-sha256.Size]
	if !valid || n == 0 || n >= int64(len(rest)) || !derOK || size != int64(len(rest))-n {
		return nil, ErrObject
	}
	checksum := sha256.Sum256(prior[:len(prior)-sha256.Size])
	if !bytes.Equal(body[len(body)-sha256.Size:], checksum[:]) {
		return nil, ErrObject
	}
	s, err := ReplayReceipt(ctx, rec.object, rec.window, rec.vm, string(rest[:n]), rest[n:])
	if err != nil {
		return nil, err
	}
	result := material(rec.hash, s)
	if !bytes.Equal(prior, result) {
		return nil, ErrAttestation
	}
	return result, nil
}
