package llm

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"math"
	"runtime"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pictureroom"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/testutil/slowpicture"
)

// interlacedPNG is 16 bits a colour with alpha, all zero, in seven passes.
func interlacedPNG(width, height int) []byte {
	var b, rows bytes.Buffer
	chunk := func(name string, p []byte) {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(p))) //nolint:gosec // of a few bytes
		named := append([]byte(name), p...)
		b.Write(named)
		_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(named))
	}
	b.WriteString("\x89PNG\r\n\x1a\n")
	head := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, uint32(width)), uint32(height)) //nolint:gosec // both are small
	chunk("IHDR", append(head, 16, 6, 0, 0, 1))
	z := zlib.NewWriter(&rows)
	for _, p := range [][4]int{{0, 0, 8, 8}, {4, 0, 8, 8}, {0, 4, 4, 8}, {2, 0, 4, 4}, {0, 2, 2, 4}, {1, 0, 2, 2}, {0, 1, 1, 2}} {
		w, h := (width-p[0]+p[2]-1)/p[2], (height-p[1]+p[3]-1)/p[3]
		_, _ = z.Write(make([]byte, h*(1+8*w)))
	}
	_ = z.Close()
	chunk("IDAT", rows.Bytes())
	chunk("IEND", nil)
	return b.Bytes()
}

// losslessWebP is one colour, which takes no bits at all for a pixel.
func losslessWebP(width, height int) []byte {
	// With alpha, version 0.
	bits := uint64(width-1) | uint64(height-1)<<14 | 1<<28 //nolint:gosec // both are small
	// No transform, no colour cache, one group of codes, and five codes of
	// one symbol each: a 1 for "simple", and then it is symbol 0.
	for i := range 5 {
		bits |= 1 << (32 + 3 + 4*i)
	}
	body := append([]byte{0x2F}, binary.LittleEndian.AppendUint64(nil, bits)...)
	body = append(body, 0)                                                                                // the length is even
	out := append([]byte("RIFF"), binary.LittleEndian.AppendUint32(nil, uint32(4+8+len(body)))...)        //nolint:gosec // it is 10 bytes
	out = append(append(out, "WEBPVP8L"...), binary.LittleEndian.AppendUint32(nil, uint32(len(body)))...) //nolint:gosec // as above
	return append(out, body...)
}

// plainGIF is 256 by 256. It is data and not made here, because to import the
// encoder would give the gateway the decoder that it has to bring itself.
const plainGIF = "R0lGODlhAAEAAYAAAAAAAP///ywAAAAAAAEAAQAC/4SPqcvtD6OctNqLs968+w+G4kiW5omm6sq27gvH8kzX9o3n+s73/g8MCofEovGITCqXzKbzCY1Kp9Sq9YrNarfcrvcLDovH5LL5jE6r1+y2+w2Py+f0uv2Oz+v3/L7/DxgoOEhYaHiImKi4yNjo+AgZKTlJWWl5iZmpucnZ6fkJGio6SlpqeoqaqrrK2ur6ChsrO0tba3uLm6u7y9vr+wscLDxMXGx8jJysvMzc7PwMHS09TV1tfY2drb3N3e39DR4uPk5ebn6Onq6+zt7u/g4fLz9PX29/j5+vv8/f7/8PMKDAgQQLGjyIMKHChQwbOnwIMaLEiRQrWryIMaPGjV8cO3r8CDKkyJEkS5o8iTKlypUsW7p8CTOmzJk0a9q8iTOnzp08e/r8CTSo0KFEixo9ijSp0qVMmzp9CjWq1KlUq1q9ijWr1q1cu3r9Cjas2LFky5o9izat2rVs2x4rAAA7"

func picturesOfEveryKind(t *testing.T, side int) map[string][]byte {
	t.Helper()
	all := image.Rect(0, 0, side, side)
	plain, err := base64.StdEncoding.DecodeString(plainGIF)
	if err != nil {
		t.Fatal(err)
	}
	pictures := map[string][]byte{
		"a progressive jpeg": slowpicture.JPEG(side, side, 1),
		"an interlaced png":  interlacedPNG(side, side),
		"a lossless webp":    losslessWebP(side, side),
		"a gif":              plain,
	}
	for name, encode := range map[string]func(*bytes.Buffer) error{
		"a png":            func(b *bytes.Buffer) error { return png.Encode(b, image.NewNRGBA(all)) },
		"a png of 16 bits": func(b *bytes.Buffer) error { return png.Encode(b, image.NewNRGBA64(all)) },
		"a jpeg":           func(b *bytes.Buffer) error { return jpeg.Encode(b, image.NewRGBA(all), nil) },
	} {
		var b bytes.Buffer
		if err := encode(&b); err != nil {
			t.Fatal(err)
		}
		pictures[name] = b.Bytes()
	}
	return pictures
}

// What a decoder allocates in all is more than it holds at any one time. What
// else is allocated meanwhile can only add to it, so the least of some runs is
// the decoder's own. Encoding makes a small value for every pixel, which is let
// go at once and which the race detector makes larger.
func TestNoPictureNeedsMoreThanItsRoom(t *testing.T) {
	const side = 256
	for name, data := range picturesOfEveryKind(t, side) {
		t.Run(name, func(t *testing.T) {
			least := uint64(math.MaxUint64)
			for range 5 {
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				img, _, err := image.Decode(bytes.NewReader(data))
				runtime.ReadMemStats(&after)
				if err != nil || img.Bounds() != image.Rect(0, 0, side, side) {
					t.Fatal(err)
				}
				least = min(least, after.TotalAlloc-before.TotalAlloc)
			}
			t.Logf("%.1f bytes a pixel", float64(least)/(side*side))
			if least > side*side*pictureroom.BytesPerPixel {
				t.Fatal("that is more than it waits for")
			}
		})
	}
}

// Whatever the format is said to be, it is the bytes that are decoded.
func TestAPictureHoldsRoomWhileItIsOpen(t *testing.T) {
	for kind, encodes := range map[string]bool{"image/png": true, "image/gif": true, "image/jpeg": true, "image/webp": false} {
		t.Run(kind, func(t *testing.T) {
			slowpicture.HoldsRoom(t, encodes, func(file []byte) error {
				_, _, err := LoadNormalizedImage(context.WithValue(t.Context(), gifKey{}, true), "data:"+kind+";base64,"+base64.StdEncoding.EncodeToString(file))
				return err
			})
		})
	}
}

// Each of them is known from the file's first bytes or from its label.
func TestAPictureIsRefusedBeforeItIsOpened(t *testing.T) {
	// The label does not matter: the decoder goes by the bytes.
	for _, label := range []string{"image/jpeg", "image/png", "image/webp"} {
		slowpicture.RefusesManyScans(t, func(file []byte) error {
			_, _, err := normalizeImageBytes(label, file)
			return err
		})
	}
	for name, c := range map[string]struct {
		label string
		file  []byte
	}{
		"too many scans":      {"image/jpeg", slowpicture.JPEG(8, 8, pictureroom.MaxScans+1)},
		"too large":           {"image/png", interlacedPNG(maxImageDimension+1, 1)},
		"no label we know of": {"application/octet-stream", interlacedPNG(8, 8)},
	} {
		slowpicture.Refused(t, c.file, func(file []byte) error {
			_, _, err := normalizeImageBytes(c.label, file)
			var refused interface{ ClientInputMessage() string }
			if err != nil && !errors.As(err, &refused) {
				t.Errorf("%s: the customer is not told: %v", name, err)
			}
			return err
		})
	}
}
