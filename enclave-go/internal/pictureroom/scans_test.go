package pictureroom_test

import (
	"bytes"
	"image"
	_ "image/jpeg"
	"slices"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pictureroom"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/testutil/slowpicture"
)

func TestTheScansOfAJPEGAreCounted(t *testing.T) {
	// A thumbnail of one colour that looks like 1024 scans, before the real one.
	thumbnail := append([]byte{0xFF, 0xE0, 0x0C, 0x10, 'J', 'F', 'I', 'F', 0, 1, 2, 0, 0, 1, 0, 1, 32, 32}, bytes.Repeat([]byte{0xFF, 0xDA, 0xFF}, 1024)...)
	comment := []byte{0xFF, 0xFE, 0, 2}
	most, more := slowpicture.JPEG(8, 8, 500), slowpicture.JPEG(8, 8, 501)
	after := func(picture, first []byte) []byte { return slices.Concat(picture[:2], first, picture[2:]) }
	for name, c := range map[string]struct {
		file []byte
		many bool
	}{
		"as many as allowed":  {most, false},
		"one more":            {more, true},
		"a thumbnail":         {after(most, thumbnail), false},
		"a comment as well":   {after(most, slices.Concat(thumbnail, comment, thumbnail)), false},
		"both":                {after(more, thumbnail), true},
		"a PNG by its name":   {append([]byte("\x89PNG\r\n\x1a\n"), more...), false},
		"a JPEG that is over": {more[:2], false},
		// What has no length of its own must not hide what comes after it.
		"a restart marker": {after(more, []byte{0xFF, 0xD0}), true},
		"stray bytes":      {after(more, []byte{0}), true},
	} {
		if got := pictureroom.TooManyScans(c.file); got != c.many {
			t.Errorf("%s: %t", name, got)
		}
		if _, _, err := image.Decode(bytes.NewReader(c.file)); err != nil && bytes.HasPrefix(c.file, more[:3]) {
			t.Errorf("%s: it is no JPEG: %v", name, err)
		}
	}
}

// A file may end anywhere, also within its metadata.
func TestTheScansOfACutJPEGAreCounted(t *testing.T) {
	scans := bytes.Repeat([]byte{0xFF, 0xDA}, 501)
	whole := slices.Concat([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 9}, make([]byte, 7), scans)
	for length := range len(whole) + 1 {
		if got := pictureroom.TooManyScans(whole[:length]); got != (length == len(whole)) {
			t.Errorf("%d bytes: %t", length, got)
		}
	}
}
