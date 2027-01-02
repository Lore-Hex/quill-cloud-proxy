// Package pictureroom limits the memory that opened pictures take.
//
// A picture is small as a file and large once it is opened: a progressive
// JPEG of a few hundred kilobytes can need a gigabyte. Every place in the
// gateway that decodes one waits here first until there is room for it.
package pictureroom

import (
	"bytes"
	"context"

	"golang.org/x/sync/semaphore"
)

// MaxScans is how many scans a JPEG may have. Encoders write about ten.
const MaxScans = 500

// BytesPerPixel is more than any format needs for one pixel, but for a picture
// of a few pixels' width, which a JPEG fills up to whole blocks. The dearest is a
// progressive JPEG of four colours at 24: 16 for its coefficients, which Go
// keeps as 32-bit numbers until the end of the file, and two copies of the
// picture. The rest is for what encoding it again takes.
const BytesPerPixel = 32

var room = semaphore.NewWeighted(Size)

// Hold waits until a picture of this size has room, in the order of asking, and
// keeps it until release is called. The caller has checked the size.
//
// A wait does not end with the request, as decoding never did: to open a picture
// takes longer when many are open, and everyone waits for one that is being
// decoded. So the callers have no new way to fail.
func Hold(width, height int) (release func()) {
	need := min(int64(width)*int64(height)*BytesPerPixel, Size)
	_ = room.Acquire(context.Background(), need) // which fails only with its context
	return func() { room.Release(need) }
}

// TooManyScans tells whether the file is a JPEG that should not be opened at all.
// Each scan goes over the whole picture again, and takes next to nothing of the
// file, so that one could keep its room for minutes.
func TooManyScans(data []byte) bool {
	if !bytes.HasPrefix(data, []byte{0xFF, 0xD8}) {
		return false
	}
	// The metadata that a JPEG begins with may hold anything, such as a
	// thumbnail, and says how long it is. After it, a marker of a scan hardly
	// occurs by chance, and what looks like one is counted.
	at := 2
	for at+4 <= len(data) && data[at] == 0xFF && (data[at+1]&0xF0 == 0xE0 || data[at+1] == 0xFE) {
		at += 2 + int(data[at+2])<<8 + int(data[at+3])
	}
	return bytes.Count(data[min(at, len(data)):], []byte{0xFF, 0xDA}) > MaxScans
}
