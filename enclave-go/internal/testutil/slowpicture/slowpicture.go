// Package slowpicture checks that whatever opens pictures holds room for them.
package slowpicture

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"io"
	"testing"
	"testing/synctest"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pictureroom"
)

const (
	file          = "a slow picture"
	width, height = 2, 3
	allRoom       = pictureroom.Size / pictureroom.BytesPerPixel // in pixels
)

// slow is the picture that file opens into. Its decoder and whoever reads a
// pixel of it say so, and then wait.
type slow struct {
	image.Image
	decoding, decode, reading, read chan struct{}
}

var current slow

func (s slow) At(x, y int) color.Color {
	s.reading <- struct{}{}
	<-s.read
	return s.Image.At(x, y)
}

func init() {
	// Under the name of a format that everyone takes.
	image.RegisterFormat("png", file, func(io.Reader) (image.Image, error) {
		current.decoding <- struct{}{}
		<-current.decode
		if current.Image == nil {
			return nil, errors.New("it is broken")
		}
		return current, nil
	}, func(io.Reader) (image.Config, error) {
		return image.Config{ColorModel: color.NRGBAModel, Width: width, Height: height}, nil
	})
}

// HoldsRoom checks open, which opens the file and, when encodes is set, writes
// the picture again. It has to wait for room, hold it as long as the picture is
// in memory, and leave it, also when the picture is broken.
func HoldsRoom(t *testing.T, encodes bool, open func(file []byte) error) {
	t.Helper()
	// One pixel less than the picture needs beside this, and than all there is.
	tooMuch := func() (release func()) { return pictureroom.Hold(1, allRoom-width*height+1) }
	for _, broken := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			current = slow{
				decoding: make(chan struct{}, 1), decode: make(chan struct{}),
				reading: make(chan struct{}, 1), read: make(chan struct{}),
			}
			if !broken {
				current.Image = image.NewNRGBA(image.Rect(0, 0, width, height))
			}
			reached := func(step <-chan struct{}) bool {
				synctest.Wait()
				select {
				case <-step:
					return true
				default:
					return false
				}
			}

			leave := tooMuch()
			opened := make(chan struct{}, 1)
			var err error
			go func() {
				err = open([]byte(file))
				opened <- struct{}{}
			}()
			if reached(current.decoding) {
				t.Error("the picture was opened although there was no room")
			}
			leave()
			if !reached(current.decoding) {
				t.Fatal("the picture was not opened although there was room")
			}
			pictureroom.Hold(1, allRoom-width*height)() // it took no more than it needs, or this waits for ever

			others := make(chan struct{}, 1)
			go func() {
				defer tooMuch()()
				others <- struct{}{}
			}()
			if reached(others) {
				t.Error("its room was given away while it was decoded")
			}
			close(current.decode)
			if encodes && !broken {
				if !reached(current.reading) {
					t.Fatal("the picture was not encoded")
				}
				if reached(others) {
					t.Error("its room was given away while it was encoded")
				}
			}
			go func() { // for every further pixel that is read
				for range current.reading {
				}
			}()
			close(current.read)
			if !reached(others) {
				t.Error("its room was not left")
			}
			if !reached(opened) || (err != nil) != broken {
				t.Errorf("broken: %t, and it gave %v", broken, err)
			}
			close(current.reading)
			pictureroom.Hold(1, allRoom)() // all of it was given back
		})
	}
}

// Refused checks that open refuses the file while there is no room at all,
// so that it did not wait and cannot have opened it.
func Refused(t *testing.T, file []byte, open func(file []byte) error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { // which fails at once if it waits
		defer pictureroom.Hold(1, allRoom)()
		if open(file) == nil {
			t.Error("it was not refused")
		}
	})
}

// RefusesManyScans checks that open takes a JPEG of as many scans as are allowed
// and refuses one of one more before it opens it.
func RefusesManyScans(t *testing.T, open func(file []byte) error) {
	t.Helper()
	if err := open(JPEG(8, 8, pictureroom.MaxScans)); err != nil {
		t.Errorf("as many scans as allowed: %v", err)
	}
	Refused(t, JPEG(8, 8, pictureroom.MaxScans+1), open)
}

// JPEG is a progressive one of one colour, in four of them, which is the dearest
// kind there is. Its first scan holds the picture, and the others change nothing.
func JPEG(width, height, scans int) []byte {
	var b bytes.Buffer
	segment := func(marker byte, p ...byte) {
		b.Write([]byte{0xFF, marker, 0, byte(len(p) + 2)})
		b.Write(p)
	}
	b.Write([]byte{0xFF, 0xD8})
	segment(0xEE, 'A', 'd', 'o', 'b', 'e', 0, 100, 0, 0, 0, 0, 2)
	segment(0xDB, append([]byte{0}, bytes.Repeat([]byte{1}, 64)...)...)
	segment(0xC2, 8, byte(height>>8), byte(height), byte(width>>8), byte(width), 4, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0, 4, 0x11, 0)
	one := make([]byte, 16) // one code of one bit, which is 0
	one[0] = 1
	segment(0xC4, append(append([]byte{0x00}, one...), 0)...)    // "as the block before"
	segment(0xC4, append(append([]byte{0x10}, one...), 0xE0)...) // "nothing in the next 16384 blocks"
	segment(0xDA, 4, 1, 0, 2, 0, 3, 0, 4, 0, 0, 0, 0)
	blocks := ((width + 7) / 8) * ((height + 7) / 8)
	b.Write(make([]byte, blocks/2+1))
	for range scans - 1 {
		segment(0xDA, 1, 1, 0, 1, 63, 0)
		b.Write(make([]byte, (blocks/16384+1)*2))
	}
	b.Write([]byte{0xFF, 0xD9})
	return b.Bytes()
}
