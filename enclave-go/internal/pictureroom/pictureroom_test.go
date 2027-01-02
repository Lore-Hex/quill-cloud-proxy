package pictureroom

import (
	"testing"
	"testing/synctest"
)

// Each case is pictures that fill the room together. Then the smallest of all
// has to wait until the first of them is gone.
func TestPicturesWaitUntilThereIsRoom(t *testing.T) {
	const pixels = Size / BytesPerPixel
	for name, pictures := range map[string][][2]int{
		"one":                    {{1, pixels}},
		"a wide one and a tall":  {{pixels / 8, 4}, {4, pixels / 8}},
		"four":                   {{2, pixels / 8}, {2, pixels / 8}, {pixels / 8, 2}, {1, pixels / 4}},
		"one larger than all of": {{2, pixels}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { // which fails at once if nothing can go on
				var releases []func()
				for _, p := range pictures {
					releases = append(releases, Hold(p[0], p[1]))
				}
				opened := false
				go func() {
					defer Hold(1, 1)()
					opened = true
				}()
				synctest.Wait()
				if opened {
					t.Error("it was opened although there was no room")
				}
				releases[0]()
				synctest.Wait()
				if !opened {
					t.Error("it waits although there is room")
				}
				for _, release := range releases[1:] {
					release()
				}
				Hold(1, pixels)() // all of it was given back
			})
		})
	}
}

func TestAPixelTakes32Bytes(t *testing.T) {
	if BytesPerPixel != 32 {
		t.Fatal(BytesPerPixel)
	}
}
