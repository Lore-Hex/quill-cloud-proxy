package manager

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
)

type seqRandReader struct {
	state uint64
}

func (r *seqRandReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		r.state += 0x9e3779b97f4a7c15
		z := r.state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z ^= z >> 31
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], z)
		n += copy(p[n:], buf[:])
	}
	return n, nil
}

func TestRandInt64Range(t *testing.T) {
	const largeN int64 = (1 << 50) + 12345

	rangeCases := []struct {
		name     string
		n        int64
		seed     uint64
		checkAll bool
	}{
		{name: "n=1", n: 1, seed: 1, checkAll: true},
		{name: "n=2", n: 2, seed: 2, checkAll: true},
		{name: "n=3", n: 3, seed: 3, checkAll: true},
		{name: "large", n: largeN, seed: 4},
		{name: "maxInt64", n: math.MaxInt64, seed: 5},
	}

	for _, tc := range rangeCases {
		t.Run(tc.name, func(t *testing.T) {
			m := &Manager{rand: &lockedReader{inner: &seqRandReader{state: tc.seed}}}
			seen := make(map[int64]bool)
			for range 128 {
				got := m.randInt64(tc.n)
				if got < 0 || got >= tc.n {
					t.Fatalf("randInt64(%d) = %d, want in [0, %d)", tc.n, got, tc.n)
				}
				if tc.checkAll {
					seen[got] = true
				}
			}
			if tc.checkAll {
				for want := int64(0); want < tc.n; want++ {
					if !seen[want] {
						t.Fatalf("randInt64(%d) never produced %d in 128 draws", tc.n, want)
					}
				}
			}
		})
	}

	// An all-ones first 64-bit word is always >= limit for n >= 2, so randInt64
	// must discard it and read the following word, staying within [0, n).
	allOnesCases := []struct {
		name      string
		n         int64
		nextWord  uint64
		want      int64
		wantReads int
	}{
		{name: "n=1", n: 1, nextWord: 0, want: 0, wantReads: 0},
		{name: "n=2", n: 2, nextWord: 3, want: 1, wantReads: 16},
		{name: "n=3", n: 3, nextWord: 5, want: 2, wantReads: 16},
		{name: "large", n: largeN, nextWord: uint64(largeN - 1), want: largeN - 1, wantReads: 16},
		{name: "maxInt64_near_limit", n: math.MaxInt64, nextWord: 0xfffffffffffffffd, want: math.MaxInt64 - 1, wantReads: 16},
	}

	for _, tc := range allOnesCases {
		t.Run("all_ones_"+tc.name, func(t *testing.T) {
			var raw [16]byte
			binary.BigEndian.PutUint64(raw[0:8], ^uint64(0))
			binary.BigEndian.PutUint64(raw[8:16], tc.nextWord)
			r := bytes.NewReader(raw[:])
			m := &Manager{rand: &lockedReader{inner: r}}
			got := m.randInt64(tc.n)
			if got < 0 || got >= tc.n {
				t.Fatalf("randInt64(%d) = %d, want in [0, %d)", tc.n, got, tc.n)
			}
			if got != tc.want {
				t.Fatalf("randInt64(%d) = %d, want %d", tc.n, got, tc.want)
			}
			consumed := len(raw) - r.Len()
			if consumed != tc.wantReads {
				t.Fatalf("consumed %d bytes, want %d", consumed, tc.wantReads)
			}
		})
	}

	// When m.rand fails after an all-ones word, fallback stays in [0, n).
	t.Run("all_ones_then_eof", func(t *testing.T) {
		var raw [8]byte
		binary.BigEndian.PutUint64(raw[:], ^uint64(0))
		m := &Manager{rand: &lockedReader{inner: bytes.NewReader(raw[:])}}
		got := m.randInt64(math.MaxInt64)
		if got < 0 || got == math.MaxInt64 {
			t.Fatalf("randInt64(MaxInt64) on EOF = %d, want in [0, MaxInt64)", got)
		}
		if got != math.MaxInt64/2 {
			t.Fatalf("randInt64(MaxInt64) on EOF = %d, want %d", got, math.MaxInt64/2)
		}
	})
}
