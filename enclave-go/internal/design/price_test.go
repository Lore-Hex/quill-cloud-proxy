package design

import (
	"math"
	"testing"
)

func TestJuiceRetail(t *testing.T) {
	for _, tc := range []struct{ input, output, images, want int64 }{
		{1000000, 0, 0, 2900000}, {0, 1000000, 0, 1800000}, {0, 0, 1, 480000},
		{50_000, 50_000, 20, 11_950_000}, {50_000, 50_001, 21, 11_950_000},
		{99_999, 2, 0, 2_899_989}, {100_000, 1, 20, 12_500_000},
		{1<<53 - 1, 1<<53 - 1, 1<<53 - 1, 12_500_000},
		{8956, 7781, 0, 399782}, {8424, 11746, 1, 935724}, {24187, 6587, 0, 819989},
		{0, 0, 0, 0},
	} {
		u := Usage{&tc.input, &tc.output, &tc.images}
		if got, err := u.RetailMicroUSD(); err != nil || got != tc.want || got > JobHoldMicroUSD {
			t.Errorf("got %d, %v, want %d", got, err, tc.want)
		}
	}
	if JobHoldMicroUSD != 12_500_000 {
		t.Fatalf("reservation changed: %d", JobHoldMicroUSD)
	}
}

func TestJuiceRetailRejectsMissingNegativeOrOverflowing(t *testing.T) {
	zero, negative, huge := int64(0), int64(-1), int64(math.MaxInt64)
	for _, u := range []*Usage{nil, {}, {&zero, nil, &zero}, {&zero, &negative, &zero}, {&zero, &zero, &huge}} {
		if _, err := u.RetailMicroUSD(); err == nil {
			t.Error("accepted invalid usage")
		}
	}
}
