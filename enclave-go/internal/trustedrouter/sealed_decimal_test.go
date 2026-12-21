package trustedrouter

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestSealedDecimalAgrees(t *testing.T) {
	for _, tc := range []struct {
		raw    string
		amount int
		agree  bool
	}{
		{"0", 0, true}, {"-0.0", 0, true}, {"0e64", 0, true}, {"0e-64", 0, true},
		{"0." + strings.Repeat("0", 62), 0, true}, {"0." + strings.Repeat("0", 63), 0, false},
		{"0e65", 0, false}, {"0E-65", 0, false}, {"0e65536", 0, false}, {"0e-65537", 0, false},
		{"0.000053", 53, true}, {"0.0000530000", 53, true}, {"530E-07", 53, true},
		{"0.0000053e+1", 53, true}, {"1e-6", 1, true}, {"0.0100000", 10000, true},
		{"1" + strings.Repeat("0", 58) + "e-64", 1, true}, {"10.10", 10100000, true},
		{"1e-64", 0, false}, {"1e64", 1, false}, {"0", 1, false}, {"1", 0, false},
		{"0.00005300000000000000001", 53, false}, {"0.00005299999999999999999", 53, false},
		{"0.000530", 53, false}, {"0.000053", 530, false}, {"0.000053", 54, false},
		{"-0.000053", 53, false}, {"-0.000053", -53, false}, {"0", -1, false},
	} {
		if got := sealedDecimalAgrees([]byte(tc.raw), tc.amount); got != tc.agree {
			t.Errorf("price %q with %d microdollars returned %t, want %t", tc.raw, tc.amount, got, tc.agree)
		}
	}
	for _, raw := range []string{"", " 0", "0\n", "null", "false", "true", `"0"`, "[]", "{}", "+0", "00", ".0", "0.", "-", "0x0", "0/1", "0_0", "0e", "0e+", "0e+1e2", "NaN", "Inf", "0 0"} {
		if sealedDecimalAgrees([]byte(raw), 0) {
			t.Errorf("accepted %q as a zero price", raw)
		}
	}
}

func TestSealedDecimalIntegerPrecision(t *testing.T) {
	values := []int{0, 1, 9, 10, 99, 100, 999999, 1000000, 1000001, int(^uint(0) >> 1)}
	if strconv.IntSize == 64 {
		large := int64(1) << 53
		values = append(values, int(large-1), int(large), int(large+1))
	}
	for _, v := range values {
		for _, raw := range []string{fmt.Sprintf("%d.%06d", v/1000000, v%1000000), strconv.Itoa(v) + "e-6"} {
			if !sealedDecimalAgrees([]byte(raw), v) || sealedDecimalAgrees([]byte(raw), v^1) {
				t.Errorf("lost integer precision for %q with %d microdollars", raw, v)
			}
		}
	}
}
