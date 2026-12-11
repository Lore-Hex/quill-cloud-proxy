//go:build darwin

package batch

import (
	"golang.org/x/sys/unix"
	"math"
	"time"
)

func runningClock() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts) != nil {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(ts.Nano())
}
