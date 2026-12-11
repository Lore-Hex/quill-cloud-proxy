//go:build linux

package batch

import (
	"golang.org/x/sys/unix"
	"math"
	"time"
)

func runningClock() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(ts.Nano())
}
