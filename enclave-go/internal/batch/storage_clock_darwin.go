//go:build darwin

package batch

import (
	"golang.org/x/sys/unix"
	"time"
)

func runningClock() time.Duration {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts) != nil {
		return runningClockFailed
	}
	return time.Duration(ts.Nano())
}
