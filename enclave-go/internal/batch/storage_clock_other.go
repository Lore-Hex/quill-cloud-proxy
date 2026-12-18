//go:build !linux && !darwin

package batch

import (
	"time"
)

func runningClock() time.Duration { return runningClockFailed }
