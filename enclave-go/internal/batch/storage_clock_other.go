//go:build !linux && !darwin

package batch

import (
	"math"
	"time"
)

func runningClock() time.Duration { return time.Duration(math.MaxInt64) }
