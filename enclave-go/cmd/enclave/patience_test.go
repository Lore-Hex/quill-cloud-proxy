package main

import (
	"os"
	"time"
)

// hang only ends a test that would never end. How long a healthy one takes is
// up to the machine: a CI runner may stop it for seconds.
const hang = 2 * time.Minute

// The tests' control planes answer at once, unless the machine stops. The
// tests of this budget set their own.
func init() { _ = os.Setenv("QUILL_HEARTBEAT_BUDGET_MS", "120000") }
