//go:build cloud_gcp && linux && amd64 && llm_multi

package llm

import (
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ConfigurePeanut reserves the sibling pair {1,3} on the measured GCP shape.
// Re-exec before bootstrap so every Go thread inherits the serving mask, not
// just the calling thread. Other shapes serve normal traffic without Peanut.
func ConfigurePeanut() {
	if os.Getenv("QUILL_GCP_MEASURED_SERVING_PROFILE") != "v1" {
		return
	}
	for _, file := range []string{"/peanut", "/peanut.gguf"} {
		if st, err := os.Stat(file); err != nil || !st.Mode().IsRegular() {
			return
		}
	}
	for i, want := range []string{"0,2", "1,3", "0,2", "1,3"} {
		got, err := os.ReadFile("/sys/devices/system/cpu/cpu" + strconv.Itoa(i) + "/topology/thread_siblings_list")
		if err != nil || strings.TrimSpace(string(got)) != want {
			return
		}
	}
	var all, serving, mask unix.CPUSet
	for i := 0; i < 4; i++ {
		all.Set(i)
	}
	serving.Set(0)
	serving.Set(2)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if unix.SchedGetaffinity(0, &mask) != nil {
		return
	}
	if mask == serving && runtime.NumCPU() == 2 {
		runtime.GOMAXPROCS(2)
		peanutCPU.preload(func() *unusedPeanut { return newUnusedPeanut(false) })
		peanutEnabled = true
		st, err := os.Stat("/walnut.gguf")
		walnutEnabled = err == nil && st.Mode().IsRegular()
		if walnutEnabled {
			walnutCPU.preload(func() *unusedPeanut { return newUnusedPeanut(true) })
		}
		return
	}
	if mask != all || unix.SchedSetaffinity(0, &serving) != nil {
		return
	}
	// If exec failed, restore the original mask and leave the route disabled.
	_ = unix.Exec("/quill-enclave", os.Args, os.Environ())
	_ = unix.SchedSetaffinity(0, &all)
}
