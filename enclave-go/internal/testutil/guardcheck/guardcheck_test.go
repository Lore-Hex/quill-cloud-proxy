package guardcheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUnguarded(t *testing.T) {
	folder := t.TempDir()
	const source = `package p
func (t *T) guarded() {
	go func() { defer close(done); defer panicguard.Catch("a", "", nil); work() }()
	go func() { var err error; failed := func(error) {}; mu.Lock(); defer mu.Unlock(); defer panicguard.Catch("a", id, failed); work() }()
	time.AfterFunc(d, func() { defer func() { end(work()) }(); defer panicguard.Catch("a", "", nil) })
}
func (t T) named() { go t.work() }
func late() { go func() { work(); defer panicguard.Catch("a", "", nil) }() }
func declares() { go func() { var x = work(); defer panicguard.Catch("a", "", nil) }() }
func defers() { go func() { defer end(work()); defer panicguard.Catch("a", "", nil) }() }
func argues() { go func() { defer panicguard.Catch("a", id(), nil) }() }
func timer() { time.AfterFunc(d, func() { work() }) }
func other() { go func() { defer recovery.Catch("a", "", nil) }() }
`
	for name, text := range map[string]string{"p.go": source, "p_test.go": "package p\nfunc inATest() { go work() }\n"} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Unguarded(folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"T.named", "late", "declares", "defers", "argues", "timer", "other"} {
		if len(got[name]) != 1 {
			t.Errorf("%s: %v", name, got[name])
		}
		delete(got, name)
	}
	if len(got) != 0 {
		t.Errorf("also %v", got)
	}
}
