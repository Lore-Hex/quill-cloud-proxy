//go:build cloud_gcp

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

type drainHTTPFunc func(*http.Request) (*http.Response, error)

func (f drainHTTPFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }
func drainResponse(status int, value, tag string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Metadata-Flavor": []string{"Google"}, "Etag": []string{tag}}, Body: io.NopCloser(strings.NewReader(value))}
}

func TestSealedCustodyDrainValuesAndWait(t *testing.T) {
	for _, value := range []string{"1", "0", "", "true", "1\n", strings.Repeat("x", 100000)} {
		applied := false
		next, err := readSealingDrain(t.Context(), drainHTTPFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != sealingDrainURL || r.Header.Get("Metadata-Flavor") != "Google" {
				t.Fatal("wrong metadata request")
			}
			deadline, ok := r.Context().Deadline()
			if !ok || time.Until(deadline) > sealingDrainTimeout {
				t.Fatal("no deadline")
			}
			return drainResponse(200, value, "tag"), nil
		}), "", func(v bool) { applied = v })
		if err != nil || !applied || next != "tag" {
			t.Fatal("present attribute did not drain", err)
		}
	}
	applied := true
	_, err := readSealingDrain(t.Context(), drainHTTPFunc(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		if q.Get("last_etag") != "tag with &" || q.Get("wait_for_change") != "true" || q.Get("timeout_sec") != "55" {
			t.Fatal(q)
		}
		return drainResponse(404, "", ""), nil
	}), "tag with &", func(v bool) { applied = v })
	if err != nil || applied {
		t.Fatal("absent attribute did not clear")
	}
	for _, mode := range []string{"error", "status", "flavor", "panic", "read", "close_panic", "read_panic"} {
		calls := 0
		_, err := readSealingDrain(t.Context(), drainHTTPFunc(func(*http.Request) (*http.Response, error) {
			switch mode {
			case "error":
				return nil, errors.New("read failed")
			case "panic":
				panic("read panic")
			case "status":
				return drainResponse(500, "", ""), nil
			case "close_panic", "read_panic":
				r := drainResponse(200, "1", "")
				r.Body = drainPanicBody{closePanic: mode == "close_panic"}
				return r, nil
			case "flavor":
				r := drainResponse(200, "1", "")
				r.Header.Del("Metadata-Flavor")
				return r, nil
			default:
				r := drainResponse(200, "1", "")
				r.Body = io.NopCloser(drainErrorReader{})
				return r, nil
			}
		}), "", func(bool) { calls++ })
		if err == nil || calls != 0 {
			t.Fatalf("%s changed applied state", mode)
		}
	}
}

type drainErrorReader struct{}

func (drainErrorReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestSealedCustodyDrainLoopRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var at []time.Time
		var applied []bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			runSealingDrain(ctx, drainHTTPFunc(func(r *http.Request) (*http.Response, error) {
				at = append(at, time.Now())
				if len(at) <= 7 {
					panic("temporary read panic")
				}
				if len(at) == 8 {
					return drainResponse(200, "1", "tag"), nil
				}
				cancel()
				return nil, errors.New("stopped")
			}), func(v bool) { applied = append(applied, v) })
		}()
		<-done
		if len(applied) != 1 || !applied[0] {
			t.Fatal(applied)
		}
		delays := []time.Duration{5, 10, 20, 40, 60, 60, 60, 5}
		for i, d := range delays {
			if at[i+1].Sub(at[i]) != d*time.Second {
				t.Fatal("backoff", i, at[i+1].Sub(at[i]))
			}
		}
	})
}

// The owner runs this small real HTTP transport check where listeners work.
func TestSealedCustodyDrainHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			t.Error("missing request flavor")
		}
		w.Header().Set("Metadata-Flavor", "Google")
		w.Header().Set("ETag", "one")
		_, _ = io.WriteString(w, "1")
	}))
	defer server.Close()
	client := drainHTTPFunc(func(r *http.Request) (*http.Response, error) {
		copied := r.Clone(r.Context())
		target := *r.URL
		copied.URL = &target
		copied.URL.Scheme = "http"
		copied.URL.Host = strings.TrimPrefix(server.URL, "http://")
		return server.Client().Do(copied)
	})
	applied := false
	_, err := readSealingDrain(t.Context(), client, "", func(v bool) { applied = v })
	if err != nil || !applied {
		t.Fatal(err)
	}
}

type drainPanicBody struct{ closePanic bool }

func (r drainPanicBody) Read(p []byte) (int, error) {
	if !r.closePanic {
		panic("body read")
	}
	return 0, io.EOF
}
func (r drainPanicBody) Close() error {
	if r.closePanic {
		panic("body close")
	}
	return nil
}

// The drain attribute is for the keys: a gateway that carries it makes no
// epoch, whether it has batch workers or not.
func TestSealedCustodyDrainReachesTheKeyring(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		f.start(t)
		for _, workers := range []*batchapi.Service{nil, testBatchGateway(t)} {
			apply := applySealingDrain(f.mgr, workers)
			for _, draining := range []bool{true, false} {
				apply(draining)
				if f.mgr.Keyring().Draining() != draining {
					t.Fatalf("the attribute was read as %t, and the keyring did not get it (batch workers: %t)", draining, workers != nil)
				}
			}
		}
	})
}

// It is for the batch workers too: from the start of custody on, a gateway
// that carries it takes no job, and takes them again once it is gone.
func TestSealedCustodyDrainReachesTheBatchWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		oldGateway, oldError := batchGateway, sealedCustodyStartError
		defer func() { batchGateway, sealedCustodyStartError = oldGateway, oldError }()
		batchGateway = testBatchGateway(t)
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		var apply func(bool)
		if startSealedCustodyWithMode(ctx, "dark", func(string, ...any) {}, &sealedCustodyStartHooks{
			newTokenSource: func(string) (gcsdrop.TokenSource, error) { return nil, nil },
			newDropStore:   func(string, gcsdrop.TokenSource) (manager.Store, error) { return &inMemDropStore{}, nil },
			runManager:     func(*manager.Manager, context.Context) {},
			runDrain:       func(_ context.Context, fn func(bool)) { apply = fn },
		}) == nil || apply == nil {
			t.Fatal("custody did not start")
		}
		created, apiErr := batchGateway.Create(ctx, "owner-key", []byte(`{"endpoint":"/v1/chat/completions","model":"test/model","requests":[{"custom_id":"one","body":{"messages":[{"role":"user","content":"hello"}]}}]}`))
		if apiErr != nil {
			t.Fatalf("create: %#v", apiErr)
		}
		status := func() string {
			t.Helper()
			prepared, apiErr := batchGateway.PrepareGet(ctx, "owner-key", created.ID)
			if apiErr != nil {
				t.Fatalf("get: %#v", apiErr)
			}
			return prepared.Batch.Status
		}

		// The workers look at the jobs when they start, and every hour here.
		apply(true)
		batchGateway.Start(ctx)
		time.Sleep(time.Minute)
		if got := status(); got != batchapi.StatusValidating {
			t.Fatalf("the job is %s under the drain attribute, want it left alone", got)
		}
		apply(false)
		time.Sleep(time.Hour)
		if got := status(); got != batchapi.StatusCompleted {
			t.Fatalf("the job is %s after the drain attribute was cleared, want it done", got)
		}
	})
}
