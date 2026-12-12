//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package upstreamcert

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"testing"
)

type loadRoundTrip func(*http.Request) (*http.Response, error)

func (fn loadRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestLoadAttemptParity(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	registry := &Registry{}
	registry.Record(local, []byte("test leaf"))
	want, _ := registry.Lookup(local)
	failure := errors.New("unavailable")
	for _, tc := range []string{"success", "transport", "no connection", "unknown", "no carrier", "reset"} {
		t.Run(tc, func(t *testing.T) {
			for _, separate := range []bool{false, true} {
				ctx := t.Context()
				if tc != "no carrier" {
					ctx = WithCarrier(ctx)
				}
				input, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://test.invalid/", nil)
				response := &http.Response{StatusCode: 200, Body: http.NoBody}
				base := loadRoundTrip(func(req *http.Request) (*http.Response, error) {
					if tc != "no carrier" && (currentCarrier(ctx) != currentCarrier(req.Context())) != separate {
						t.Error("unexpected carrier ownership")
					}
					if tc != "no connection" && tc != "no carrier" {
						conn := local
						if tc == "unknown" {
							conn = peer
						}
						httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{Conn: conn})
					}
					if tc == "reset" {
						Reset(ctx)
					}
					if tc == "transport" {
						return nil, failure
					}
					return response, nil
				})
				tr := &Transport{Base: base, Registry: registry}
				var got *http.Response
				var leaf string
				var err error
				if separate {
					got, leaf, err = tr.RoundTripAttributed(input)
				} else {
					got, err = tr.RoundTrip(input)
				}
				if tc == "transport" {
					if err != failure || got != nil {
						t.Fatal("error or response changed")
					}
				} else if err != nil || got != response {
					t.Fatal("response changed")
				}
				published, ok := FromContext(ctx)
				if tc == "success" {
					if !ok || published != want || separate && leaf != want {
						t.Fatal("missing attribution")
					}
				} else if ok || leaf != "" {
					t.Fatal("uncertain attribution")
				}
			}
		})
	}
}

func TestLoadAttemptReplaced(t *testing.T) {
	// A second attempt can reuse the very same certificate. Comparing
	// the two fingerprints alone cannot detect the stale publication.
	ctx := WithCarrier(context.Background())
	input, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://test.invalid/", nil)
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	registry := &Registry{}
	registry.Record(local, []byte("same leaf"))
	want, _ := registry.Lookup(local)
	response := &http.Response{StatusCode: 200, Body: http.NoBody}
	attempts := 0
	tr := &Transport{Registry: registry}
	tr.Base = loadRoundTrip(func(req *http.Request) (*http.Response, error) {
		attempts++
		httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{Conn: local})
		if attempts == 1 {
			Reset(ctx)
			if got, leaf, err := tr.RoundTripAttributed(input); err != nil || got != response || leaf != want {
				t.Fatal("replacement attribution failed")
			}
		}
		return response, nil
	})
	got, leaf, err := tr.RoundTripAttributed(input)
	published, ok := FromContext(ctx)
	if err != nil || got != response || leaf != "" || !ok || published != want || attempts != 2 {
		t.Fatal("first attempt borrowed the new receipt")
	}
}

func TestLoadAttemptCarrier(t *testing.T) {
	type localValue struct{}
	origin := WithCarrier(context.WithValue(t.Context(), localValue{}, true))
	derived := WithAttemptCarrier(t.Context(), origin)
	if currentCarrier(derived) != currentCarrier(origin) || derived.Value(localValue{}) != nil {
		t.Fatal("shared unrelated data or lost carrier")
	}
	if currentCarrier(WithAttemptCarrier(t.Context(), t.Context())) == nil {
		t.Fatal("absent carrier left untracked")
	}
}
