package main

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	near "github.com/nearai/inference-sdk/go"
)

type rejectedSession struct {
	fakeSession
	status int
	err    error
}

func (s *rejectedSession) RoundTrip(*http.Request) (*http.Response, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return &http.Response{StatusCode: s.status, Body: io.NopCloser(strings.NewReader("private-marker"))}, nil
}

func TestSafeTransportStages(t *testing.T) {
	for _, tc := range []struct {
		name    string
		session session
		code    int
	}{
		{"pin", &rejectedSession{err: refused}, 20},
		{"catalog", &rejectedSession{err: &near.Error{Code: "policy.golden_measurements"}}, 21},
		{"unknown", &rejectedSession{err: errors.New("private-marker")}, 22},
		{"denied", &rejectedSession{status: 403}, 23},
		{"rate", &rejectedSession{status: 429}, 24},
		{"overload", &rejectedSession{status: 503}, 24},
		{"stream", &rejectedSession{err: &near.Error{Code: "e2ee.decryption_failed"}}, 25},
		{"truncated", &fakeSession{response: chunk}, 26},
		{"unsigned", &fakeSession{response: chunk + done}, 27},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := invoke(t.Context(), tc.session, []byte(request))
			if len(data) != 0 || err == nil || exitStatus(err) != tc.code || err.Error() != "NEAR transport failed" {
				t.Fatal("wrong stage or output on failure")
			}
			if s, ok := tc.session.(*rejectedSession); ok && s.calls != 1 {
				t.Fatal("replayed")
			}
		})
	}
	if exitStatus(errors.New("private-marker")) != 1 {
		t.Fatal("unknown failure misclassified")
	}
}
