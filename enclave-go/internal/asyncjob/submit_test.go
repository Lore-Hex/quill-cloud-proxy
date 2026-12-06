package asyncjob

import (
	"errors"
	"testing"
)

func TestCreateAcknowledgement(t *testing.T) {
	cause := errors.New("test")
	for _, status := range []int{0, 200, 202, 301, 408, 409, 499, 500, 502, 503, 504} {
		err := SubmissionError(cause, status)
		if !errors.Is(err, Unconfirmed) || !errors.Is(err, cause) {
			t.Fatalf("status %d: %v", status, err)
		}
	}
	for _, status := range []int{400, 401, 402, 403, 404, 405, 413, 415, 422, 429} {
		if SubmissionError(cause, status) != cause {
			t.Fatalf("status %d", status)
		}
	}
	if SubmissionError(nil, 0) != nil {
		t.Fatal("success must stay successful")
	}
}
