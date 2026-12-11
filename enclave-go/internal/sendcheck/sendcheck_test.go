package sendcheck

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestEveryAttemptAndQueuedAccounting(t *testing.T) {
	allowed := true
	stopped := errors.New("permission ended")
	calls := 0
	ctx := With(t.Context(), func() error {
		if !allowed {
			return stopped
		}
		return nil
	})
	client := &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
		calls++
		allowed = false
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	})}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.invalid", nil)
	resp, err := Do(client, req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if _, err = Do(client, req); !errors.Is(err, stopped) || calls != 1 {
		t.Fatal("second attempt sent")
	}
	resp, err = Do(client, req.WithContext(Accounting(ctx)))
	if err != nil || calls != 2 {
		t.Fatal("queued accounting stopped")
	}
	_ = resp.Body.Close()
}
