package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
)

// withoutNetwork is a client of handler that calls it, whatever the address.
// A test on the fake clock (onTestClock) needs one: that clock stands still
// while anything waits on a socket. A handler hangs up with hangUp.
func withoutNetwork(handler http.Handler) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		served := r.Clone(r.Context())
		if served.Body == nil {
			served.Body = http.NoBody
		}
		answer := httptest.NewRecorder()
		answered := make(chan error, 1)
		go func() {
			defer func() {
				switch recover() {
				case nil:
					answered <- nil
				case http.ErrAbortHandler:
					answered <- io.EOF
				default:
					answered <- errors.New("the handler panicked")
				}
			}()
			handler.ServeHTTP(answer, served)
		}()
		select {
		case err := <-answered:
			if err != nil {
				return nil, err
			}
			response := answer.Result()
			response.Request = r
			return response, nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})}
}

// hangUp ends the connection without an answer.
func hangUp() { panic(http.ErrAbortHandler) }
