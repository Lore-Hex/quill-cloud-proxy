// Package asyncjob defines the acknowledgement boundary for paid provider jobs.
package asyncjob

import (
	"errors"
	"fmt"
	"net/http"
)

// Unconfirmed means a paid create may have reached the provider. It is not
// permission to send another create or to settle on an estimated receipt.
var Unconfirmed = errors.New("provider submission was not confirmed")

// SubmissionError classifies the response to a create, not a status lookup.
// A transport error, malformed 2xx, timeout, conflict, or proxy 5xx is
// compatible with the provider having already started the job.
func SubmissionError(err error, status int) error {
	if err == nil {
		return nil
	}
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusPaymentRequired,
		http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed,
		http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType,
		http.StatusUnprocessableEntity, http.StatusTooManyRequests:
		return err
	}
	return fmt.Errorf("%w: %w", Unconfirmed, err)
}
