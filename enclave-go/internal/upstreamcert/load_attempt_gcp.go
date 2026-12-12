//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package upstreamcert

import (
	"context"
	"net/http"
)

// RoundTripAttributed runs the usual transport with a private carrier.
// The returned fingerprint is nonempty only if this exact attempt also
// published its result to the caller's carrier. Reading the shared carrier
// after a reset could otherwise return a later attempt's certificate.
func (t *Transport) RoundTripAttributed(req *http.Request) (*http.Response, string, error) {
	publish, tracked := begin(req.Context())
	if !tracked {
		response, err := t.RoundTrip(req)
		return response, "", err
	}
	private := context.WithValue(req.Context(), contextKey{}, &carrier{})
	response, err := t.RoundTrip(req.WithContext(private))
	leaf, certain := FromContext(private)
	if !publish.finish(leaf, certain) {
		return response, "", err
	}
	return response, leaf, err
}

// WithAttemptCarrier shares just the attribution state from the operation.
// The private HTTP context receives neither caller traces nor other values.
func WithAttemptCarrier(ctx, operation context.Context) context.Context {
	if c := currentCarrier(operation); c != nil {
		return context.WithValue(ctx, contextKey{}, c)
	}
	return WithCarrier(ctx)
}
