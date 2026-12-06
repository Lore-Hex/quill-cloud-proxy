package main

import (
	"errors"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// Orchestration subcalls (synth, combo, advisor, subagent, web search) are
// each authorized on their own, so a private-proxy or custom model can serve
// one step of an otherwise public run. That step's routed model, provider and
// endpoint stay in fusionCallResult, settlement and logs. Every public copy of
// the step goes through these helpers, keyed on the step's own authorization.

// hiddenUpstreamErrorMessage is the public text of a provider failure on a
// route that hides what serves it, as providerErrorBody already writes.
const hiddenUpstreamErrorMessage = "upstream provider error"

// publicCallModel returns model, the name a caller would publish for item,
// unless item's route hides what serves it; then it is hiddenRouteModel.
func publicCallModel(item fusionCallResult, model string) string {
	if hidesUpstreamIdentity(item.Authorization) {
		return hiddenRouteModel(item.Authorization)
	}
	return model
}

// redactHiddenCallDetail rewrites a subcall's public detail when its route
// hides what serves it: the public model name, provider "trustedrouter", and
// no endpoint, rescue model or nested orchestration detail.
func redactHiddenCallDetail(detail map[string]any, authorization *trustedrouter.Authorization) {
	if !hidesUpstreamIdentity(authorization) {
		return
	}
	if model := hiddenRouteModel(authorization); model != "" {
		detail["model"] = model
	} else {
		delete(detail, "model")
	}
	detail["provider"] = "trustedrouter"
	delete(detail, "endpoint")
	delete(detail, "overthinking_model")
	delete(detail, "orchestration")
}

// hiddenUpstreamError marks a provider failure from a subcall whose route
// hides what serves it. Error and Unwrap are unchanged, so classification,
// retries and logs see the original error; public writers redact it.
type hiddenUpstreamError struct{ err error }

func (e *hiddenUpstreamError) Error() string { return e.err.Error() }
func (e *hiddenUpstreamError) Unwrap() error { return e.err }

func markHiddenUpstreamError(err error, authorization *trustedrouter.Authorization) error {
	if err == nil || !hidesUpstreamIdentity(authorization) || errorHidesUpstream(err) {
		return err
	}
	return &hiddenUpstreamError{err: err}
}

func errorHidesUpstream(err error) bool {
	var hidden *hiddenUpstreamError
	return errors.As(err, &hidden)
}

// publicOrchestrationErrorMessage is message unless err is a hidden route's
// provider failure; a caller's own input error keeps its message.
func publicOrchestrationErrorMessage(message string, err error) string {
	if errorHidesUpstream(err) && !isClientInputError(err) {
		return hiddenUpstreamErrorMessage
	}
	return message
}

func publicOrchestrationErrorText(err error) string {
	if err == nil {
		return ""
	}
	return publicOrchestrationErrorMessage(err.Error(), err)
}
