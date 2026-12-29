package main

import (
	"errors"
	"net/http"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Orchestration subcalls (synth, combo, advisor, subagent, web search) are
// each authorized on their own, so a private-proxy or custom model can serve
// one step of an otherwise public run. That step's routed model, provider and
// endpoint stay in fusionCallResult, settlement and logs. Every public copy of
// the step goes through these helpers, keyed on the step's own authorization.

// hiddenUpstreamErrorMessage is the public text of a provider failure on a
// route that hides what serves it, as providerErrorBody already writes.
const hiddenUpstreamErrorMessage = "upstream provider error"

// hiddenUpstreamErrorClass is the public class of such a failure: classes such
// as maple_response_invalid name the provider.
const hiddenUpstreamErrorClass = "upstream_error"

// publicAuthorization is the authorization whose visibility governs item's
// public copies: its own, unless item continues a step whose route hides
// what serves it.
func (item fusionCallResult) publicAuthorization() *trustedrouter.Authorization {
	if hidesUpstreamIdentity(item.InheritedVisibility) {
		return item.InheritedVisibility
	}
	return item.Authorization
}

// inheritHiddenVisibility makes call, which continues a step authorized as
// parent (a web-search continuation, an overthinking rescue, a hidden preset's
// final step), publish as that step does. Like markHiddenUpstreamError, the
// outermost hidden parent wins: a hidden preset whose final step is itself a
// hidden step's rescue publishes the preset's name. A public parent changes
// nothing. call is still billed and settled under its own authorization.
func inheritHiddenVisibility(call *fusionCallResult, parent *trustedrouter.Authorization) {
	if call != nil && hidesUpstreamIdentity(parent) {
		call.InheritedVisibility = parent
	}
}

// publicCallModel returns model, the name a caller would publish for item,
// unless item's route hides what serves it; then it is hiddenRouteModel.
func publicCallModel(item fusionCallResult, model string) string {
	if authorization := item.publicAuthorization(); hidesUpstreamIdentity(authorization) {
		return hiddenRouteModel(authorization)
	}
	return model
}

// orchestrationStepResponseModel is the response model of a run whose answer
// is step's (a selector's pick, a map-reduce reducer): the step's public name,
// or the caller's own model when that name is empty, as a hidden route with no
// public name of its own has. An orchestration model the caller named wins.
func orchestrationStepResponseModel(req *types.OpenAIChatRequest, step fusionCallResult, model string) string {
	responseModel := publicCallModel(step, model)
	if responseModel == "" && req != nil {
		responseModel = req.Model
	}
	return requestOrchestrationResponseModel(req, responseModel)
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
// hides what serves it, and carries that route's public model name. Error and
// Unwrap are unchanged, so classification, retries and logs see the original
// error; public writers redact it.
type hiddenUpstreamError struct {
	err   error
	model string
}

func (e *hiddenUpstreamError) Error() string { return e.err.Error() }
func (e *hiddenUpstreamError) Unwrap() error { return e.err }

// markHiddenUpstreamError marks err as a failure of authorization's route
// when that route hides what serves it. The outermost mark names the model
// published, so a step that continues or contains another marks over it.
func markHiddenUpstreamError(err error, authorization *trustedrouter.Authorization) error {
	if err == nil || !hidesUpstreamIdentity(authorization) {
		return err
	}
	model := hiddenRouteModel(authorization)
	var existing *hiddenUpstreamError
	if errors.As(err, &existing) && existing.model == model {
		return err
	}
	return &hiddenUpstreamError{err: err, model: model}
}

// hiddenPresetFailure is the status and the message for the failure of a preset
// that hides its models. It gives a reason only if the caller may not call any
// model, or if the time is up: the text of any other failure may name a model.
func hiddenPresetFailure(err error) (status int, message string) {
	if errors.Is(err, errAdvisorDeadline) {
		return errAdvisorDeadline.Status, errAdvisorDeadline.Message
	}
	status, message = statusFromControlPlaneError(err), "model request failed"
	var refusal *trustedrouter.ControlPlaneError
	if errors.As(err, &refusal) && refusesCaller(refusal) {
		message = messageFromControlPlaneError(err, message)
	}
	return status, message
}

// refusesCaller reports whether the control plane refused a call for the caller's
// key, credits or workspace. The text of such a refusal names no model.
func refusesCaller(refusal *trustedrouter.ControlPlaneError) bool {
	switch refusal.StatusCode {
	case http.StatusUnauthorized, http.StatusPaymentRequired:
		return true
	}
	switch refusal.Type { // "provider_rate_limited" is about a provider
	case "insufficient_scope", "key_window_limit_exceeded", "rate_limited":
		return true
	}
	switch refusal.Message {
	case "billing_paused", "Workspace billing is paused", "Workspace is unavailable", "API key is unavailable":
		return true
	}
	return false
}

// providerFailed reports whether err is the failure of a provider in a run, or says
// that no provider may be asked for now. The other failures of a run's call are the
// router's own, or those of the control plane, which may refuse a call or its bill,
// or give no reply.
func providerFailed(err error) bool {
	var call *orchestrationCallError
	var refunded *fusionRefundedProviderError
	_, paused := providerCircuitOpenFrom(err)
	return paused || errors.As(err, &call) || errors.As(err, &refunded)
}

func errorHidesUpstream(err error) bool {
	var hidden *hiddenUpstreamError
	return errors.As(err, &hidden)
}

// publicOrchestrationCallError is callErr as orchestration error events
// publish it. When err is marked hidden, it names only the hidden route's
// public model and provider "trustedrouter", and a provider failure gets the
// neutral class and text; a caller's own input error keeps both, as the
// event's error text does. callErr itself keeps the original values.
func publicOrchestrationCallError(err error, callErr *orchestrationCallError) orchestrationCallError {
	public := *callErr
	public.err = nil
	var hidden *hiddenUpstreamError
	if errors.As(err, &hidden) {
		public.AttemptedModel, public.Endpoint, public.Provider = hidden.model, "", "trustedrouter"
		if !isClientInputError(err) {
			public.ProviderErrorClass, public.ProviderErrorDetail = hiddenUpstreamErrorClass, hiddenUpstreamErrorMessage
		}
	}
	return public
}

// publicOrchestrationErrorClass is errorClass(err) unless err is a hidden
// route's provider failure; a caller's own input error keeps its class.
func publicOrchestrationErrorClass(err error) string {
	if errorHidesUpstream(err) && !isClientInputError(err) {
		return hiddenUpstreamErrorClass
	}
	return errorClass(err)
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
