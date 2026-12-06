package main

import (
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func authorizationResponseModel(fallback string, authorization *trustedrouter.Authorization) string {
	if authorization != nil {
		if modelID := strings.TrimSpace(authorization.ResponseModel); modelID != "" {
			return modelID
		}
	}
	return fallback
}

// hidesUpstreamIdentity reports routes whose replies must not name what
// serves them: private-proxy models (HidePublicMetadata) and custom models.
// Every public redaction keys on it, so neither kind can be half hidden.
func hidesUpstreamIdentity(authorization *trustedrouter.Authorization) bool {
	return authorization != nil && (authorization.HidePublicMetadata || authorization.CustomModel != nil)
}

// hiddenRouteModel is the only model name a hidden route publishes: the
// custom model's ID, the public response model, or the model the client
// asked for. It never falls back to the model that served the request.
func hiddenRouteModel(authorization *trustedrouter.Authorization) string {
	if authorization == nil {
		return ""
	}
	if authorization.CustomModel != nil {
		if modelID := strings.TrimSpace(authorization.CustomModel.ID); modelID != "" {
			return modelID
		}
	}
	return authorizationResponseModel(strings.TrimSpace(authorization.RequestedModel), authorization)
}

// publicResponseModel is the model name a reply carries: hiddenRouteModel on
// a route that hides what serves it, else the authorization's response model
// or fallback (the model the request names).
func publicResponseModel(fallback string, authorization *trustedrouter.Authorization) string {
	if hidesUpstreamIdentity(authorization) {
		if modelID := hiddenRouteModel(authorization); modelID != "" {
			return modelID
		}
	}
	return authorizationResponseModel(fallback, authorization)
}

func requestResponseModel(req *types.OpenAIChatRequest, fallback string) string {
	if req != nil {
		modelID := strings.TrimSpace(req.ResponseModel)
		if modelID != "" {
			return modelID
		}
	}
	return fallback
}

func requestOrchestrationResponseModel(req *types.OpenAIChatRequest, fallback string) string {
	if req == nil {
		return fallback
	}
	if modelID := strings.TrimSpace(req.ResponseModel); modelID != "" {
		return modelID
	}
	if modelID := strings.TrimSpace(req.Model); modelID != "" && isOrchestrationModel(modelID) {
		return modelID
	}
	return fallback
}
