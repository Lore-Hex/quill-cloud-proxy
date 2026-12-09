package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
)

const googleDecisionModel = "google/gemini-decision-1"
const googleDecisionHost = "google-ai-studio"
const googleDecisionURL = "https://generativelanguage.googleapis.com/v1beta/decisions"

func invokeGoogleDecision(ctx context.Context, httpc *http.Client, apiKey string, req *DecideRequest) (*DecideResponse, error) {
	// Treat structured state as text, not Google media blocks or request options.
	state := bytes.TrimSpace(req.State)
	input := string(state)
	if !json.Valid(state) {
		return nil, &DecideError{Provider: googleDecisionHost, Class: DecideErrConfig}
	}
	if state[0] == '"' {
		if err := json.Unmarshal(state, &input); err != nil {
			return nil, &DecideError{Provider: googleDecisionHost, Class: DecideErrConfig}
		}
	}
	questions := make(map[string]decide.Question, len(req.Questions))
	for id, q := range req.Questions {
		if q.Type == decide.TypeBoolean {
			q.Type = typeSafeBoolean
			// Google's boolean rubric uses true_description/false_description;
			// the public API uses true/false. Keep omitted sides omitted.
			if len(q.Criteria) != 0 {
				var sides map[string]string
				if json.Unmarshal(q.Criteria, &sides) != nil {
					return nil, &DecideError{Provider: googleDecisionHost, Class: DecideErrConfig}
				}
				rubric := make(map[string]string, len(sides))
				for side, description := range sides {
					if side != "true" && side != "false" {
						return nil, &DecideError{Provider: googleDecisionHost, Class: DecideErrConfig}
					}
					rubric[side+"_description"] = description
				}
				q.Criteria = nil
				if len(rubric) > 0 {
					q.Criteria, _ = json.Marshal(rubric)
				}
			}
		}
		questions[id] = q
	}
	if httpc == nil {
		httpc = defaultHTTPClient()
	}
	scoped := *httpc
	scoped.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	raw, err := postDecideJSON(ctx, &scoped, googleDecisionHost, googleDecisionURL, apiKey, map[string]any{
		"model": "gemini-decision-1", "questions": questions, "input": input,
	})
	if err != nil {
		return nil, err
	}
	var result struct {
		Model   string                   `json:"model"`
		Answers map[string]decide.Answer `json:"answers"`
		Usage   struct {
			Input  *int `json:"total_input_tokens"`
			Output *int `json:"total_output_tokens"`
			Total  *int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := decodeDecideBody(googleDecisionHost, raw, &result); err != nil {
		return nil, err
	}
	invalid := &DecideError{Provider: googleDecisionHost, Class: DecideErrDecode}
	if (result.Model != "" && result.Model != "gemini-decision-1") || result.Usage.Input == nil ||
		*result.Usage.Input <= 0 || result.Usage.Output == nil || *result.Usage.Output != 0 ||
		(result.Usage.Total != nil && *result.Usage.Total != *result.Usage.Input) ||
		len(result.Answers) == 0 || len(result.Answers) != len(questions) {
		return nil, invalid
	}
	for id, a := range result.Answers {
		q, ok := questions[id]
		if !ok || a.Type != q.Type || a.Probability != nil {
			return nil, invalid
		}
		if a.Type == typeSafeBoolean {
			a.Type, a.Probability, a.Noul = decide.TypeBoolean, a.Noul, nil
			result.Answers[id] = a
		}
	}
	// serveHostedDecide runs the same strict per-question verification as other providers.
	return &DecideResponse{Answers: result.Answers, InputTokens: *result.Usage.Input}, nil
}
