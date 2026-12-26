package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// alignedPathPrefix is the base path of the aligned-only API: a client sets
// its base URL to https://<host>/v1/aligned and calls the usual routes below
// it. Only models that keep their maker's safety training are listed and
// served there.
const alignedPathPrefix = "/v1/aligned/"

// alignedRoute maps a path below the aligned-only base to the route that
// serves it. It is an explicit list: a new API has to show that the rule
// reaches its model choice before it is offered here.
func alignedRoute(method, path string) (route string, aligned, ok bool) {
	rest, aligned := strings.CutPrefix(path, alignedPathPrefix)
	if !aligned {
		return path, path == strings.TrimSuffix(alignedPathPrefix, "/"), false
	}
	serves := "POST"
	switch route = "/v1/" + rest; route {
	case "/v1/models":
		serves = "GET"
	case "/v1/chat/completions", "/v1/responses", "/v1/messages":
	default:
		return path, true, false
	}
	if method == serves || method == "OPTIONS" {
		return route, true, true
	}
	return path, true, false
}

// filterAlignedModels keeps the rows of a public model list that the control
// plane marks as aligned. A list without one such row is an error, never an
// empty or a complete list: it comes from a control plane without the mark.
func filterAlignedModels(body []byte) ([]byte, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, err
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(envelope["data"], &rows); err != nil {
		return nil, err
	}
	kept := make([]json.RawMessage, 0, len(rows))
	for _, row := range rows {
		var model struct {
			TrustedRouter struct {
				Aligned bool `json:"aligned"`
			} `json:"trustedrouter"`
		}
		if err := json.Unmarshal(row, &model); err != nil {
			return nil, err
		}
		if model.TrustedRouter.Aligned {
			kept = append(kept, row)
		}
	}
	if len(kept) == 0 {
		return nil, fmt.Errorf("model list marks no model as aligned")
	}
	data, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	envelope["data"] = data
	return json.Marshal(envelope)
}
