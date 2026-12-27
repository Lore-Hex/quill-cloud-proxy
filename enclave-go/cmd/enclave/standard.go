package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// standardPathPrefix is the base path of the standard-only API: a client sets
// its base URL to https://<host>/v1/standard and calls the usual routes below
// it. Models whose refusals were removed are neither listed nor served there.
const standardPathPrefix = "/v1/standard/"

// oldStandardPathPrefix is the name the path had on its first day.
const oldStandardPathPrefix = "/v1/aligned/"

// standardRoute maps a path below the standard-only base to the route that
// serves it. It is an explicit list: a new API has to show that the rule
// reaches its model choice before it is offered here.
func standardRoute(method, path string) (route string, standard, ok bool) {
	rest, standard := strings.CutPrefix(path, standardPathPrefix)
	if !standard {
		rest, standard = strings.CutPrefix(path, oldStandardPathPrefix)
	}
	if !standard {
		return path, path == "/v1/standard" || path == "/v1/aligned", false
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

// filterStandardModels keeps the rows of a public model list that the control
// plane marks as standard, and in a routing pool's row the members it marks. A
// list without one such row is an error, never an empty or a complete list: it
// comes from a control plane without the mark.
func filterStandardModels(body []byte) ([]byte, error) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, err
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(envelope["data"], &rows); err != nil {
		return nil, err
	}
	kept := make([]json.RawMessage, 0, len(rows))
	standard := make(map[string]bool, len(rows))
	for _, row := range rows {
		var model struct {
			ID            string `json:"id"`
			TrustedRouter struct {
				Standard bool `json:"standard"`
			} `json:"trustedrouter"`
		}
		if err := json.Unmarshal(row, &model); err != nil {
			return nil, err
		}
		if model.TrustedRouter.Standard {
			kept = append(kept, row)
			standard[model.ID] = true
		}
	}
	if len(kept) == 0 {
		return nil, fmt.Errorf("model list marks no model as standard")
	}
	for i, row := range kept {
		var err error
		if kept[i], err = keepStandardMembers(row, standard); err != nil {
			return nil, err
		}
	}
	data, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	envelope["data"] = data
	return json.Marshal(envelope)
}

// keepStandardMembers drops the pool members that the standard list does not
// offer. Requests never reach them, so the list must not name them.
func keepStandardMembers(row json.RawMessage, standard map[string]bool) (json.RawMessage, error) {
	var model, details map[string]json.RawMessage
	if err := json.Unmarshal(row, &model); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(model["trustedrouter"], &details); err != nil {
		return nil, err
	}
	var members []string
	if raw, ok := details["auto_candidates"]; ok {
		if err := json.Unmarshal(raw, &members); err != nil {
			return nil, err
		}
	}
	if len(members) == 0 {
		return row, nil
	}
	members = slices.DeleteFunc(members, func(id string) bool { return !standard[id] })
	var err error
	if details["auto_candidates"], err = json.Marshal(members); err != nil {
		return nil, err
	}
	if model["trustedrouter"], err = json.Marshal(details); err != nil {
		return nil, err
	}
	return json.Marshal(model)
}
