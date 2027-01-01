package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/asyncjob"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/design"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

var juiceGateway *design.Juice

func newProductionJuice(key string) (*design.Juice, error) {
	client, err := llm.NewProviderHTTPClientFor(directproviders.JuiceBaseURL)
	if err != nil {
		return nil, err
	}
	return design.NewJuice(key, client.Transport)
}

type designRequest struct {
	Model  string `json:"model"`
	Prompt string `json:"prompt"`
}

func writeDesignJSON(w io.Writer, status int, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		writeError(w, 500, "invalid design response")
		return
	}
	writeJSONResponseWithHeaders(w, status, raw, map[string]string{"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
		"Content-Security-Policy": "sandbox; default-src 'none'; frame-ancestors 'none'"})
}

func designStatus(j *trustedrouter.DesignPurchase) map[string]any {
	status := j.Status
	switch status {
	case "reserved", "submitting", "settle_due", "refund_due":
		status = "pending"
	}
	out := map[string]any{"id": j.ID, "model": trustedrouter.DesignModel, "status": status, "polling_url": "/v1/designs/" + j.ID}
	if status == "completed" {
		out["artifacts_url"] = "/v1/designs/" + j.ID + "/artifacts"
		out["usage"] = map[string]any{"prompt_tokens": j.Prompt, "completion_tokens": j.Completion, "images_generated": j.Images, "cost_microdollars": j.Cost}
	}
	return out
}

func maybeServeDesign(ctx context.Context, w io.Writer, method, path string, body []byte, control *trustedrouter.Client, bearer, key string, repeated bool) bool {
	if path != "/v1/designs" && !strings.HasPrefix(path, "/v1/designs/") {
		return false
	}
	if juiceGateway == nil || control == nil || !control.Enabled() || trustedrouter.ConfidentialOnly(ctx) {
		writeOpenAIError(w, 503, "native design purchases unavailable on this gateway", "server_error", "design_unavailable", "")
		return true
	}
	if method == http.MethodPost && path == "/v1/designs" {
		var req designRequest
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if len(body) > 192<<10 || !utf8.Valid(body) || dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF ||
			req.Model != trustedrouter.DesignModel || !design.ValidPrompt(req.Prompt) ||
			key == "" || repeated {
			writeOpenAIError(w, 400, fmt.Sprintf("Supply one Idempotency-Key, the Juice model, and a nonempty prompt up to %d characters.", design.MaxPromptCharacters), "invalid_request_error", "invalid_design_request", "")
			return true
		}
		job, err := control.PurchaseDesign(ctx, bearer, key, paidJobFingerprint(bearer, req))
		if err != nil {
			writeGatewayAuthorizationError(w, err)
			return true
		}
		if job.Created {
			receipt, e := juiceGateway.Create(ctx, job.ID, req.Prompt)
			// Acknowledgements are saved even if the HTTP client has disconnected.
			// ObserveDesign sends metadata only, never prompt, HTML or an asset URL.
			if !errors.Is(e, asyncjob.Unconfirmed) {
				ack, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
				if next, recordErr := control.ObserveDesign(ack, job, receipt); recordErr == nil {
					job = next
				}
				cancel()
			}
		}
		writeDesignJSON(w, http.StatusAccepted, designStatus(job))
		return true
	}
	suffix := strings.TrimPrefix(path, "/v1/designs/")
	id, part, hasPart := strings.Cut(suffix, "/")
	if method != http.MethodGet || !trustedrouter.ValidDesignID(id) || (hasPart && part != "artifacts") {
		writeError(w, 404, "design route not found")
		return true
	}
	job, err := control.LookupDesign(ctx, bearer, id)
	if err != nil {
		writeGatewayAuthorizationError(w, err)
		return true
	}
	if part == "" {
		writeDesignJSON(w, 200, designStatus(job))
		return true
	}
	if job.Status != "completed" || job.ProviderID == "" {
		writeError(w, 409, "design artifacts are not ready")
		return true
	}
	receipt, err := juiceGateway.Retrieve(ctx, id, job.ProviderID, true)
	if err != nil || receipt.Status != "completed" || receipt.Artifacts == nil || receipt.Usage == nil ||
		*receipt.Usage.Prompt != int64(job.Prompt) || *receipt.Usage.Completion != int64(job.Completion) || *receipt.Usage.Images != int64(job.Images) {
		writeError(w, 502, "could not confirm paid design artifacts")
		return true
	}
	writeDesignJSON(w, 200, map[string]any{"id": id, "artifacts": receipt.Artifacts, "warnings": receipt.Warnings})
	return true
}

func advanceDesign(ctx context.Context, control *trustedrouter.Client, p *design.Juice, job *trustedrouter.DesignPurchase) error {
	switch job.Status {
	case "completed", "failed":
		return nil
	case "settle_due", "refund_due":
		return control.FinalizeDesign(ctx, job)
	}
	var r *design.Job
	var err error
	if job.ProviderID == "" {
		r, err = p.Recover(ctx, job.ID)
	} else {
		r, err = p.Retrieve(ctx, job.ID, job.ProviderID, false)
	}
	if err != nil {
		return err
	}
	updated, err := control.ObserveDesign(ctx, job, r)
	if err != nil {
		return err
	}
	return control.FinalizeDesign(ctx, updated)
}

func startDesignWorker(ctx context.Context, control *trustedrouter.Client, p *design.Juice) {
	if p == nil || control == nil || !control.Enabled() {
		return
	}
	go func() {
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			claim, cancel := context.WithTimeout(ctx, 8*time.Second)
			var jobs []trustedrouter.DesignPurchase
			err := panicguard.ErrInternal
			panicguard.Step("design_claim", "", func() { jobs, err = control.ClaimDesigns(claim) })
			cancel()
			if err != nil {
				fmt.Fprintln(os.Stderr, "enclave.design_claim_unavailable")
			}
			for i := range jobs {
				work, stop := context.WithTimeout(ctx, 40*time.Second)
				err := panicguard.ErrInternal
				panicguard.Step("design_poll", "", func() { err = advanceDesign(work, control, p, &jobs[i]) })
				if err != nil {
					fmt.Fprintf(os.Stderr, "enclave.design_reconcile_pending id=%s\n", jobs[i].ID)
				}
				stop()
			}
			if len(jobs) == 0 {
				timer.Reset(time.Minute)
			} else {
				timer.Reset(5 * time.Second)
			}
		}
	}()
}
