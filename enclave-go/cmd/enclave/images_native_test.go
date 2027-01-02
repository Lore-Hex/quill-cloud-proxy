//go:build llm_multi

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/imagegen"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pictureroom"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/testutil/slowpicture"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type imageRoundTripFunc func(*http.Request) (*http.Response, error)

func (f imageRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestFixedPriceNativeImageRouteRejectsUpstreamModelMismatch(t *testing.T) {
	request, err := imagegen.Parse([]byte(`{"model":"black-forest-labs/flux-2-klein-4b","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nativeImageRequestForRoute(request, "flux-2-max"); err == nil {
		t.Fatal("fixed-price upstream mismatch must be rejected")
	}
	matched, err := nativeImageRequestForRoute(request, "flux-2-klein-4b")
	if err != nil || matched.Spec.UpstreamID != "flux-2-klein-4b" {
		t.Fatalf("matched route = %#v, err=%v", matched, err)
	}
}

func TestServeNativeXAIImageUsesFixedQuoteAndSettlesBeforeResponse(t *testing.T) {
	testNativeXAISettlement(t, false)
}

func TestServeNativeXAIImageSettlesDespiteClosedClient(t *testing.T) {
	testNativeXAISettlement(t, true)
}

func testNativeXAISettlement(t *testing.T, disconnected bool) {
	var mu sync.Mutex
	var settlements, refunds int
	var authorize, settle map[string]any
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Errorf("decode %s: %v", req.URL.Path, err)
			http.Error(w, "bad request", 400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/internal/gateway/authorize":
			authorize = body
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_xai_image","workspace_id":"ws_image","api_key_hash":"hash_image","model":"x-ai/grok-imagine-image-2.0","upstream_model":"grok-imagine-image-2.0","endpoint_id":"x-ai/grok-imagine-image-2.0@grok/prepaid","provider":"grok","usage_type":"Credits","additional_cost_reservation_microdollars":63300,"route_candidates":[{"endpoint_id":"x-ai/grok-imagine-image-2.0@grok/prepaid","model":"x-ai/grok-imagine-image-2.0","upstream_model":"grok-imagine-image-2.0","provider":"grok","usage_type":"Credits"}]}}`)
		case "/internal/gateway/settle":
			settlements++
			settle = body
			_, _ = io.WriteString(w, `{"data":{"generation_id":"gen_xai_image","cost_microdollars":63300,"cost":0.0633,"input_tokens":0,"output_tokens":0,"usage_type":"Credits","model":"x-ai/grok-imagine-image-2.0","provider":"grok","region":"us-central1","settled":true}}`)
		case "/internal/gateway/refund":
			refunds++
			_, _ = io.WriteString(w, `{"data":{"settled":true,"finalization_outcome":"refunded"}}`)
		default:
			http.Error(w, "unexpected path", 404)
		}
	}))
	defer control.Close()
	gateway := trustedrouter.New(control.URL, "internal", control.Client())

	var providerBody map[string]any
	providerClient := &http.Client{Transport: imageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://api.x.ai/v1/images/generations" {
			t.Fatalf("provider URL = %s", req.URL)
		}
		if req.Header.Get("Authorization") != "Bearer managed-xai" ||
			req.Header.Get("Idempotency-Key") != "native-xai-one" {
			t.Fatalf("provider headers = %#v", req.Header)
		}
		if err := json.NewDecoder(req.Body).Decode(&providerBody); err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(map[string]any{
			"created": 123,
			"data":    []map[string]any{{"b64_json": jpegBase64(t, 1024, 1024)}},
			"usage":   map[string]any{},
		})
		return &http.Response{
			StatusCode: 200, Header: make(http.Header),
			Body: io.NopCloser(bytes.NewReader(payload)),
		}, nil
	})}
	previous := imageProviderGateway
	imageProviderGateway = imagegen.NewRegistry(
		imagegen.ProviderKeys{XAI: "managed-xai"}, providerClient,
	)
	defer func() { imageProviderGateway = previous }()

	body := `{"model":"x-ai/grok-imagine-image-2.0","prompt":"private red panda","aspect_ratio":"1:1"}`
	request := fmt.Sprintf(
		"POST /v1/images HTTP/1.1\r\nHost: api.trustedrouter.com\r\nAuthorization: Bearer sk-secret\r\nIdempotency-Key: native-xai-one\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(body), body,
	)
	if disconnected {
		writer := &disconnectedImageWriter{}
		serveImages(t.Context(), writer, &imageTestLLM{}, []byte(body), gateway, "smoke", nil, "native-xai-one", requestAttributionHeaders{}, "req")
		mu.Lock()
		defer mu.Unlock()
		if writer.writes == 0 || settlements != 1 || refunds != 0 || settle["additional_cost_microdollars"] != float64(63_300) {
			t.Fatalf("writes=%d settled=%d refunds=%d usage=%v", writer.writes, settlements, refunds, settle)
		}
		return
	}
	conn := newScriptedConn(request, nil)
	serveOne(context.Background(), conn, auth.New(nil), &imageTestLLM{}, nil, nil, gateway, nil)

	head, responseBody := splitHTTPResponse(t, conn.writes.String())
	if !strings.Contains(head, "HTTP/1.1 200 OK") {
		t.Fatalf("response head = %s\n%s", head, responseBody)
	}
	var response struct {
		Data  []map[string]any `json:"data"`
		Usage map[string]any   `json:"usage"`
	}
	if err := json.Unmarshal([]byte(responseBody), &response); err != nil {
		t.Fatalf("decode response: %v\n%s", err, responseBody)
	}
	if !strings.Contains(head, "X-Generation-Id: gen_xai_image") || len(response.Data) != 1 || response.Data[0]["media_type"] != "image/jpeg" ||
		response.Usage["cost"] != 0.0633 {
		t.Fatalf("response = %#v", response)
	}
	mu.Lock()
	defer mu.Unlock()
	if authorize["additional_cost_reservation_microdollars"] != float64(63_300) ||
		authorize["route_type"] != "images" {
		t.Fatalf("authorize = %#v", authorize)
	}
	authorizeJSON, _ := json.Marshal(authorize)
	if bytes.Contains(authorizeJSON, []byte("private red panda")) {
		t.Fatalf("prompt leaked to authorization: %s", authorizeJSON)
	}
	if settle["additional_cost_microdollars"] != float64(63_300) ||
		settle["actual_output_tokens"] != float64(0) || settle["route_type"] != "images" {
		t.Fatalf("settle = %#v", settle)
	}
	if providerBody["quality"] != "medium" || providerBody["resolution"] != "1k" {
		t.Fatalf("provider body = %#v", providerBody)
	}
}

func TestServeNativeOpenAIImageSettlesTokenUsageBeforeCompletionStream(t *testing.T) {
	var mu sync.Mutex
	var authorize, settle map[string]any
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Errorf("decode %s: %v", req.URL.Path, err)
			http.Error(w, "bad request", 400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/internal/gateway/authorize":
			authorize = body
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_openai_image","workspace_id":"ws_image","api_key_hash":"hash_image","model":"openai/gpt-image-2","upstream_model":"gpt-image-2","endpoint_id":"openai/gpt-image-2@openai/prepaid","provider":"openai","usage_type":"Credits","route_candidates":[{"endpoint_id":"openai/gpt-image-2@openai/prepaid","model":"openai/gpt-image-2","upstream_model":"gpt-image-2","provider":"openai","usage_type":"Credits"}]}}`)
		case "/internal/gateway/settle":
			settle = body
			_, _ = io.WriteString(w, `{"data":{"generation_id":"gen_openai_image","cost_microdollars":2655,"cost":0.002655,"input_tokens":21,"output_tokens":85,"usage_type":"Credits","model":"openai/gpt-image-2","provider":"openai","region":"us-central1","settled":true}}`)
		case "/internal/gateway/refund":
			_, _ = io.WriteString(w, `{"data":{"settled":true,"finalization_outcome":"refunded"}}`)
		default:
			http.Error(w, "unexpected path", 404)
		}
	}))
	defer control.Close()
	gateway := trustedrouter.New(control.URL, "internal", control.Client())

	var providerBody map[string]any
	providerClient := &http.Client{Transport: imageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://api.openai.com/v1/images/generations" {
			t.Fatalf("provider URL = %s", req.URL)
		}
		if req.Header.Get("Authorization") != "Bearer managed-openai" ||
			req.Header.Get("Idempotency-Key") != "native-openai-one" {
			t.Fatalf("provider headers = %#v", req.Header)
		}
		if err := json.NewDecoder(req.Body).Decode(&providerBody); err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(map[string]any{
			"created": 456,
			"data":    []map[string]any{{"b64_json": jpegBase64(t, 1536, 864)}},
			"usage": map[string]any{
				"input_tokens": 21, "output_tokens": 85, "total_tokens": 106,
				"input_tokens_details": map[string]any{"text_tokens": 21, "image_tokens": 0, "cached_tokens": 10},
			},
		})
		return &http.Response{
			StatusCode: 200, Header: make(http.Header),
			Body: io.NopCloser(bytes.NewReader(payload)),
		}, nil
	})}
	previous := imageProviderGateway
	imageProviderGateway = imagegen.NewRegistry(
		imagegen.ProviderKeys{OpenAI: "managed-openai"}, providerClient,
	)
	defer func() { imageProviderGateway = previous }()

	body := `{"model":"openai/gpt-image-2","prompt":"private red panda","aspect_ratio":"16:9","quality":"low","output_format":"jpeg","output_compression":70,"stream":true}`
	request := fmt.Sprintf(
		"POST /v1/images HTTP/1.1\r\nHost: api.trustedrouter.com\r\nAuthorization: Bearer sk-secret\r\nIdempotency-Key: native-openai-one\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(body), body,
	)
	conn := newScriptedConn(request, nil)
	serveOne(context.Background(), conn, auth.New(nil), &imageTestLLM{}, nil, nil, gateway, nil)

	head, responseBody := splitHTTPResponse(t, conn.writes.String())
	if !strings.Contains(head, "HTTP/1.1 200 OK") ||
		!strings.Contains(head, "Content-Type: text/event-stream") {
		t.Fatalf("response head = %s\n%s", head, responseBody)
	}
	if !strings.Contains(responseBody, `"type":"image_generation.completed"`) ||
		!strings.Contains(responseBody, "data: [DONE]") ||
		!strings.Contains(responseBody, `"cost":0.002655`) {
		t.Fatalf("stream body = %s", responseBody)
	}
	mu.Lock()
	defer mu.Unlock()
	if authorize["additional_cost_reservation_microdollars"] != nil ||
		authorize["route_type"] != "images" || authorize["max_tokens"] != float64(8_000) {
		t.Fatalf("authorize = %#v", authorize)
	}
	if settle["actual_input_tokens"] != float64(21) ||
		settle["cache_read_input_tokens"] != float64(10) ||
		settle["actual_output_tokens"] != float64(85) ||
		settle["additional_cost_microdollars"] != nil || settle["streamed"] != true {
		t.Fatalf("settle = %#v", settle)
	}
	if providerBody["size"] != "1536x864" || providerBody["quality"] != "low" ||
		providerBody["output_format"] != "jpeg" || providerBody["output_compression"] != float64(70) {
		t.Fatalf("provider body = %#v", providerBody)
	}
}

// Nothing the gateway logs leaves the enclave, so the refund must say why.
func TestNativeImageFailureSaysWhy(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		reason string
	}{
		"refused by code": {&imagegen.ProviderError{StatusCode: 403, Message: "private"}, "image_provider_http_403"},
		"refused content": {&imagegen.ProviderError{StatusCode: 400, Message: "private", Reason: imagegen.ReasonJobRefused}, "image_provider_job_refused"},
		"lost job":        {fmt.Errorf("private: %w", &imagegen.ProviderError{StatusCode: 502, Reason: imagegen.ReasonJobMissing}), "image_provider_job_missing"},
		"anything else":   {errors.New("private"), "image_provider_error"},
	} {
		if got := imageFailureReason(tc.err); got != tc.reason {
			t.Errorf("%s: %q", name, got)
		}
	}

	var refund map[string]any
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_xai_image","workspace_id":"ws_image","api_key_hash":"hash_image","model":"x-ai/grok-imagine-image-2.0","upstream_model":"grok-imagine-image-2.0","endpoint_id":"x-ai/grok-imagine-image-2.0@grok/prepaid","provider":"grok","usage_type":"Credits","additional_cost_reservation_microdollars":63300,"route_candidates":[{"endpoint_id":"x-ai/grok-imagine-image-2.0@grok/prepaid","model":"x-ai/grok-imagine-image-2.0","upstream_model":"grok-imagine-image-2.0","provider":"grok","usage_type":"Credits"}]}}`)
		case "/internal/gateway/refund":
			if err := json.NewDecoder(req.Body).Decode(&refund); err != nil {
				t.Error(err)
			}
			_, _ = io.WriteString(w, `{"data":{"settled":true,"finalization_outcome":"refunded"}}`)
		default:
			t.Errorf("unexpected path %s", req.URL.Path)
		}
	}))
	defer control.Close()
	previous := imageProviderGateway
	imageProviderGateway = imagegen.NewRegistry(imagegen.ProviderKeys{XAI: "managed-xai"}, &http.Client{Transport: imageRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 500, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"message":"private detail"}}`))}, nil
	})})
	defer func() { imageProviderGateway = previous }()
	var out bytes.Buffer
	serveImages(t.Context(), &out, &imageTestLLM{}, []byte(`{"model":"x-ai/grok-imagine-image-2.0","prompt":"red panda","aspect_ratio":"1:1"}`),
		trustedrouter.New(control.URL, "internal", control.Client()), "smoke", nil, "native-xai-one", requestAttributionHeaders{}, "req")
	if refund["error_type"] != "image_provider_http_500" || refund["error_status"] != float64(502) {
		t.Fatalf("refund = %#v", refund)
	}
	if !strings.HasPrefix(out.String(), "HTTP/1.1 502 ") || strings.Contains(out.String(), "private") {
		t.Fatalf("answer = %s", out.String())
	}
}

func TestRefusedImageIsTheCallersErrorAndRefunded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answer := func(body string) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		var refunds []map[string]any
		control := &http.Client{Transport: imageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/internal/gateway/authorize":
				return answer(`{"data":{"authorization_id":"auth_bfl_image","workspace_id":"ws_image","api_key_hash":"hash_image","model":"black-forest-labs/flux-2-max","upstream_model":"flux-2-max","endpoint_id":"black-forest-labs/flux-2-max@bfl/prepaid","provider":"bfl","usage_type":"Credits","additional_cost_reservation_microdollars":73850,"route_candidates":[{"endpoint_id":"black-forest-labs/flux-2-max@bfl/prepaid","model":"black-forest-labs/flux-2-max","upstream_model":"flux-2-max","provider":"bfl","usage_type":"Credits"}]}}`)
			case "/internal/gateway/refund":
				var refund map[string]any
				if err := json.NewDecoder(req.Body).Decode(&refund); err != nil {
					t.Error(err)
				}
				refunds = append(refunds, refund)
				return answer(`{"data":{"settled":true,"finalization_outcome":"refunded"}}`)
			}
			t.Errorf("unexpected %s %s", req.Method, req.URL)
			return answer(`{}`)
		})}
		previous := imageProviderGateway
		imageProviderGateway = imagegen.NewRegistry(imagegen.ProviderKeys{BFL: "managed-bfl"}, &http.Client{Transport: imageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodPost {
				return answer(`{"id":"job-one","polling_url":"https://api.bfl.ai/v1/get_result?id=job-one"}`)
			}
			return answer(`{"status":"Request Moderated","details":"private detail"}`)
		})})
		defer func() { imageProviderGateway = previous }()
		var out bytes.Buffer
		serveImages(t.Context(), &out, &imageTestLLM{}, []byte(`{"model":"black-forest-labs/flux-2-max","prompt":"red panda"}`),
			trustedrouter.New("http://127.0.0.1:1", "internal", control), "smoke", nil, "native-bfl-one", requestAttributionHeaders{}, "req")
		if len(refunds) != 1 || refunds[0]["error_type"] != "image_provider_job_refused" || refunds[0]["error_status"] != float64(400) {
			t.Errorf("refunds = %#v", refunds)
		}
		if got := out.String(); !strings.HasPrefix(got, "HTTP/1.1 400 ") || !strings.Contains(got, "refused this request under its content rules") || strings.Contains(got, "private") {
			t.Errorf("answer = %s", got)
		}
	})
}

func TestARefusedPictureToEditIsTheCallersErrorAndRefunded(t *testing.T) {
	previous := imageProviderGateway
	defer func() { imageProviderGateway = previous }()
	imageProviderGateway = imagegen.NewRegistry(imagegen.ProviderKeys{Decart: "one", Tencent: "two"}, &http.Client{Transport: imageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Errorf("the provider was asked: %s", req.URL)
		return nil, errors.New("no")
	})})
	picture := base64.StdEncoding.EncodeToString(slowpicture.JPEG(8, 8, pictureroom.MaxScans+1))
	for _, c := range []struct{ provider, native, size, held string }{
		{"decart", "lucy-image-2", `"resolution":"480p"`, "10550"},
		{"tencent", "hidream-image-o1-1.5-edit", `"aspect_ratio":"1:1"`, "900000"},
	} {
		t.Run(c.provider, func(t *testing.T) {
			model := c.provider + "/" + c.native
			endpoint := `"model":"` + model + `","upstream_model":"` + c.native + `","endpoint_id":"` + model + "@" + c.provider + `/prepaid","provider":"` + c.provider + `","usage_type":"Credits"`
			var refunds []map[string]any
			control := &http.Client{Transport: imageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				answer := `{"data":{"authorization_id":"auth_edit","workspace_id":"ws_image","api_key_hash":"hash_image",` + endpoint + `,"additional_cost_reservation_microdollars":` + c.held + `,"route_candidates":[{` + endpoint + `}]}}`
				switch req.URL.Path {
				case "/internal/gateway/authorize":
				case "/internal/gateway/refund":
					var refund map[string]any
					if err := json.NewDecoder(req.Body).Decode(&refund); err != nil {
						t.Error(err)
					}
					refunds = append(refunds, refund)
					answer = `{"data":{"settled":true,"finalization_outcome":"refunded"}}`
				default:
					t.Errorf("unexpected %s %s", req.Method, req.URL)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(answer))}, nil
			})}
			var out bytes.Buffer
			serveImages(t.Context(), &out, &imageTestLLM{}, []byte(`{"model":"`+model+`","prompt":"make it blue",`+c.size+`,"input_references":[{"type":"image_url","image_url":{"url":"data:image/jpeg;base64,`+picture+`"}}]}`),
				trustedrouter.New("http://127.0.0.1:1", "internal", control), "smoke", nil, "edit-one", requestAttributionHeaders{}, "req")
			if len(refunds) != 1 || refunds[0]["error_type"] != "client_error" || refunds[0]["error_status"] != float64(400) {
				t.Errorf("refunds = %#v", refunds)
			}
			if got := out.String(); !strings.HasPrefix(got, "HTTP/1.1 400 ") || !strings.Contains(got, `"source":"router"`) || !strings.Contains(got, "invalid image input") {
				t.Errorf("answer = %s", got)
			}
		})
	}
}

// The same picture from a provider is the provider's failure.
func TestARefusedPictureFromAProviderIsNotTheCallersError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // which asks for the job again and again
		answer := func(body string) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		previous := imageProviderGateway
		defer func() { imageProviderGateway = previous }()
		imageProviderGateway = imagegen.NewRegistry(imagegen.ProviderKeys{Krea: "one"}, &http.Client{Transport: imageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodPost {
				return answer(`{"job_id":"job-one","status":"queued"}`)
			}
			picture := base64.StdEncoding.EncodeToString(slowpicture.JPEG(1024, 1024, pictureroom.MaxScans+1))
			return answer(`{"job_id":"job-one","status":"completed","result":{"urls":[{"type":"model","url":"data:image/jpeg;base64,` + picture + `"}]}}`)
		})})
		const endpoint = `"model":"krea/krea-2-medium","upstream_model":"krea/krea-2/medium","endpoint_id":"krea/krea-2-medium@krea/prepaid","provider":"krea","usage_type":"Credits"`
		var refunds []map[string]any
		control := &http.Client{Transport: imageRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/internal/gateway/refund" {
				return answer(`{"data":{"authorization_id":"auth_krea","workspace_id":"ws_image","api_key_hash":"hash_image",` + endpoint + `,"additional_cost_reservation_microdollars":31650,"route_candidates":[{` + endpoint + `}]}}`)
			}
			var refund map[string]any
			if err := json.NewDecoder(req.Body).Decode(&refund); err != nil {
				t.Error(err)
			}
			refunds = append(refunds, refund)
			return answer(`{"data":{"settled":true,"finalization_outcome":"refunded"}}`)
		})}
		var out bytes.Buffer
		serveImages(t.Context(), &out, &imageTestLLM{}, []byte(`{"model":"krea/krea-2-medium","prompt":"cat"}`),
			trustedrouter.New("http://127.0.0.1:1", "internal", control), "smoke", nil, "krea-one", requestAttributionHeaders{}, "req")
		if len(refunds) != 1 || refunds[0]["error_type"] != "image_provider_error" || refunds[0]["error_status"] != float64(502) {
			t.Errorf("refunds = %#v", refunds)
		}
		if got := out.String(); !strings.HasPrefix(got, "HTTP/1.1 502 ") || !strings.Contains(got, `"source":"provider"`) {
			t.Errorf("answer = %s", got)
		}
	})
}
