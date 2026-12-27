//go:build linux && amd64 && cloud_gcp && llm_multi

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Only run in an isolated c3-standard-4 test image with the test binary at
// /quill-enclave and the release worker and weights. No production credentials.
func TestPeanutIsolatedGateway(t *testing.T) {
	if os.Getenv("TEST_PEANUT_GATEWAY") != "1" {
		t.Skip("isolated image only")
	}
	llm.ConfigurePeanut()
	if err := configureMeasuredServingProfile(); err != nil {
		t.Fatal(err)
	}
	if runtime.NumCPU() != 2 || runtime.GOMAXPROCS(0) != 2 {
		t.Fatal("CPU reservation not effective")
	}
	for _, tc := range []struct{ model, native, endpoint string }{
		{trustedrouter.PeanutModel, trustedrouter.PeanutNative, trustedrouter.PeanutEndpoint},
		{trustedrouter.WalnutModel, trustedrouter.WalnutNative, trustedrouter.WalnutEndpoint},
	} {
		t.Run(tc.model, func(t *testing.T) { checkLocalGateway(t, tc.model, tc.native, tc.endpoint) })
	}
}

func checkLocalGateway(t *testing.T, model, native, endpoint string) {
	var auths, settles atomic.Int32
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			fmt.Fprintf(w, `{"data":{"authorization_id":"auth_%d","workspace_id":"ws_1","api_key_hash":"key_1","model":"%s","upstream_model":"%s","endpoint_id":"%s","provider":"trustedrouter","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`, auths.Add(1), model, native, endpoint)
		case "/internal/gateway/settle":
			fmt.Fprintf(w, `{"data":{"settled":true,"generation_id":"gen_%d","cost_microdollars":1,"model":"%s","provider":"trustedrouter","region":"us-central1"}}`, settles.Add(1), model)
		default:
			w.WriteHeader(400)
		}
	}))
	defer cp.Close()
	tr := trustedrouter.New(cp.URL, "fixture", cp.Client())
	certs := httptest.NewTLSServer(http.NotFoundHandler())
	defer certs.Close()
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: certs.TLS.Certificates, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	driver := llm.New(&types.BootstrapData{})
	registry := auth.New(nil)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveOne(t.Context(), conn, registry, driver, nil, nil, tr, nil)
		}
	}()
	client := certs.Client()
	client.Timeout = 20 * time.Second
	for i, stream := range []bool{false, true} {
		data := fmt.Sprintf(`{"model":"%s","max_tokens":64,"stream":%t,"messages":[{"role":"user","content":"Once upon a time"}],"provider":{"only":["hixtube"],"min_privacy":"trusted","allow_fallbacks":false,"data_collection":"deny"}}`, model, stream)
		if stream {
			data = strings.TrimSuffix(data, "}") + `,"stream_options":{"include_usage":true}}`
		}
		req, err := http.NewRequest("POST", "https://"+ln.Addr().String()+"/v1/chat/completions", strings.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", fmt.Sprintf("Bearer synthetic-%d", i))
		req.Header.Set("Content-Type", "application/json")
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			t.Fatalf("gateway HTTP %d", resp.StatusCode)
		}
		first := time.Duration(0)
		pieces, in, out := 0, 0, 0
		ended, done := false, false
		consume := func(raw []byte) {
			var f struct {
				Model   string
				Choices []struct {
					Delta, Message struct{ Content string }
					Finish         string `json:"finish_reason"`
				}
				Usage struct {
					In  int `json:"prompt_tokens"`
					Out int `json:"completion_tokens"`
				}
			}
			if json.Unmarshal(raw, &f) != nil || (f.Model != "" && f.Model != model) {
				t.Fatal("invalid model or frame")
			}
			if f.Usage.In > 0 {
				in = f.Usage.In
				out = f.Usage.Out
			}
			for _, choice := range f.Choices {
				if choice.Delta.Content != "" || choice.Message.Content != "" {
					if first == 0 {
						first = time.Since(start)
					}
					pieces++
				}
				if choice.Finish == "length" || choice.Finish == "stop" {
					ended = true
				}
			}
		}
		if stream {
			scanner := bufio.NewScanner(resp.Body)
			for scanner.Scan() {
				line := scanner.Bytes()
				if !bytes.HasPrefix(line, []byte("data:")) {
					continue
				}
				payload := bytes.TrimSpace(line[5:])
				if string(payload) == "[DONE]" {
					done = true
					break
				}
				consume(payload)
			}
			if scanner.Err() != nil {
				t.Fatal("stream read failed")
			}
		} else {
			payload, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal("response read failed")
			}
			consume(payload)
			done = true
		}
		resp.Body.Close()
		t.Logf("local stream=%t ticks=%d in=%d out=%d first=%v total=%v end=%t done=%t", stream, pieces, in, out, first, time.Since(start), ended, done)
		if !done || !ended || in < 1 || out < 1 || out > 64 || pieces < 1 || stream && out > 1 && pieces < 2 {
			t.Fatal("invalid result")
		}
	}
	if auths.Load() != 2 || settles.Load() != 2 {
		t.Fatal("request accounting mismatch")
	}
}
