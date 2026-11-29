//go:build cloud_gcp && llm_multi

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	tr "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func startGrowthAttempts(ctx context.Context, gateway *tr.Client) (context.Context, func(), error) {
	if os.Getenv("QUILL_GCP_MEASURED_SERVING_PROFILE") != "v1" {
		return ctx, func() {}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://metadata.google.internal/computeMetadata/v1/instance/id", nil)
	if err != nil {
		return ctx, nil, err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return ctx, nil, errors.New("growth source identity unavailable")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 21))
	id, parseErr := strconv.ParseUint(string(raw), 10, 64)
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Metadata-Flavor") != "Google" || parseErr != nil || id == 0 || strconv.FormatUint(id, 10) != string(raw) {
		return ctx, nil, errors.New("invalid growth source identity")
	}
	s := &attemptStream{instance: string(raw), source: attemptDigest("growth-source:" + string(raw) + ":" + newRequestLogID()), queue: make(chan tr.GrowthFrame, 4096)}
	work, cancel := context.WithCancel(context.Background())
	closing, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); s.run(work, gateway.DeliverGrowthAttempts, closing) }()
	stop := func() {
		close(closing)
		select {
		case <-done:
		case <-time.After(4 * time.Second):
		}
		cancel()
		<-done
	}
	return context.WithValue(ctx, attemptStreamKey{}, s), stop, nil
}
