//go:build cloud_gcp

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

const (
	sealingDrainURL        = "http://metadata.google.internal/computeMetadata/v1/instance/attributes/tr-sealing-drain"
	sealingDrainWait       = "55"
	sealingDrainTimeout    = 65 * time.Second
	sealingDrainBackoff    = 5 * time.Second
	sealingDrainBackoffMax = time.Minute
)

type sealingDrainHTTP interface {
	Do(*http.Request) (*http.Response, error)
}

// applySealingDrain is what a reading of the drain attribute does here. While
// a release has the attribute set, because it is about to replace this
// gateway, the keyring makes no epoch. The batch workers (nil when there are
// none) leave what they have not begun to other gateways (docs/design/batch-api.md,
// "When a release replaces a gateway", has the exceptions), but for two hours at
// most: that the instance's signed answer says it is draining is no word on them.
func applySealingDrain(keys *manager.Manager, workers *batch.Service) func(bool) {
	return func(draining bool) {
		keys.SetDraining(draining)
		if workers != nil {
			workers.SetDraining(draining)
		}
	}
}

// runSealingDrain follows only the compiled drain attribute. No response data
// is logged or exposed except the state applied through SetDraining.
func runSealingDrain(ctx context.Context, client sealingDrainHTTP, apply func(bool)) {
	etag := ""
	backoff := sealingDrainBackoff
	for ctx.Err() == nil {
		next, err := readSealingDrain(ctx, client, etag, apply)
		delay := sealingDrainBackoff
		if err != nil {
			delay = backoff
			backoff = min(2*backoff, sealingDrainBackoffMax)
		} else {
			etag = next
			backoff = sealingDrainBackoff
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// readSealingDrain recovers each read separately so a panic retains the last
// applied state and the reader resumes after its bounded error delay.
func readSealingDrain(ctx context.Context, client sealingDrainHTTP, etag string, apply func(bool)) (next string, err error) {
	defer func() {
		if recover() != nil {
			next = ""
			err = errors.New("custody: drain read panic")
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, sealingDrainTimeout)
	defer cancel()
	target := sealingDrainURL
	if etag != "" {
		target += "?wait_for_change=true&timeout_sec=" + sealingDrainWait + "&last_etag=" + url.QueryEscape(etag)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	closed := false
	defer func() {
		if !closed {
			_ = resp.Body.Close()
		}
	}()
	if resp.Header.Get("Metadata-Flavor") != "Google" {
		return "", errors.New("custody: drain metadata flavor")
	}
	draining := false
	switch resp.StatusCode {
	case http.StatusNotFound:
		next = ""
	case http.StatusOK:
		// Any present value drains. Read a bounded prefix to detect read errors.
		if _, err := io.ReadAll(io.LimitReader(resp.Body, 2)); err != nil {
			return "", err
		}
		draining = true
		next = resp.Header.Get("ETag")
		if len(next) > 256 {
			next = ""
		}
	default:
		return "", errors.New("custody: drain metadata status")
	}
	closed = true
	if err := resp.Body.Close(); err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	apply(draining)
	return next, nil
}

func startSealingDrain(ctx context.Context, apply func(bool)) {
	// An explicit transport has no environment-based proxy configuration.
	client := &http.Client{
		Transport:     &http.Transport{ResponseHeaderTimeout: sealingDrainTimeout},
		Timeout:       sealingDrainTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	go func() {
		defer client.CloseIdleConnections()
		runSealingDrain(ctx, client, apply)
	}()
}
