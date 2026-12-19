// A single-use transport. The enclave hands it one managed request over stdin.
// Neither credentials nor cleartext provider errors belong in argv or stderr.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	near "github.com/nearai/inference-sdk/go"
)

const (
	maxRequest  = 8 << 20
	maxResponse = 32 << 20
)

type session interface {
	http.RoundTripper
	VerifyResponse(context.Context, string) (near.VerifiedCompletionResult, error)
}

func streamID(data []byte) (string, error) {
	var id string
	var done, finished, usage bool
	lines := bufio.NewScanner(bytes.NewReader(data))
	lines.Buffer(nil, 4<<20)
	for lines.Scan() {
		line := bytes.TrimSpace(lines.Bytes())
		if len(line) == 0 {
			continue
		}
		if done || !bytes.HasPrefix(line, []byte("data:")) {
			return "", refused
		}
		value := bytes.TrimSpace(line[5:])
		if bytes.Equal(value, []byte("[DONE]")) {
			done = true
			continue
		}
		var event struct {
			ID, Model string
			Error     json.RawMessage
			Choices   []struct {
				Finish string `json:"finish_reason"`
			}
			Usage *struct {
				Input  int `json:"prompt_tokens"`
				Output int `json:"completion_tokens"`
				Total  int `json:"total_tokens"`
			}
		}
		if json.Unmarshal(value, &event) != nil || len(event.Error) > 0 || event.Model != model || event.ID == "" || (id != "" && event.ID != id) {
			return "", refused
		}
		id = event.ID
		for _, c := range event.Choices {
			if finished {
				return "", refused
			}
			if c.Finish != "" {
				finished = true
			}
		}
		if u := event.Usage; u != nil && u.Input > 0 && u.Output >= 0 && u.Total >= u.Input && u.Total-u.Input == u.Output {
			usage = true
		}
	}
	if lines.Err() != nil || !done || !finished || !usage {
		return "", refused
	}
	return id, nil
}

func invoke(ctx context.Context, c session, body []byte) ([]byte, error) {
	var req struct {
		Model     string
		Stream    bool
		CacheSalt string `json:"cache_salt"`
	}
	// The v4 proxy combines this encrypted inner salt with NEAR's namespace.
	// Our Cloud account alone cannot separate TrustedRouter workspaces.
	if len(body) > maxRequest || json.Unmarshal(body, &req) != nil || req.Model != model || !req.Stream || len(req.CacheSalt) != 64 {
		return nil, refused
	}
	if _, err := hex.DecodeString(req.CacheSalt); err != nil {
		return nil, refused
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "text/event-stream")
	request.GetBody = nil
	resp, err := c.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, refused
	}
	// Never expose a partial or unsigned answer. The provider signs the full
	// encrypted wire stream, so keep the decoded events private until EOF.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse {
		return nil, refused
	}
	id, err := streamID(data)
	if err != nil {
		return nil, err
	}
	proof, err := c.VerifyResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if proof.ID != id || proof.SignatureKind != "provider_tee" || len(proof.Attestations) != 1 || proof.Attestations[0].Deployment.RuntimeMeasurements.ComposeHash != worker || ctx.Err() != nil {
		return nil, refused
	}
	return data, nil
}

func run(ctx context.Context, in io.Reader, out io.Writer) error {
	reader := bufio.NewReaderSize(in, 8192)
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) < 2 || strings.ContainsAny(string(line[:len(line)-1]), " \t\r") {
		return refused
	}
	key := string(line[:len(line)-1])
	data, err := io.ReadAll(io.LimitReader(reader, maxRequest+1))
	if err != nil || len(data) > maxRequest {
		return refused
	}
	catalog, err := near.CreateDefaultGoldenMeasurementsVerifier()
	if err != nil {
		return err
	}
	c, err := near.NewInferenceClient(options(key, catalog))
	if err != nil {
		return err
	}
	defer c.Close()
	result, err := invoke(ctx, c, data)
	if err != nil {
		return err
	}
	_, err = out.Write(result)
	return err
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	err := run(ctx, os.Stdin, os.Stdout)
	cancel()
	if err != nil {
		var e *near.Error
		if errors.As(err, &e) && (strings.HasPrefix(e.Code, "provenance.") || strings.HasPrefix(e.Code, "policy.")) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
