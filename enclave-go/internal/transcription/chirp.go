package transcription

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
)

func transcribeChirp(ctx context.Context, client *http.Client, tokenSource func(context.Context) (string, error), req *Request, spec Spec) (map[string]any, error) {
	if !req.batchOptionsAllowed() || req.AudioFormat != "wav" || req.DurationMS < 1 || req.DurationMS > 59000 {
		return nil, errors.New("unsupported Chirp input")
	}
	token, err := tokenSource(ctx)
	if err != nil || token == "" {
		return nil, errors.New("Speech workload token unavailable")
	}
	data, err := json.Marshal(map[string]any{"config": map[string]any{"model": spec.Upstream, "languageCodes": []string{"auto"}, "autoDecodingConfig": struct{}{}}, "content": req.Audio})
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", spec.URL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(r)
	if err != nil {
		return nil, errors.New("transcription transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, &ProviderError{resp.StatusCode}
	}
	const limit = 4 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var wire struct {
		Metadata struct{ TotalBilledDuration string }
		Results  []struct {
			Alternatives []struct{ Transcript *string }
		}
	}
	if err != nil || len(b) > limit || decide.CheckNoDuplicateKeys(b) != nil || json.Unmarshal(b, &wire) != nil || wire.Metadata.TotalBilledDuration != strconv.Itoa(req.WholeSeconds())+"s" {
		return nil, errors.New("missing or conflicting Speech billing meter")
	}
	lines := make([]string, 0, len(wire.Results))
	for _, res := range wire.Results {
		if len(res.Alternatives) == 0 || res.Alternatives[0].Transcript == nil {
			return nil, errors.New("invalid Speech transcript")
		}
		lines = append(lines, strings.TrimSpace(*res.Alternatives[0].Transcript))
	}
	return map[string]any{"text": strings.Join(lines, " ")}, nil
}
