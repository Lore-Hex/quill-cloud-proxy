package llm

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const nearGLM = "z-ai/glm-5.3-flash"
const nearCloudHost = "cloud-api.near.ai"
const nearCloudAPI = "https://" + nearCloudHost + "/v1"

var errNearGateway = errors.New("llm/near-ai: verified transport unavailable")

// NearTransportFailure carries only a local helper exit status, never its output.
type NearTransportFailure int

func (NearTransportFailure) Error() string { return errNearGateway.Error() }
func (NearTransportFailure) Unwrap() error { return errNearGateway }

// NearFailureCode returns only the fixed stage from near-transport/main.go.
// Discard unrecognized exit codes, stderr and all partially buffered output.
func NearFailureCode(err error) string {
	var stage NearTransportFailure
	if !errors.As(err, &stage) {
		return ""
	}
	switch stage {
	case 20:
		return "near_verification"
	case 21:
		return "near_catalog"
	case 22:
		return "near_dispatch"
	case 23:
		return "near_rejected"
	case 24:
		return "near_unavailable"
	case 25:
		return "near_stream"
	case 26:
		return "near_envelope"
	case 27:
		return "near_receipt"
	}
	return ""
}

// The helper is packaged only in the GCP multi-provider image. There is no
// direct, BYOK or ordinary HTTP fallback for this deployment.
func (c *nearAIClient) invokeManaged(ctx context.Context, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, out io.Writer, options ...InvokeOptions) error {
	if req == nil || c.apiKey == "" {
		return errNearGateway
	}
	opt := firstOptions(options)
	if directModelID("near-ai", req.Model, opt.UpstreamModel) != nearGLM {
		if req.Model == nearGLM {
			return errNearGateway
		}
		return c.InvokeStreaming(ctx, req, body, out, options...)
	}
	if err := sendcheck.RefuseHelper(ctx); err != nil {
		return err
	}
	client := &http.Client{Transport: nearGatewayTransport{}}
	return invokeOpenAICompatibleStreamingWithClient(ctx, client, "near-ai", nearCloudAPI, c.apiKey, req, body, out, nearGLM, opt.ProviderCacheScope)
}

type nearGatewayTransport struct{}

// Bound process fan-out as well as both directions of the private pipe.
var nearSlots = make(chan struct{}, 4)

func (nearGatewayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body == nil {
		return nil, errNearGateway
	}
	defer req.Body.Close()
	if err := sendcheck.RefuseHelper(req.Context()); err != nil {
		return nil, err
	}
	if req.Method != http.MethodPost || req.URL == nil || req.URL.String() != nearCloudAPI+"/chat/completions" || (req.Host != "" && req.Host != "cloud-api.near.ai") || req.Response != nil || len(req.Trailer) > 0 {
		return nil, errNearGateway
	}
	key, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok || key == "" || len(key) > 8000 || strings.ContainsAny(key, " \r\n\t") {
		return nil, errNearGateway
	}
	select {
	case nearSlots <- struct{}{}:
		defer func() { <-nearSlots }()
	default:
		return nil, errNearGateway
	}
	const maxBody = 8 << 20
	data, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil || len(data) > maxBody {
		return nil, errNearGateway
	}
	cmd := exec.CommandContext(req.Context(), "/near-transport")
	cmd.Env = []string{"GOMAXPROCS=2", "GOMEMLIMIT=192MiB"}
	cmd.Stdin = io.MultiReader(strings.NewReader(key+"\n"), bytes.NewReader(data))
	cmd.WaitDelay = time.Second
	// Never relay helper diagnostics or partially written output.
	var response bytes.Buffer
	cmd.Stdout = &nearLimitedOutput{dest: &response}
	if err := cmd.Run(); err != nil || response.Len() == 0 {
		var exit *exec.ExitError
		if errors.As(err, &exit) && req.Context().Err() == nil {
			return nil, NearTransportFailure(exit.ExitCode())
		}
		return nil, errNearGateway
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Request: req, Body: io.NopCloser(&response)}, nil
}

type nearLimitedOutput struct{ dest *bytes.Buffer }

func (out *nearLimitedOutput) Write(b []byte) (int, error) {
	if len(b) > (32<<20)-out.dest.Len() {
		return 0, errNearGateway
	}
	return out.dest.Write(b)
}
