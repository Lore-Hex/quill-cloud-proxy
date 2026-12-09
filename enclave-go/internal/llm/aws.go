//go:build llm_bedrock

// AWS Bedrock provider. Selected with `-tags llm_bedrock`. Bedrock only
// makes sense from inside an AWS-account-attested workload (the
// PCR0-bound KMS condition is the property), so it implicitly assumes
// `cloud_aws` is also set — the build will fail otherwise because
// internal/bedrock relies on internal/vsockhttp which is `cloud_aws`-tagged.
//
// Thin wrapper over internal/bedrock so the existing AWS-specific
// implementation (SigV4 auth, vsock-tunneled HTTP transport, cross-region
// inference profile IDs, AWS event-stream unwrapping) lives in one place
// without disturbing the working code.
package llm

import (
	"context"
	"fmt"
	"io"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/bedrock"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type awsClient struct {
	br *bedrock.Client
}

func (c *awsClient) CanDispatchPrepaid(provider string) bool {
	return c != nil && c.br != nil && normalizeDirectProvider(provider) == "amazon-bedrock"
}

func (c *awsClient) InvokeStreaming(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	out io.Writer,
	options ...InvokeOptions,
) error {
	if err := rejectFixedProviderPrivate(ctx, req, "amazon-bedrock", firstOptions(options)); err != nil {
		return err
	}
	if req != nil && req.Response != nil && req.Response.NativeCustom != nil {
		return responsesInputError("native custom tools on a Bedrock-only client")
	}
	if handled, err := invokeBYOKStreaming(ctx, req, body, out, firstOptions(options)); handled {
		return err
	}
	id, ok := bedrock.MapModel(req.Model)
	if !ok {
		return fmt.Errorf("llm/aws: unknown model: %s", req.Model)
	}
	converted, err := anthropicBodyWithFetchedImages(ctx, body)
	if err != nil {
		return err
	}
	return c.br.InvokeStreaming(ctx, id, anthropicChatReasoningBody(req.Model, req, converted), out)
}

func New(boot *qtypes.BootstrapData) Client {
	return &awsClient{br: bedrock.New(boot)}
}
