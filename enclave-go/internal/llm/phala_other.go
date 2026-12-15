//go:build llm_multi && (!cloud_gcp || cloud_aws || cloud_azure)

package llm

import (
	"context"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func (*multiClient) invokePhalaEmbedding(context.Context, *qtypes.EmbeddingRequest, InvokeOptions) (*qtypes.EmbeddingResponse, error) {
	return nil, errPhalaACI
}
