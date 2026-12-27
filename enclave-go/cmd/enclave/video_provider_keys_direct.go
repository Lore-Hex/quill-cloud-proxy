//go:build !cloud_aws

package main

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/video"
)

func videoProviderKeys(boot *types.BootstrapData) video.ProviderKeys {
	return video.ProviderKeys{
		Tencent:    boot.ProviderAPIKeys["tencent"],
		FALStandby: boot.FALStandbyKey, MiniMaxStandby: boot.MiniMaxStandbyKey,
		BytePlus: boot.ProviderAPIKeys["byteplus"],
		Venice:   boot.VeniceAPIKey, FAL: boot.ProviderAPIKeys["fal"], Google: boot.GeminiAPIKey,
		MiniMax: boot.MiniMaxAPIKey, XAI: boot.GrokAPIKey, Alibaba: boot.AlibabaAPIKey,
		AtlasCloud: boot.AtlasCloudAPIKey,
		LTX:        boot.LTXAPIKey, Runway: boot.RunwayAPIKey,
		Kling: boot.KlingAPIKey, Decart: boot.DecartAPIKey,
		VertexProject: vertexVideoProject(), VertexLocation: vertexVideoLocation(),
	}
}
