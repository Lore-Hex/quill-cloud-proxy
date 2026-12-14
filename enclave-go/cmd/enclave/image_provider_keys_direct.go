//go:build !cloud_aws

package main

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/imagegen"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func imageProviderKeys(boot *types.BootstrapData) imagegen.ProviderKeys {
	return imagegen.ProviderKeys{
		AtlasCloud: boot.AtlasCloudAPIKey,
		Alibaba:    boot.AlibabaAPIKey,
		Tencent:    boot.ProviderAPIKeys["tencent"],
		BytePlus:   boot.ProviderAPIKeys["byteplus"],
		FALStandby: boot.FALStandbyKey,
		OpenAI:     boot.OpenAIAPIKey, XAI: boot.GrokAPIKey,
		Decart: boot.DecartAPIKey, Recraft: boot.RecraftAPIKey, BFL: boot.BFLAPIKey,
		Nscale:    boot.ProviderAPIKeys["nscale"],
		Krea:      boot.ProviderAPIKeys["krea"],
		FAL:       boot.ProviderAPIKeys["fal"],
		Riverflow: boot.ProviderAPIKeys["riverflow"],
	}
}
