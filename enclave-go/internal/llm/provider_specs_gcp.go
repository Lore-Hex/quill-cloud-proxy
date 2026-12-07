//go:build cloud_gcp && !cloud_aws && !cloud_azure

package llm

import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"

func compiledEgressSpecs() []directproviders.Spec { return directproviders.GCP() }
