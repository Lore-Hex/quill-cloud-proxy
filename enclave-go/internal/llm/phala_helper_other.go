//go:build !linux && llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package llm

import "context"

func runPhalaVerifier(context.Context, []byte) ([]byte, error) { return nil, errPhalaACI }
