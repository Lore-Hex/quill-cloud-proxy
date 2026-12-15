//go:build !linux

package llm

import "context"

func runConfAIVerifier(context.Context, string) ([]byte, error) { return nil, errConfAI }
