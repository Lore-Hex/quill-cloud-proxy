//go:build !linux

package llm

import "context"

func runConfAIVerifier(context.Context) ([]byte, error) { return nil, errConfAI }
