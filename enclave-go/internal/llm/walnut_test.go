//go:build llm_multi

package llm

import (
	"errors"
	"io"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

func TestWalnutDispatch(t *testing.T) {
	req, p := peanutExample()
	req.Model = trustedrouter.WalnutModel
	req.Provider = &qtypes.ProviderRouting{Only: []string{"hixtube"}}
	o := p
	o.Model, o.UpstreamModel, o.EndpointID = req.Model, trustedrouter.WalnutNative, trustedrouter.WalnutEndpoint
	orig, origW := peanutEnabled, walnutEnabled
	defer func() { peanutEnabled, walnutEnabled = orig, origW }()
	peanutEnabled, walnutEnabled = true, false
	m := &multiClient{}
	call := func(a InvokeOptions) error { return m.InvokeStreaming(t.Context(), req, nil, io.Discard, a) }
	if !errors.Is(call(o), errPeanut) {
		t.Fatal("missing Walnut assets must fail closed")
	}
	walnutEnabled = true
	peanutSlot <- struct{}{}
	defer func() { <-peanutSlot }()
	var busy *upstreamerror.Error
	if !errors.As(call(o), &busy) || busy.Status != 429 {
		t.Fatal("must share Peanut slot")
	}
	rejected := func(a InvokeOptions) bool {
		err := call(a)
		return err != nil && !errors.As(err, &busy) && errors.Is(invokePeanut(t.Context(), req, io.Discard, a), errPeanut)
	}
	if !rejected(p) {
		t.Fatal("crossed models")
	}
	for _, mutate := range []func(*InvokeOptions){
		func(a *InvokeOptions) { a.ProviderAPIKey = "not-a-credential" },
		func(a *InvokeOptions) { a.Provider = "hixtube" },
		func(a *InvokeOptions) { a.UpstreamModel = p.UpstreamModel },
		func(a *InvokeOptions) { a.EndpointID = p.EndpointID },
		func(a *InvokeOptions) { a.UsageType = "BYOK" },
	} {
		a := o
		mutate(&a)
		if !rejected(a) {
			t.Fatal("accepted mixed dispatch")
		}
	}
	req.Models = []string{p.Model}
	if !rejected(o) {
		t.Fatal("accepted fallback")
	}
}

func TestWalnutDirectTemplate(t *testing.T) {
	req, _ := peanutExample()
	req.Model = trustedrouter.WalnutModel
	data, limit, err := peanutInput(req)
	if err != nil || limit != 32 || string(data[8:]) != "<|system|>Reasoning effort: none<|end|><|user|>Once upon a time<|end|><|assistant|><think></think>" {
		t.Fatal("wrong template")
	}
	for _, marker := range []string{"<|end|>", "<think>", "</think>"} {
		req.Messages[0].Content = marker
		if _, _, err := peanutInput(req); !errors.Is(err, errPeanutInput) {
			t.Fatal("template injection")
		}
	}
}
