package trustedrouter

import (
	"context"
	"testing"
	"time"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestConfidentialNeverUsesLocalSpendLeaseAdmission(t *testing.T) {
	ctx := WithConfidentialOnly(context.Background())
	client := &Client{}
	valid := &qtypes.OpenAIChatRequest{Provider: &qtypes.ProviderRouting{MinPrivacy: "confidential"}}
	if plan, err := client.PrepareSpendLeaseAdmission(ctx, "", valid, "chat.completions", time.Now()); plan != nil || err != nil {
		t.Fatalf("plan=%v err=%v", plan, err)
	}
	if _, err := client.PrepareSpendLeaseAdmission(ctx, "", &qtypes.OpenAIChatRequest{}, "chat.completions", time.Now()); err == nil {
		t.Fatal("lost policy not rejected")
	}
}

func TestConfidentialAIManagedTextRoute(t *testing.T) {
	const provider, model, native = "confidential-ai", "deepseek/deepseek-v4.1-flash-1017", "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	const next, nextNative = "deepseek/deepseek-v4.1-flash-1214", "deepseek-ai/DeepSeek-V4.1-Flash-1214"
	noFallback := false
	for _, tc := range []struct {
		floor, model, upstream, usage string
		want                          bool
	}{
		{"confidential", model, native, "Credits", wantConfidentialAI},
		{"confidential", next, nextNative, "Credits", wantConfidentialAI},
		{"confidential", model, nextNative, "Credits", false},
		{"confidential", next, native, "Credits", false},
		{"confidential", next, nextNative, "BYOK", false},
		{"trusted", next, nextNative, "Credits", false},
		{"trusted", model, native, "Credits", false},
		{"trusted", model, native, "BYOK", false},
		{"confidential", model, native, "BYOK", false},
		{"confidential", model, native, "", false},
		{"confidential", model, "deepseek-ai/DeepSeek-V4-Flash-0731", "Credits", false},
		{"confidential", "deepseek/deepseek-v4.1-flash", native, "Credits", false},
	} {
		ctx := WithRequestPrivacy(t.Context(), tc.model, nil, &qtypes.ProviderRouting{
			Only: qtypes.StringList{provider}, MinPrivacy: tc.floor, AllowFallbacks: &noFallback,
		})
		a := &Authorization{Provider: provider, Model: tc.model, UpstreamModel: tc.upstream, UsageType: tc.usage}
		if tc.usage == "BYOK" {
			a.BYOKProvider, a.BYOKSecretRef = provider, "fixture"
		}
		if got := validateConfidentialAuthorization(ctx, a) == nil; got != tc.want {
			t.Errorf("authorization %+v: allowed=%v", tc, got)
		}
		if got := PrivateDispatchAllowed(ctx, provider, tc.model, tc.upstream, tc.usage, tc.usage == "BYOK"); got != tc.want {
			t.Errorf("dispatch %+v: allowed=%v", tc, got)
		}
		if PrivateDispatchAllowed(ctx, provider, tc.model, tc.upstream, tc.usage, true) {
			t.Error("a customer key must never be used on the managed route")
		}
	}
}

func TestMapleErgoConfidentialFloor(t *testing.T) {
	const model = "amazon/ergo"
	good := RouteCandidate{Provider: "maple", Model: model, UpstreamModel: "ergo", UsageType: "Credits"}
	noFallback := false
	for _, tc := range []struct {
		name  string
		floor string
		only  qtypes.StringList
		route RouteCandidate
		want  bool
	}{
		{"confidential", "confidential", nil, good, true},
		{"pinned confidential", "confidential", qtypes.StringList{"maple"}, good, true},
		{"not trusted", "trusted", nil, good, false},
		{"not BYOK", "confidential", nil, RouteCandidate{Provider: "maple", Model: model, UpstreamModel: "ergo", UsageType: "BYOK", BYOKProvider: "maple", BYOKSecretRef: "test-ref"}, false},
		{"different upstream", "confidential", nil, RouteCandidate{Provider: "maple", Model: model, UpstreamModel: "unreviewed", UsageType: "Credits"}, false},
		{"different model ID", "confidential", nil, RouteCandidate{Provider: "maple", Model: "amazon-fmr/ergo", UpstreamModel: "ergo", UsageType: "Credits"}, false},
		{"standard Morph", "confidential", nil, RouteCandidate{Provider: "morph", Model: model, UpstreamModel: "morph-ergo", UsageType: "Credits"}, false},
		{"standard Boundless", "confidential", nil, RouteCandidate{Provider: "boundless", Model: model, UpstreamModel: model, UsageType: "Credits"}, false},
		{"standard io-net", "confidential", nil, RouteCandidate{Provider: "io-net", Model: "amazon-fmr/ergo", UpstreamModel: "Amazon-FMR/Ergo", UsageType: "Credits"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &qtypes.ProviderRouting{MinPrivacy: tc.floor, Only: tc.only}
			if len(tc.only) > 0 {
				p.AllowFallbacks = &noFallback
			}
			ctx := WithRequestPrivacy(t.Context(), model, nil, p)
			c := tc.route
			a := &Authorization{Provider: c.Provider, Model: c.Model, UpstreamModel: c.UpstreamModel, UsageType: c.UsageType, BYOKProvider: c.BYOKProvider, BYOKSecretRef: c.BYOKSecretRef}
			if err := validateConfidentialAuthorization(ctx, a); (err == nil) != tc.want {
				t.Errorf("primary: want allowed=%v, got %v", tc.want, err)
			}
			a = &Authorization{Provider: good.Provider, Model: good.Model, UpstreamModel: good.UpstreamModel, UsageType: good.UsageType, RouteCandidates: []RouteCandidate{c}}
			if err := validateConfidentialAuthorization(ctx, a); (err == nil) != tc.want {
				t.Errorf("candidate: want allowed=%v, got %v", tc.want, err)
			}
			if got := PrivateDispatchAllowed(ctx, c.Provider, c.Model, c.UpstreamModel, c.UsageType, c.BYOKSecretRef != ""); got != tc.want {
				t.Errorf("dispatch: want allowed=%v, got %v", tc.want, got)
			}
		})
	}
}

func TestMapleInklingOnlyAdmitsDedicatedManagedWorker(t *testing.T) {
	const model, native = "benthecarman/inkling-2-small-uncensored", "inkling-2-small-uncensored"
	noFallback := false
	for _, tc := range []struct {
		name, floor, model, native, usage string
		want                              bool
	}{
		{"dedicated", "confidential", model, native, "Credits", true},
		{"trusted", "trusted", model, native, "Credits", true},
		{"no BYOK", "confidential", model, native, "BYOK", false},
		{"not shared stock", "confidential", model, "inkling-2-small", "Credits", false},
		{"not stock identity", "confidential", "thinkingmachines/inkling-2-small", native, "Credits", false},
		{"not another author's weights", "confidential", "openuncensored/inkling-2-small-uncensored", native, "Credits", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithRequestPrivacy(t.Context(), model, nil, &qtypes.ProviderRouting{
				MinPrivacy: tc.floor, Only: qtypes.StringList{"maple"}, AllowFallbacks: &noFallback,
			})
			a := &Authorization{Provider: "maple", Model: tc.model, UpstreamModel: tc.native, UsageType: tc.usage}
			if tc.usage == "BYOK" {
				a.BYOKProvider, a.BYOKSecretRef = "maple", "test-ref"
			}
			if got := validateConfidentialAuthorization(ctx, a) == nil; got != tc.want {
				t.Errorf("authorization allowed=%v, want %v", got, tc.want)
			}
			if got := PrivateDispatchAllowed(ctx, "maple", tc.model, tc.native, tc.usage, tc.usage == "BYOK"); got != tc.want {
				t.Errorf("dispatch allowed=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestFlash1214ExactNativeIdentity(t *testing.T) {
	const stock = "deepseek/deepseek-v4.1-flash-1214"
	const uncensored = "benthecarman/deepseek-v4.1-flash-1214-uncensored"
	const native = "deepseek-v4-1-flash-1214"
	const uncensoredNative = native + "-uncensored"
	noFallback := false
	for _, tc := range []struct {
		provider, model, upstream, floor, usage string
		want                                    bool
	}{
		{"tinfoil", stock, native, "trusted", "Credits", true},
		{"tinfoil", stock, native, "confidential", "BYOK", true},
		{"tinfoil", stock, "deepseek-v4-1-flash", "confidential", "Credits", false},
		{"tinfoil", stock, uncensoredNative, "trusted", "Credits", false},
		{"maple", uncensored, uncensoredNative, "confidential", "Credits", true},
		{"maple", uncensored, uncensoredNative, "trusted", "Credits", true},
		{"maple", uncensored, native, "trusted", "Credits", false},
		{"maple", uncensored, uncensoredNative, "confidential", "BYOK", false},
		{"maple", uncensored, native, "confidential", "Credits", false},
		{"maple", stock, uncensoredNative, "confidential", "Credits", false},
		{"maple", uncensored, "deepseek-v4-1-flash-1017-uncensored", "confidential", "Credits", false},
	} {
		ctx := WithRequestPrivacy(t.Context(), tc.model, nil, &qtypes.ProviderRouting{
			Only: qtypes.StringList{tc.provider}, MinPrivacy: tc.floor, AllowFallbacks: &noFallback,
		})
		if got := PrivateDispatchAllowed(ctx, tc.provider, tc.model, tc.upstream, tc.usage, tc.usage == "BYOK"); got != tc.want {
			t.Errorf("%+v: dispatch allowed=%v", tc, got)
		}
	}
}

func TestMapleFlash1214ConfidentialIdentity(t *testing.T) {
	const model, native = "deepseek/deepseek-v4.1-flash-1214", "deepseek-v4-1-flash-1214"
	noFallback := false
	for _, tc := range []struct {
		floor, model, upstream, usage string
		want                          bool
	}{
		{"confidential", model, native, "Credits", true},
		{"trusted", model, native, "Credits", true},
		{"trusted", model, native, "BYOK", false},
		{"confidential", model, native, "BYOK", false},
		{"confidential", model, "deepseek-v4-1-flash", "Credits", false},
		{"confidential", model, "deepseek-v4-1-flash-1017-uncensored", "Credits", false},
		{"confidential", "deepseek/deepseek-v4.1-flash-1017", native, "Credits", false},
	} {
		ctx := WithRequestPrivacy(t.Context(), model, nil, &qtypes.ProviderRouting{
			Only: qtypes.StringList{"maple"}, MinPrivacy: tc.floor, AllowFallbacks: &noFallback,
		})
		if got := PrivateDispatchAllowed(ctx, "maple", tc.model, tc.upstream, tc.usage, tc.usage == "BYOK"); got != tc.want {
			t.Errorf("%+v: dispatch allowed=%v", tc, got)
		}
	}
}

func TestTinfoilInklingSmallManagedIdentity(t *testing.T) {
	const model, native = "thinkingmachines/inkling-2-small", "inkling-2-small"
	noFallback := false
	for _, floor := range []string{"trusted", "confidential"} {
		ctx := WithRequestPrivacy(t.Context(), model, nil, &qtypes.ProviderRouting{
			Only: qtypes.StringList{"tinfoil"}, MinPrivacy: floor, AllowFallbacks: &noFallback,
		})
		for _, tc := range []struct {
			provider, model, native, usage string
			want                           bool
		}{
			{"tinfoil", model, native, "Credits", true},
			{"tinfoil", model, native, "BYOK", false},
			{"tinfoil", model, "inkling-2-mini", "Credits", false},
			{"tinfoil", "thinkingmachines/inkling-2-mini", native, "Credits", false},
			{"maple", model, native, "Credits", false},
		} {
			a := &Authorization{Provider: tc.provider, Model: tc.model, UpstreamModel: tc.native, UsageType: tc.usage}
			if tc.usage == "BYOK" {
				a.BYOKProvider, a.BYOKSecretRef = tc.provider, "test-ref"
			}
			if got := validateConfidentialAuthorization(ctx, a) == nil; got != tc.want {
				t.Errorf("%s authorization %+v: got %v", floor, tc, got)
			}
			if got := PrivateDispatchAllowed(ctx, tc.provider, tc.model, tc.native, tc.usage, tc.usage == "BYOK"); got != tc.want {
				t.Errorf("%s dispatch %+v: got %v", floor, tc, got)
			}
		}
	}
}

// Tinfoil's qwen-embed-text (Qwen3-Embedding-0.6B) has its own model ID so a
// Confidential embedding is never answered by the non-confidential hosts that
// serve qwen/qwen3-embedding-0.6b; vectors from different hosts must not mix.
func TestTinfoilQwenEmbedTextIdentity(t *testing.T) {
	const model, native = "qwen/qwen3-embedding-0.6b-tinfoil", "qwen-embed-text"
	noFallback := false
	for _, floor := range []string{"trusted", "confidential"} {
		ctx := WithRequestPrivacy(t.Context(), model, nil, &qtypes.ProviderRouting{
			Only: qtypes.StringList{"tinfoil"}, MinPrivacy: floor, AllowFallbacks: &noFallback,
		})
		for _, tc := range []struct {
			provider, model, native, usage string
			want                           bool
		}{
			{"tinfoil", model, native, "Credits", true},
			{"tinfoil", model, native, "BYOK", true},
			{"tinfoil", model, "nomic-embed-text", "Credits", false},
			{"tinfoil", "qwen/qwen3-embedding-0.6b", native, "Credits", false},
			{"deepinfra", "qwen/qwen3-embedding-0.6b", "Qwen/Qwen3-Embedding-0.6B", "Credits", false},
			{"deepinfra", model, native, "Credits", false},
		} {
			a := &Authorization{Provider: tc.provider, Model: tc.model, UpstreamModel: tc.native, UsageType: tc.usage}
			if tc.usage == "BYOK" {
				a.BYOKProvider, a.BYOKSecretRef = tc.provider, "test-ref"
			}
			if got := validateConfidentialAuthorization(ctx, a) == nil; got != tc.want {
				t.Errorf("%s authorization %+v: got %v", floor, tc, got)
			}
			if got := PrivateDispatchAllowed(ctx, tc.provider, tc.model, tc.native, tc.usage, tc.usage == "BYOK"); got != tc.want {
				t.Errorf("%s dispatch %+v: got %v", floor, tc, got)
			}
		}
	}
}
