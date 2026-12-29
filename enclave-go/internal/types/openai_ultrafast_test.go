package types

import "testing"

func TestOpenAIUltrafastNamesOnlyItsOwnRoutes(t *testing.T) {
	for model, want := range map[string]string{
		"openai/gpt-6.2-astra-ultrafast": "openai/gpt-6.2-astra", " OpenAI/GPT-6-Astra-Ultrafast ": "openai/gpt-6-astra",
		"openai/gpt-6.2-astra": "", "openai/gpt-6-astra-ultrafast:nitro": "openai/gpt-6-astra", "openai/gpt-6-astra:nitro": "", "gpt-6.2-astra-ultrafast": "openai/gpt-6.2-astra", "z-ai/glm-5.3-flash-ultrafast": "", "": "",
	} {
		if got, ok := OpenAIUltrafastBase(model); got != want || ok != (want != "") {
			t.Errorf("OpenAIUltrafastBase(%q) = %q, %v", model, got, ok)
		}
	}
	for endpoint, want := range map[string]bool{
		"openai/gpt-6.2-astra-ultrafast@openai/prepaid": true, "openai/gpt-6-astra-ultrafast@openai/byok": true,
		"openai/gpt-6.2-astra@openai/prepaid": false, "openai/gpt-6.2-astra-ultrafast": false,
		"z-ai/glm-5.3-flash-ultrafast@fireworks/prepaid": false, "openai/gpt-6-astra-ultrafast@other/prepaid": false,
	} {
		if OpenAIUltrafastEndpoint(endpoint) != want {
			t.Errorf("OpenAIUltrafastEndpoint(%q) != %v", endpoint, want)
		}
	}
	if !NativeCustomModel("openai/gpt-6.2-astra-ultrafast") || NativeCustomModel("openai/gpt-6-astra-ultrafast") {
		t.Error("an Ultrafast route takes native custom tools exactly when its plain model does")
	}
}
