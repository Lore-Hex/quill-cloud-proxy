package imagegen

import (
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/testutil/slowpicture"
)

func TestAGeneratedPictureHoldsRoomWhileItIsOpen(t *testing.T) {
	slowpicture.HoldsRoom(t, false, func(file []byte) error {
		_, err := ValidateImage(base64.StdEncoding.EncodeToString(file), "png")
		return err
	})
}

func TestAGeneratedPictureOfTooManyScansIsRefused(t *testing.T) {
	slowpicture.RefusesManyScans(t, func(file []byte) error {
		_, err := ValidateImage(base64.StdEncoding.EncodeToString(file), "jpeg")
		return err
	})
}

func TestTheImagesForDecartAreLimitedTogether(t *testing.T) {
	address := "data:image/png;base64," + testPNG(t, 8, 8)
	_, sent, err := llm.LoadNormalizedImage(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	reference := `{"type":"image_url","image_url":{"url":"` + address + `"}}`
	resolved, err := Parse([]byte(`{"model":"decart/lucy-image-2","prompt":"make it blue","resolution":"480p","input_references":[` + reference + `,` + reference + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	before := llm.MaxRequestImageBytes
	t.Cleanup(func() { llm.MaxRequestImageBytes = before })
	for _, c := range []struct{ most, asked int }{{2 * len(sent), 1}, {2*len(sent) - 1, 0}} {
		llm.MaxRequestImageBytes = c.most
		asked := 0
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			asked++
			return nil, errors.New("that is all")
		})}
		if _, err := NewRegistry(ProviderKeys{Decart: "decart-key"}, client).Generate(t.Context(), resolved, "", "decart-one"); err == nil || asked != c.asked {
			t.Errorf("%d bytes allowed: the provider was asked %d times, %v", c.most, asked, err)
		}
	}
}
