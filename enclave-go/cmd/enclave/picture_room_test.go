package main

import (
	"encoding/base64"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/testutil/slowpicture"
)

func TestAPictureFromAChatModelHoldsRoomWhileItIsOpen(t *testing.T) {
	slowpicture.HoldsRoom(t, false, func(file []byte) error {
		_, err := parseGeneratedImage("data:image/png;base64," + base64.StdEncoding.EncodeToString(file))
		return err
	})
}

func TestAPictureOfTooManyScansFromAChatModelIsRefused(t *testing.T) {
	slowpicture.RefusesManyScans(t, func(file []byte) error {
		_, err := parseGeneratedImage("data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(file))
		return err
	})
}
