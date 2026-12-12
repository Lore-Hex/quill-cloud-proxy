package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/uuid"
)

// Derived offline from the reviewed OS files and VM configuration, never from
// the endpoint's self-reported tcb_info. RTMR3 is replayed per request because
// it includes the guest's instance ID.
type nearAIBootMeasurements struct {
	MRTD  string `json:"mrtd"`
	RTMR0 string `json:"rtmr0"`
	RTMR1 string `json:"rtmr1"`
	RTMR2 string `json:"rtmr2"`
}

func (p *nearAIBootMeasurements) values() []string {
	return []string{p.MRTD, p.RTMR0, p.RTMR1, p.RTMR2}
}

func (p *nearAIBootMeasurements) validate() error {
	if p == nil {
		return errors.New("NEAR AI boot measurements have not been independently reviewed")
	}
	for _, value := range p.values() {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != 48 || value != strings.ToLower(value) {
			return errors.New("NEAR AI boot measurement must be 48 lowercase hex bytes")
		}
	}
	return nil
}

func verifyNearAIBoot(body *tdxpb.TDQuoteBody, pins *nearAIBootMeasurements, rtmr3 []byte) error {
	if err := pins.validate(); err != nil {
		return err
	}
	return verifyDstackBoot("NEAR AI", body, pins, rtmr3)
}

// verifyDstackBoot checks MRTD and RTMR0-2 against pins and RTMR3 against the
// replayed runtime event log. Shared by the NEAR AI and Phala checks.
func verifyDstackBoot(label string, body *tdxpb.TDQuoteBody, pins *nearAIBootMeasurements, rtmr3 []byte) error {
	if body == nil || len(body.GetRtmrs()) != 4 {
		return fmt.Errorf("%s quote is missing boot registers", label)
	}
	actual := append([][]byte{body.GetMrTd()}, body.GetRtmrs()[:3]...)
	for index, expected := range pins.values() {
		if hex.EncodeToString(actual[index]) != expected {
			return fmt.Errorf("%s boot measurement %d is outside the reviewed policy", label, index)
		}
	}
	if len(rtmr3) != 48 || !bytes.Equal(body.GetRtmrs()[3], rtmr3) {
		return fmt.Errorf("%s quote does not bind the runtime event log", label)
	}
	return nil
}

type nearAIRuntimeEvent struct {
	IMR          uint32 `json:"imr"`
	EventType    uint32 `json:"event_type"`
	Event        string `json:"event"`
	EventPayload string `json:"event_payload"`
}

func replayNearAIRuntimeEvents(events []nearAIRuntimeEvent, compose, osImage string) ([]byte, error) {
	if len(events) == 0 || len(events) > 1024 {
		return nil, errors.New("NEAR AI runtime event log is missing or oversized")
	}
	// dstack 0.5.x SHA384(type_le || ':' || name || ':' || payload), then
	// SHA384(previous_register || event_digest). Ignore claimed event digests.
	// Source: Dstack-TEE/dstack cc-eventlog/src/runtime_events.rs.
	register := make([]byte, 48)
	seen := make(map[string]bool)
	ready := false
	for _, event := range events {
		if event.IMR > 3 {
			return nil, errors.New("NEAR AI event log has an invalid register")
		}
		if event.IMR != 3 {
			continue // Boot registers are checked against independently calculated pins.
		}
		if event.EventType != 0x08000001 || event.Event == "" {
			return nil, errors.New("NEAR AI runtime event sequence is invalid")
		}
		payload, err := hex.DecodeString(event.EventPayload)
		if err != nil {
			return nil, errors.New("NEAR AI runtime event payload is not hex")
		}
		// The reviewed proxy records a new public telemetry signing key on
		// restart. Replay it rather than dropping it or allowing arbitrary
		// post-boot events; both quotes must bind the resulting full RTMR3.
		if ready {
			if event.Event != "nearai-replica-report-key-v1" || !validNearAIReplicaKeyEvent(payload) {
				return nil, errors.New("NEAR AI runtime event sequence is invalid")
			}
		} else if event.Event == "nearai-replica-report-key-v1" {
			return nil, errors.New("NEAR AI replica key event precedes completed boot")
		}
		switch event.Event {
		case "compose-hash", "os-image-hash", "system-ready":
			if seen[event.Event] {
				return nil, errors.New("NEAR AI runtime identity event is duplicated")
			}
			seen[event.Event] = true
			if (event.Event == "compose-hash" && event.EventPayload != compose) ||
				(event.Event == "os-image-hash" && event.EventPayload != osImage) ||
				(event.Event == "system-ready" && len(payload) != 0) {
				return nil, errors.New("NEAR AI runtime identity is outside the reviewed policy")
			}
			ready = event.Event == "system-ready"
		}
		register = extendDstackRTMR3(register, event.EventType, event.Event, payload)
	}
	if !seen["compose-hash"] || !seen["os-image-hash"] || !ready {
		return nil, errors.New("NEAR AI runtime identity events are incomplete")
	}
	return register, nil
}

// extendDstackRTMR3 extends RTMR3 with one runtime event, as described in
// replayNearAIRuntimeEvents. Shared by the NEAR AI and Phala checks.
func extendDstackRTMR3(register []byte, eventType uint32, name string, payload []byte) []byte {
	hash := sha512.New384()
	var encodedType [4]byte
	binary.LittleEndian.PutUint32(encodedType[:], eventType)
	hash.Write(encodedType[:])
	hash.Write([]byte(":" + name + ":"))
	hash.Write(payload)
	digest := sha512.Sum384(append(register, hash.Sum(nil)...))
	return digest[:]
}

func validNearAIReplicaKeyEvent(payload []byte) bool {
	if len(payload) == 0 || len(payload) > 1024 {
		return false
	}
	var fields map[string]string
	if err := json.Unmarshal(payload, &fields); err != nil || len(fields) != 4 {
		return false
	}
	key, err := strictHex32(fields["public_key_hex"], "NEAR AI replica key")
	if err != nil || fields["host_id"] == "" || len(fields["host_id"]) > 128 {
		return false
	}
	bootID := fields["boot_id"]
	boot, err := uuid.Parse(bootID)
	if err != nil || boot.String() != bootID || boot.Version() != 4 || boot.Variant() != uuid.RFC4122 {
		return false
	}
	digest := sha256.Sum256(key)
	return fields["key_id"] == hex.EncodeToString(digest[:8])
}
