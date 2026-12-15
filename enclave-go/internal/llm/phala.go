package llm

import "errors"

const phalaACIHost = "inference.phala.com"

var errPhalaACI = errors.New("phala: verified embedding unavailable")

// Never pass through provider bodies, verifier diagnostics or receipt fields.
// The stage is an internal enum; the wire value comes from this closed list.
type phalaFailure uint8

const (
	phalaDispatch phalaFailure = iota
	phalaReport
	phalaInventory
	phalaSession
	phalaLaunch
	phalaAttestation
	phalaBindingInvalid
	phalaExpired
	phalaTransport
	phalaStatus
	phalaEnvelope
	phalaMissingReceipt
	phalaReceiptLookup
	phalaReceiptRejected
	phalaVector
	phalaBackoff
)

func (phalaFailure) Error() string { return errPhalaACI.Error() }
func (phalaFailure) Unwrap() error { return errPhalaACI }

// PhalaEmbeddingFailure returns a safe diagnostic for the managed ACI adapter.
func PhalaEmbeddingFailure(err error) string {
	stages := [...]string{
		phalaDispatch: "dispatch", phalaReport: "report", phalaInventory: "inventory",
		phalaSession: "session", phalaLaunch: "verifier-start", phalaAttestation: "attestation",
		phalaBindingInvalid: "binding", phalaExpired: "expired", phalaTransport: "transport",
		phalaStatus: "upstream-status", phalaEnvelope: "envelope", phalaMissingReceipt: "receipt-id",
		phalaReceiptLookup: "receipt-lookup", phalaReceiptRejected: "receipt-validation",
		phalaVector: "vector", phalaBackoff: "backoff",
	}
	var failure phalaFailure
	if errors.As(err, &failure) && int(failure) < len(stages) {
		return stages[failure]
	}
	return ""
}
