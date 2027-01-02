package main

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/video"
)

type failingTransport struct{ t *testing.T }

func (f failingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.t.Errorf("the provider was asked: %s", req.URL)
	return nil, errors.New("no")
}

// The hold is released at once, and neither the refund nor the job says that a
// provider failed.
func TestAVideoOfARefusedPictureIsTheCallersErrorAndRefunded(t *testing.T) {
	a := newRefundAuthority(t)
	a.customizeAuth = func(auth map[string]any) { auth["provider"] = "decart" }
	decart := video.NewDecartVideoClient("secret", &http.Client{Transport: failingTransport{t}})
	s := &videoService{
		control:   trustedrouter.New("http://127.0.0.1:18082,http://127.0.0.1:18081", "internal", &http.Client{Transport: a}),
		providers: video.NewRegistryWithProviders(decart), workerID: "worker",
	}
	var out bytes.Buffer
	s.serveCreate(t.Context(), &out, []byte(`{"model":"decart/lucy-2.5","prompt":"turn it red","duration":5,"input_references":[{"type":"video","url":"data:video/mp4;base64,AAAA"},{"type":"image","url":"data:image/png;base64,AAAA"}]}`), "test", "refused")
	if got := out.String(); !strings.HasPrefix(got, "HTTP/1.1 400 ") || !strings.Contains(got, `"code":"invalid_video_input"`) || !strings.Contains(got, "invalid image input") {
		t.Errorf("answer = %s", got)
	}
	job := a.jobs[trustedrouter.VideoJobID("auth-refused")]
	if job.Status != "failed" || job.LastError != "client_error" || a.releases != 1 {
		t.Errorf("released %d, job = %+v", a.releases, job)
	}
	if len(a.refunds) != 1 || a.refunds[0]["error_type"] != "client_error" || a.refunds[0]["error_status"] != float64(400) {
		t.Errorf("refunds = %v", a.refunds)
	}
}
