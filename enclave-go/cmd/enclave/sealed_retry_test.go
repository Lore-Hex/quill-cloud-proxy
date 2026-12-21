package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/settleoutbox"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestSealedRetryKeepsRestrictions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/gateway/authorize" {
			t.Error("unexpected path")
			return
		}
		_, _ = io.WriteString(w, `{"data":{"authorization_id":"a","route_type":"chat.completions"}}`)
	}))
	defer server.Close()
	c := trustedrouter.New(server.URL, "fixture", server.Client())
	ctx := trustedrouter.WithSealedItem(context.Background(), "batch_0123456789abcdef0123456789abcdef", 0)
	req := &qtypes.OpenAIChatRequest{Model: "example", IdempotencyKey: "tr-batch:batch_0123456789abcdef0123456789abcdef:0"}
	a, err := c.AuthorizeWithRoute(ctx, "fixture", req, "chat.completions")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"settle", "refund"} {
		job := compactSettlementRetryJob(settlementRetryJob{kind: kind, trGateway: c, authorization: a, usage: trustedrouter.Usage{App: "caller label"}, refundStatus: 502, refundType: "provider_error"})
		if job.frozenErr != nil || job.frozen == nil || !job.frozen.ForSealedItem() || !job.authorization.ForSealedItem() || strings.Contains(string(job.frozen.Body), "caller label") {
			t.Fatal("restricted retry changed")
		}
		writer := settleoutbox.NewWriter(nil, nil, nil)
		if writer.Offer(settleoutbox.Entry{Terminal: *job.frozen}) || writer.Pending() != 0 {
			t.Fatal("restricted retry queued in ordinary outbox")
		}
		if _, _, err := settleoutbox.Encode(settleoutbox.Entry{Terminal: *job.frozen}, nil, time.Now()); err == nil {
			t.Fatal("restricted retry lost its policy")
		}
	}
}
