//go:build cloud_gcp

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

type proofTokenVerifier struct{ digest string }

func (v proofTokenVerifier) VerifyToken(_ context.Context, token []byte, _ string) (custody.PeerEvidence, error) {
	raw, err := hex.DecodeString(string(token))
	if err != nil || len(raw) != 32 {
		return custody.PeerEvidence{}, errors.New("token")
	}
	var binding [32]byte
	copy(binding[:], raw)
	return custody.PeerEvidence{ImageDigest: v.digest, Nonce: binding, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Zone: "us-central1-a", InstanceID: "vm-proof"}, nil
}

type proofHeldWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	bytes.Buffer
}

func (w *proofHeldWriter) Write(b []byte) (int, error) {
	w.once.Do(func() { close(w.entered); <-w.release })
	return w.Buffer.Write(b)
}

type proofConnectionWriter struct {
	bytes.Buffer
	reuse bool
}

func (w *proofConnectionWriter) ResponseKeepAlive() bool { return w.reuse }
func (w *proofConnectionWriter) DisableResponseReuse()   { w.reuse = false }

type proofFailedWriter struct{}

func (proofFailedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSealingKeyProofReadyAndBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		digest := "sha256:" + strings.Repeat("a", 64)
		mgr, err := manager.New(manager.Options{
			Store: &inMemDropStore{}, Mint: func(_ context.Context, _ string, b [32]byte) ([]byte, error) {
				return []byte(hex.EncodeToString(b[:])), nil
			},
			SelfClaims: func([]byte) (string, string, string, error) { return digest, "us-central1-a", "vm-proof", nil },
			Tokens:     proofTokenVerifier{digest}, Lists: staticCustodyListVerifier{integrated: time.Now()},
			FetchLists: func(context.Context) ([]manager.ListPair, error) { return nil, errors.New("no list") }, Now: time.Now, Rand: rand.Reader, Logf: func(string, ...any) {},
		})
		if err != nil {
			t.Fatal(err)
		}
		old := sealedCustodyManager
		sealedCustodyManager = mgr
		defer func() { sealedCustodyManager = old }()
		target := "/sealing-key/proof?nonce=" + strings.Repeat("a", 64)
		var before bytes.Buffer
		maybeServeSealingProof("dark", &before, "GET", "/sealing-key/proof", target, true, nil)
		resp, _ := readRawHTTPResponse(t, before.Bytes())
		if resp.Header.Get(sealingKeyStateHeader) != "starting" {
			t.Fatal(resp.Header)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); mgr.Run(ctx) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		nonce, _ := sealingProofNonce("nonce=" + strings.Repeat("a", 64))
		want, err := mgr.PossessionAnswer(nonce)
		if err != nil {
			t.Fatal(err)
		}
		for _, reuse := range []bool{false, true} {
			var b proofConnectionWriter
			set := false
			handled, keep := maybeServeSealingProof("dark", &b, "GET", "/sealing-key/proof", target, reuse, func(v bool) { set = v; b.reuse = v })
			resp, body := readRawHTTPResponse(t, b.Bytes())
			connection := "close"
			if reuse {
				connection = "keep-alive"
			}
			if !bytes.Contains(b.Bytes(), []byte("\r\nConnection: "+connection+"\r\n")) || resp.Close == reuse || resp.Header.Get("Content-Type") != "application/json" {
				t.Fatal("connection framing", resp.Header)
			}
			if !handled || keep != reuse || set != reuse || resp.StatusCode != 200 || !bytes.Equal(body, want) || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Access-Control-Allow-Origin") != "*" || resp.ContentLength != int64(len(want)) {
				t.Fatal("success framing")
			}
		}
		held := make([]*proofHeldWriter, sealingProofLimit)
		finished := make(chan struct{}, sealingProofLimit)
		for i := range held {
			w := &proofHeldWriter{entered: make(chan struct{}), release: make(chan struct{})}
			held[i] = w
			go func() {
				maybeServeSealingProof("dark", w, "GET", "/sealing-key/proof", target, true, nil)
				finished <- struct{}{}
			}()
			<-w.entered
		}
		var refused bytes.Buffer
		maybeServeSealingProof("dark", &refused, "GET", "/sealing-key/proof", target, true, nil)
		resp, _ = readRawHTTPResponse(t, refused.Bytes())
		if resp.Header.Get(sealingKeyStateHeader) != "proof_busy" {
			t.Fatal(resp.Header)
		}
		for _, w := range held {
			close(w.release)
			<-finished
		}
		maybeServeSealingProof("dark", proofFailedWriter{}, "GET", "/sealing-key/proof", target, true, nil)
		if sealingProofActive.Load() != 0 {
			t.Fatal("slot retained after write failure")
		}
		cancel()
		<-done
		time.Sleep(time.Hour)
		var expired bytes.Buffer
		maybeServeSealingProof("dark", &expired, "GET", "/sealing-key/proof", target, true, nil)
		resp, _ = readRawHTTPResponse(t, expired.Bytes())
		if resp.StatusCode != 503 || resp.Header.Get(sealingKeyStateHeader) != "no_peer_token" {
			t.Fatal("expired token served", resp.Header)
		}

	})
}
