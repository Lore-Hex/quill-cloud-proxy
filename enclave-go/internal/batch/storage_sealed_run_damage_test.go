package batch

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// A second worker finds an answer signed for a different header. Its
// refusal must be published while the first worker is still waiting.
func damageWhilePaused(t *testing.T, f *sealedRunFixture, op *storageOperation, resume chan struct{}) error {
	t.Helper()
	defer close(resume)
	place := answerPlace{index: 1, count: op.job.manifest.Count, header: op.job.seal.HeaderHash}
	place.header[0] ^= 1
	bad, _ := storedAnswerSignedFor(t, f, op, 1, place)
	result := make(chan error, 1)
	go func() {
		_, err := f.service.checkStoredSealedAnswer(op, 1, bad)
		result <- err
	}()
	select {
	case err := <-result:
		var check *heldCheckError
		if !errors.As(err, &check) || check.check != 3 {
			t.Fatalf("wrong header = %v, want check 3", err)
		}
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("publishing damage waited for the paused send")
		return nil
	}
}

// The same write is refused if the other worker finds damage during
// GotConn, but can finish if the request has already reached the store.
func TestSealedRunDamageAtConnection(t *testing.T) {
	for _, order := range []string{"during permission lookup", "after request reached store"} {
		t.Run(order, func(t *testing.T) {
			f, op := runBeforeEnd(t, false)
			keys := op.protector.keys.(*permittedKeys)
			slow := &slowCheckKeyring{HeldKeyring: keys.keyring}
			keys.keyring = slow
			paused, resume := make(chan struct{}), make(chan struct{})
			pause := func() { close(paused); <-resume }
			alreadySent := order == "after request reached store"
			ctx := httptrace.WithClientTrace(storageContext(t.Context(), op), &httptrace.ClientTrace{
				GotConn: func(httptrace.GotConnInfo) {
					if !alreadySent {
						slow.arm(pause)
					}
				},
			})
			received := make(chan bool, 1)
			client := &http.Client{Transport: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				local, peer := net.Pipe()
				go func() {
					defer peer.Close()
					req, err := http.ReadRequest(bufio.NewReader(peer))
					received <- err == nil
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					_ = req.Body.Close()
					if alreadySent {
						pause()
					}
					_, _ = io.WriteString(peer, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"+`{"generation":"1"}`)
				}()
				return local, nil
			}}}
			store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
			result := make(chan error, 1)
			go func() {
				_, err := store.Put(ctx, "answer", []byte("sealed"), PutCondition{})
				result <- err
			}()
			select {
			case <-paused:
			case err := <-result:
				t.Fatalf("write returned before the pause: %v", err)
			}
			damage := damageWhilePaused(t, f, op, resume)
			err := <-result
			if got := <-received; got != alreadySent || (alreadySent && err != nil) || (!alreadySent && !errors.Is(err, damage)) {
				t.Fatalf("store received = %v, write = %v", got, err)
			}
			if err := sendcheck.Check(ctx); err != damage {
				t.Fatalf("next check = %v, want the first damage error", err)
			}
		})
	}
}

func TestSealedRunDamageDuringWorkerCheck(t *testing.T) {
	for _, action := range []string{"dispatch", "renewal", "marker lookup"} {
		t.Run(action, func(t *testing.T) {
			f, op := runBeforeEnd(t, false)
			paused, resume := make(chan struct{}), make(chan struct{})
			pause := func() { close(paused); <-resume }
			if action == "marker lookup" {
				f.store.beforeGet = func(context.Context, string) error {
					pause()
					op.clear.looks.remember(f.id, heldMarkerLook{state: markerMarked})
					return nil
				}
			} else {
				keys := op.protector.keys.(*permittedKeys)
				slow := &slowCheckKeyring{HeldKeyring: keys.keyring}
				keys.keyring = slow
				slow.arm(pause)
			}
			ctx := sealedItemContext(t.Context(), op, f.id, 0)
			result := make(chan error, 1)
			go func() {
				if action == "dispatch" {
					result <- op.checkItemStart()
				} else {
					result <- op.renew(ctx)
				}
			}()
			select {
			case <-paused:
			case err := <-result:
				t.Fatalf("check returned before the pause: %v", err)
			}
			damage := damageWhilePaused(t, f, op, resume)
			if err := <-result; err != damage {
				t.Fatalf("%s = %v, want the first damage error", action, err)
			}
			op.rememberError(errHeldKeyUnavailable)
			if err := op.stoppedError(); err != damage {
				t.Fatalf("first stop changed to %v", err)
			}
		})
	}
}
