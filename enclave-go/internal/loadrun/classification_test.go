package loadrun

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

var classificationOwner = strings.Repeat("a", 64)

type classificationFixture struct {
	boot     ClassificationBoot
	signer   *receipt.Signer
	issuer   ClassificationIssuer
	private  ed25519.PrivateKey
	now      sample
	ordinary bool
	calls    int
	request  ClassificationRequest
	reply    ClassificationReply
	edit     func(string) string
	after    func(*ClassificationReply) error
}

func exampleIssuer(public []byte) ClassificationIssuer {
	digest := sha256.Sum256(public)
	return ClassificationIssuer{[32]byte(public), base64.RawURLEncoding.EncodeToString(digest[:]), ClassificationPurpose, 5, 50}
}

func newClassificationFixture(t *testing.T) *classificationFixture {
	t.Helper()
	signer, err := receipt.NewSignerFromSeed(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	return &classificationFixture{
		boot:   ClassificationBoot{strings.Repeat("b", 32), signer.Kid(), 45},
		signer: signer, issuer: exampleIssuer(private.Public().(ed25519.PublicKey)), private: private,
		now: sample{wall: time.Unix(10, 0).UTC()},
	}
}

// Independent signing input layout, checked against the Python service.
func (f *classificationFixture) proof(request ClassificationRequest, body string) string {
	header := fmt.Sprintf(`{"alg":"EdDSA","kid":"%s","typ":"tr-batch-classification-reply-v1+jws"}`, f.issuer.KID)
	digest := spendlease.AuthorizeDigest(request.Method, request.Path, []byte(request.Body))
	claims := fmt.Sprintf(`{"boot_kid":"%s","request_sha256":"%x","response_sha256":"%x"}`,
		f.boot.ReceiptKID, digest, sha256.Sum256([]byte(body)))
	raw := base64.RawURLEncoding
	input := raw.EncodeToString([]byte(header)) + "." + raw.EncodeToString([]byte(claims))
	return input + "." + raw.EncodeToString(ed25519.Sign(f.private, []byte(input)))
}

func (f *classificationFixture) exchange(ctx context.Context, request ClassificationRequest) (ClassificationReply, error) {
	f.calls++
	f.request = request
	_, bounded := ctx.Deadline()
	if !bounded || request.Method != "POST" || request.Path != "/internal/gateway/batch-classification" {
		return ClassificationReply{}, ErrDenied
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(request.Body), &data); err != nil {
		return ClassificationReply{}, err
	}
	data["workspace_id"] = "example"
	data["classification"] = "ordinary"
	if !f.ordinary {
		data["classification"] = "restricted"
		data["run"] = "example-run"
		data["generation"] = 1
		data["work_deadline"] = 40
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return ClassificationReply{}, err
	}
	body := string(encoded)
	if f.edit != nil {
		body = f.edit(body)
	}
	f.reply = ClassificationReply{200, body, []string{f.proof(request, body)}}
	if f.after != nil {
		err = f.after(&f.reply)
	}
	return f.reply, err
}

func (f *classificationFixture) classifier(t *testing.T) Classifier {
	t.Helper()
	c, err := NewClassifier(f.boot, f.signer, f.issuer, f.exchange)
	if err != nil {
		t.Fatal(err)
	}
	c.state.now = func() sample { return f.now }
	return c
}

func refusedClassification(t *testing.T, result Classification, err error) {
	t.Helper()
	_, restricted := result.Restricted()
	if err != ErrDenied || result != (Classification{}) || result.Ordinary() || restricted {
		t.Fatal("expected terminal classification refusal")
	}
}

func TestClassificationExchange(t *testing.T) {
	for _, tc := range []struct {
		ordinary       bool
		create, resume string
	}{
		{false, "814f481e47b8492ed516e1af74ca36baed0902c025c9b539b587580088dacb1b", "f2f37b028d3d9b93faeaaee0590f3638ac27061fe8aae349234c1f1570d34dc3"},
		{true, "7784884895575f156502c29e1380c5176195af9568340d3e921463afb9c56eb1", "befa3981394e17f3800510c720ea40263dd507355ca4b4d98be732cc0de8e22b"},
	} {
		f := newClassificationFixture(t)
		f.ordinary = tc.ordinary
		c := f.classifier(t)
		c.state.nonce = func() string { return strings.Repeat("c", 32) }
		result, err := c.Create(t.Context(), classificationOwner, 15)
		for i, want := range []string{tc.create, tc.resume} {
			if i == 1 {
				c.state.nonce = func() string { return strings.Repeat("d", 32) }
				result, err = c.Resume(t.Context(), classificationOwner, 15, result)
			}
			run, ok := result.Restricted()
			if err != nil || f.calls != i+1 || result.Ordinary() != tc.ordinary || ok == tc.ordinary || result.WorkspaceID() != "example" {
				t.Fatal("wrong classification")
			}
			if ok && run != (Run{"example", classificationOwner, "example-run", 1, 40}) {
				t.Fatal("wrong run")
			}
			wire := strings.Join([]string{f.request.Body, f.request.BootAuth, f.reply.Body, f.reply.Proofs[0]}, "\x00")
			if fmt.Sprintf("%x", sha256.Sum256([]byte(wire))) != want {
				t.Fatal("cross-language vector changed")
			}
		}
	}
}

func TestClassificationPins(t *testing.T) {
	for name, change := range map[string]func(*classificationFixture){
		"no signer":           func(f *classificationFixture) { f.signer = nil },
		"empty signer":        func(f *classificationFixture) { f.signer = &receipt.Signer{}; f.boot.ReceiptKID = f.signer.Kid() },
		"boot":                func(f *classificationFixture) { f.boot.BootID = strings.Repeat("A", 32) },
		"signer":              func(f *classificationFixture) { f.boot.ReceiptKID = "different" },
		"missing boot expiry": func(f *classificationFixture) { f.boot.ValidUntil = 0 },
		"boot expiry":         func(f *classificationFixture) { f.boot.ValidUntil = 253402300800 },
		"missing start":       func(f *classificationFixture) { f.issuer.ValidFrom = 0 },
		"interval":            func(f *classificationFixture) { f.issuer.ValidUntil = f.issuer.ValidFrom },
		"end":                 func(f *classificationFixture) { f.issuer.ValidUntil = 253402300800 },
		"empty public":        func(f *classificationFixture) { f.issuer = exampleIssuer(make([]byte, 32)) },
		"identity":            func(f *classificationFixture) { f.issuer = exampleIssuer(append([]byte{1}, make([]byte, 31)...)) },
		"purpose":             func(f *classificationFixture) { f.issuer.Purpose = "different" },
		"digest":              func(f *classificationFixture) { f.issuer.KID = "different" },
		"same signer": func(f *classificationFixture) {
			same := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
			f.issuer = exampleIssuer(same.Public().(ed25519.PublicKey))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newClassificationFixture(t)
			change(f)
			_, err := NewClassifier(f.boot, f.signer, f.issuer, f.exchange)
			denied(t, err)
		})
	}
	f := newClassificationFixture(t)
	_, err := NewClassifier(f.boot, f.signer, f.issuer, nil)
	denied(t, err)
}

func TestClassificationEarlyRefusal(t *testing.T) {
	for _, tc := range []struct {
		name, owner              string
		boot, start, end, expiry int64
	}{
		{"owner", strings.ToUpper(classificationOwner), 45, 5, 50, 15},
		{"expired", classificationOwner, 45, 5, 50, 10},
		{"window", classificationOwner, 45, 5, 50, 41},
		{"boot", classificationOwner, 14, 5, 50, 15},
		{"early", classificationOwner, 45, 11, 50, 15},
		{"short pin", classificationOwner, 45, 5, 14, 15},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClassificationFixture(t)
			f.boot.ValidUntil = tc.boot
			f.issuer.ValidFrom, f.issuer.ValidUntil = tc.start, tc.end
			result, err := f.classifier(t).Create(t.Context(), tc.owner, tc.expiry)
			refusedClassification(t, result, err)
			if f.calls != 0 {
				t.Fatal("unexpected exchange")
			}
		})
	}
	f := newClassificationFixture(t)
	c := f.classifier(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result, err := c.Create(ctx, classificationOwner, 15)
	refusedClassification(t, result, err)
	result, err = c.Resume(t.Context(), classificationOwner, 15, Classification{})
	refusedClassification(t, result, err)
	if f.calls != 0 {
		t.Fatal("unexpected exchange")
	}
	result, err = (Classifier{}).Create(t.Context(), classificationOwner, 15)
	refusedClassification(t, result, err)
}

func TestClassificationBoundaries(t *testing.T) {
	f := newClassificationFixture(t)
	f.boot.ValidUntil = 40
	f.issuer.ValidFrom, f.issuer.ValidUntil = 10, 40
	f.edit = func(body string) string {
		return strings.NewReplacer(`"generation":1`, `"generation":18446744073709551615`, "example-run", strings.Repeat("a", 40), `"example"`, `"`+strings.Repeat("w", 512)+`"`).Replace(body)
	}
	result, err := f.classifier(t).Create(t.Context(), classificationOwner, 40)
	run, ok := result.Restricted()
	if err != nil || !ok || run.Generation != math.MaxUint64 || len(run.Name) != 40 || len(result.WorkspaceID()) != 512 {
		t.Fatal("valid wire boundary refused")
	}
}

func TestClassificationSignedBody(t *testing.T) {
	for name, pair := range map[string][2]string{
		"ordinary workspace": {`"example"`, `" "`},
		"space":              {"}", " }"},
		"extra":              {"}", `,"extra":1}`},
		"duplicate":          {`"v":1`, `"v":1,"v":1`},
		"case":               {`"v":1`, `"V":1`},
		"escape":             {"restricted", `restric\u0074ed`},
		"unknown":            {"restricted", "other"},
		"ordinary with run":  {"restricted", "ordinary"},
		"owner":              {classificationOwner, strings.Repeat("e", 64)},
		"boot":               {strings.Repeat("b", 32), strings.Repeat("a", 32)},
		"nonce":              {strings.Repeat("c", 32), strings.Repeat("a", 32)},
		"time":               {`"expires_at":15`, `"expires_at":16`},
		"operation":          {"create", "resume"},
		"version":            {`"v":1`, `"v":2`},
		"workspace":          {`"example"`, `" "`},
		"long workspace":     {`"example"`, `"` + strings.Repeat("w", 513) + `"`},
		"run":                {"example-run", "-other"},
		"long run":           {"example-run", strings.Repeat("x", 41)},
		"missing generation": {`"generation":1,`, ""},
		"float":              {`"generation":1`, `"generation":1.0`},
		"overflow":           {`"generation":1`, `"generation":18446744073709551616`},
		"short work":         {`"work_deadline":40`, `"work_deadline":14`},
		"invalid work":       {`"work_deadline":40`, `"work_deadline":253402300800`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newClassificationFixture(t)
			f.ordinary = name == "ordinary workspace"
			c := f.classifier(t)
			c.state.nonce = func() string { return strings.Repeat("c", 32) }
			f.edit = func(body string) string {
				if !strings.Contains(body, pair[0]) {
					t.Fatal("missing fixture field")
				}
				return strings.Replace(body, pair[0], pair[1], 1)
			}
			result, err := c.Create(t.Context(), classificationOwner, 15)
			refusedClassification(t, result, err)
		})
	}
}

func TestClassificationReply(t *testing.T) {
	for name, edit := range map[string]func(*classificationFixture, *ClassificationReply){
		"status":     func(_ *classificationFixture, r *ClassificationReply) { r.Status = 201 },
		"unsigned":   func(_ *classificationFixture, r *ClassificationReply) { r.Proofs[0] = "" },
		"missing":    func(_ *classificationFixture, r *ClassificationReply) { r.Proofs = nil },
		"two proofs": func(_ *classificationFixture, r *ClassificationReply) { r.Proofs = append(r.Proofs, r.Proofs[0]) },
		"duplicate":  func(_ *classificationFixture, r *ClassificationReply) { r.Proofs[0] += "," + r.Proofs[0] },
		"padding":    func(_ *classificationFixture, r *ClassificationReply) { r.Proofs[0] += "=" },
		"bits": func(_ *classificationFixture, r *ClassificationReply) {
			const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
			last := len(r.Proofs[0]) - 1
			r.Proofs[0] = r.Proofs[0][:last] + string(alphabet[strings.IndexByte(alphabet, r.Proofs[0][last])+1])
		},
		"different signer": func(f *classificationFixture, r *ClassificationReply) {
			f.private = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"different issuer": func(f *classificationFixture, r *ClassificationReply) {
			f.issuer.KID = f.boot.ReceiptKID
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"different boot": func(f *classificationFixture, r *ClassificationReply) {
			f.boot.ReceiptKID = f.issuer.KID
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"different route": func(f *classificationFixture, r *ClassificationReply) {
			f.request.Path += "/"
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"different query": func(f *classificationFixture, r *ClassificationReply) {
			f.request.Body += " "
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"different response": func(_ *classificationFixture, r *ClassificationReply) {
			r.Body = strings.Replace(r.Body, "example-run", "changed", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newClassificationFixture(t)
			f.after = func(r *ClassificationReply) error { edit(f, r); return nil }
			result, err := f.classifier(t).Create(t.Context(), classificationOwner, 15)
			refusedClassification(t, result, err)
			if f.calls != 1 {
				t.Fatal("wrong exchange count")
			}
		})
	}
}

func TestClassificationSize(t *testing.T) {
	f := newClassificationFixture(t)
	c := f.classifier(t)
	request := ClassificationRequest{Method: "POST", Path: classificationPath, Body: "example"}
	for _, size := range []int{0, 1536, 1537} {
		body := strings.Repeat("x", size)
		reply := ClassificationReply{200, body, []string{f.proof(request, body)}}
		if c.state.verified([]byte(request.Body), reply) != (size == 1536) {
			t.Fatal("response read limit")
		}
	}
}

func TestClassificationCompletion(t *testing.T) {
	for _, name := range []string{"error", "cancel", "wall", "elapsed", "reverse"} {
		t.Run(name, func(t *testing.T) {
			f := newClassificationFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.after = func(_ *ClassificationReply) error {
				switch name {
				case "error":
					return errors.New("fixture detail")
				case "cancel":
					cancel()
				case "wall":
					f.now.wall = time.Unix(15, 0)
				case "elapsed":
					f.now.wall = time.Unix(9, 0)
					f.now.elapsed = 5 * time.Second
				case "reverse":
					f.now.elapsed = -1
				}
				return nil
			}
			c := f.classifier(t)
			result, err := c.Create(ctx, classificationOwner, 15)
			refusedClassification(t, result, err)
			if f.calls != 1 {
				t.Fatal("wrong exchange count")
			}
			if name == "wall" {
				copyOfClassifier := c
				f.after = nil
				f.now.wall = time.Unix(10, 0)
				result, err = copyOfClassifier.Create(t.Context(), classificationOwner, 15)
				refusedClassification(t, result, err)
				if f.calls != 1 {
					t.Fatal("observed expiry reversed")
				}
			}
		})
	}
}

func TestClassificationResume(t *testing.T) {
	for _, name := range []string{"owner", "nonce", "replay", "ordinary", "restricted", "workspace", "run", "generation", "deadline"} {
		t.Run(name, func(t *testing.T) {
			f := newClassificationFixture(t)
			f.ordinary = name == "restricted"
			c := f.classifier(t)
			previous, err := c.Create(t.Context(), classificationOwner, 15)
			if err != nil {
				t.Fatal(err)
			}
			other := classificationOwner
			calls := 2
			switch name {
			case "owner":
				other = strings.Repeat("c", 64)
				calls = 1
			case "nonce":
				c.state.nonce = func() string { return previous.nonce }
				calls = 1
			case "replay":
				saved := f.reply
				f.after = func(r *ClassificationReply) error { *r = saved; return nil }
			case "ordinary", "restricted":
				f.ordinary = !f.ordinary
			case "workspace":
				f.edit = func(b string) string { return strings.Replace(b, `"example"`, `"different"`, 1) }
			case "run":
				f.edit = func(b string) string { return strings.Replace(b, "example-run", "different", 1) }
			case "generation":
				f.edit = func(b string) string { return strings.Replace(b, `"generation":1`, `"generation":2`, 1) }
			case "deadline":
				f.edit = func(b string) string { return strings.Replace(b, `"work_deadline":40`, `"work_deadline":41`, 1) }
			}
			result, err := c.Resume(t.Context(), other, 15, previous)
			refusedClassification(t, result, err)
			if f.calls != calls {
				t.Fatal("wrong exchange count")
			}
		})
	}
}

// Interleave two outstanding requests on copies of the same classifier.
// A valid response for the other challenge is terminal on both.
func TestClassificationConcurrent(t *testing.T) {
	f := newClassificationFixture(t)
	c := f.classifier(t)
	type pending struct {
		request ClassificationRequest
		reply   chan ClassificationReply
	}
	calls := make(chan pending, 2)
	c.state.exchange = func(ctx context.Context, r ClassificationRequest) (ClassificationReply, error) {
		item := pending{r, make(chan ClassificationReply, 1)}
		calls <- item
		select {
		case reply := <-item.reply:
			return reply, nil
		case <-ctx.Done():
			return ClassificationReply{}, ctx.Err()
		}
	}
	done := make(chan error, 2)
	for range 2 {
		go func(copyOfClassifier Classifier) {
			_, err := copyOfClassifier.Create(t.Context(), classificationOwner, 15)
			done <- err
		}(c)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	receive := func() pending {
		select {
		case p := <-calls:
			return p
		case <-ctx.Done():
			t.Fatal("concurrent classification stalled")
		}
		return pending{}
	}
	a, b := receive(), receive()
	if a.request.Body == b.request.Body {
		t.Fatal("repeated challenge")
	}
	for _, pair := range [][2]pending{{a, b}, {b, a}} {
		reply, err := f.exchange(ctx, pair[0].request)
		if err != nil {
			t.Fatal(err)
		}
		pair[1].reply <- reply
	}
	denied(t, <-done)
	denied(t, <-done)
}

func TestClassificationTTLAndWorkDeadlineBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name           string
		expiry, work   int64
		advance, calls int
		want           bool
	}{
		{"ttl-before-now", 9, 40, 0, 0, false},
		{"ttl-at-now", 10, 40, 0, 0, false},
		{"ttl-after-now", 11, 40, 0, 1, true},
		{"interval-before-max", 39, 50, 0, 1, true},
		{"interval-at-max", 40, 50, 0, 1, true},
		{"interval-after-max", 41, 50, 0, 0, false},
		{"completion-before-ttl", 15, 40, 4, 1, true},
		{"completion-at-ttl", 15, 40, 5, 1, false},
		{"completion-after-ttl", 15, 40, 6, 1, false},
		{"work-before-ttl", 15, 14, 0, 1, false},
		{"work-at-ttl", 15, 15, 0, 1, true},
		{"work-after-ttl", 15, 16, 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClassificationFixture(t)
			f.boot.ValidUntil = 60
			f.issuer.ValidFrom, f.issuer.ValidUntil = 5, 60
			f.edit = func(body string) string {
				return strings.Replace(body, `"work_deadline":40`, fmt.Sprintf(`"work_deadline":%d`, tc.work), 1)
			}
			if tc.advance > 0 {
				f.after = func(*ClassificationReply) error {
					d := time.Duration(tc.advance) * time.Second
					f.now.wall, f.now.elapsed = f.now.wall.Add(d), f.now.elapsed+d
					return nil
				}
			}
			result, err := f.classifier(t).Create(t.Context(), classificationOwner, tc.expiry)
			if tc.want {
				if run, ok := result.Restricted(); err != nil || !ok || run.WorkDeadline != tc.work {
					t.Fatalf("expected classification, got err=%v ok=%v deadline=%d", err, ok, run.WorkDeadline)
				}
			} else {
				refusedClassification(t, result, err)
			}
			if f.calls != tc.calls {
				t.Fatalf("got %d exchanges, want %d", f.calls, tc.calls)
			}
		})
	}
}

func TestClassificationResumeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		at, expiry, replyWork int64
		calls                 int
		want                  bool
	}{
		{"before-work-deadline", 19, 20, 20, 2, true},
		{"before-work-extended", 19, 20, 21, 2, false},
		{"before-work-ttl-past-work", 19, 21, 20, 2, false},
		{"at-work-deadline", 20, 20, 20, 1, false},
		{"at-work-late-ttl", 20, 21, 20, 2, false},
		{"at-work-extended", 20, 21, 21, 2, false},
		{"after-work-deadline", 21, 22, 20, 2, false},
		{"after-work-extended", 21, 22, 22, 2, false},
		{"longer-interval-on-resume", 11, 42, 20, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newClassificationFixture(t)
			f.boot.ValidUntil = 80
			f.issuer.ValidFrom, f.issuer.ValidUntil = 5, 80
			workDeadline := int64(20)
			f.edit = func(body string) string {
				return strings.Replace(body, `"work_deadline":40`, fmt.Sprintf(`"work_deadline":%d`, workDeadline), 1)
			}
			c := f.classifier(t)
			previous, err := c.Create(t.Context(), classificationOwner, 15)
			if err != nil {
				t.Fatal(err)
			}
			f.now.wall, f.now.elapsed = time.Unix(tc.at, 0).UTC(), time.Duration(tc.at-10)*time.Second
			workDeadline = tc.replyWork
			result, err := c.Resume(t.Context(), classificationOwner, tc.expiry, previous)
			if tc.want {
				if run, ok := result.Restricted(); err != nil || !ok || run.WorkDeadline != 20 {
					t.Fatalf("expected resume, got err=%v ok=%v deadline=%d", err, ok, run.WorkDeadline)
				}
			} else {
				refusedClassification(t, result, err)
			}
			if f.calls != tc.calls {
				t.Fatalf("got %d exchanges, want %d", f.calls, tc.calls)
			}
		})
	}
}
