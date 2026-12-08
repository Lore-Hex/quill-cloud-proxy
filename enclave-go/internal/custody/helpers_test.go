package custody

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// testStart is the platform time at which every test begins.
const testStart int64 = 1_800_000_000

const (
	minute = time.Minute
	hour   = time.Hour
	day    = 24 * time.Hour
)

// fakeClock is the platform clock of a test. It moves only when told to.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Unix(testStart, 0)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *fakeClock) Set(unix int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = time.Unix(unix, 0)
}

func (c *fakeClock) Unix() int64 { return c.Now().Unix() }

// testRand is a deterministic byte stream: SHA-256(label || counter) blocks.
type testRand struct {
	mu      sync.Mutex
	label   string
	counter uint64
	buf     []byte
}

func newTestRand(label string) *testRand { return &testRand{label: label} }

func (r *testRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range p {
		if len(r.buf) == 0 {
			var counter [8]byte
			binary.BigEndian.PutUint64(counter[:], r.counter)
			r.counter++
			block := sha256.Sum256(append([]byte(r.label), counter[:]...))
			r.buf = block[:]
		}
		p[i] = r.buf[0]
		r.buf = r.buf[1:]
	}
	return len(p), nil
}

// failingRand fails every read.
type failingRand struct{}

func (failingRand) Read([]byte) (int, error) { return 0, errors.New("no randomness") }

// testDigest is a well-formed image digest for a named test image.
func testDigest(name string) string {
	sum := sha256.Sum256([]byte("image:" + name))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// testLauncher stands in for the launcher and for the token verifier. Its
// tokens are compact text of three base64url parts, the last one a MAC.
type testLauncher struct {
	clock  *fakeClock
	secret []byte
}

type testClaims struct {
	Audience string `json:"aud"`
	Digest   string `json:"digest"`
	Nonce    string `json:"nonce"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	Zone     string `json:"zone"`
	Instance string `json:"instance"`
}

func newTestLauncher(clock *fakeClock) *testLauncher {
	return &testLauncher{clock: clock, secret: []byte("test launcher")}
}

func (l *testLauncher) mint(audience, digest, zone, instance string, nonce [32]byte) []byte {
	return l.mintClaims(testClaims{
		Audience: audience,
		Digest:   digest,
		Nonce:    hex.EncodeToString(nonce[:]),
		IssuedAt: l.clock.Unix(),
		Expires:  l.clock.Unix() + 3600,
		Zone:     zone,
		Instance: instance,
	})
}

func (l *testLauncher) mintClaims(claims testClaims) []byte {
	payload, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	signed := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"test"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(signed))
	return []byte(signed + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))
}

func (l *testLauncher) VerifyToken(_ context.Context, token []byte, audience string) (PeerEvidence, error) {
	parts := strings.Split(string(token), ".")
	if len(parts) != 3 {
		return PeerEvidence{}, errors.New("test launcher: not a token")
	}
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	given, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || !hmac.Equal(given, mac.Sum(nil)) {
		return PeerEvidence{}, errors.New("test launcher: signature")
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return PeerEvidence{}, errors.New("test launcher: payload")
	}
	var claims testClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return PeerEvidence{}, errors.New("test launcher: claims")
	}
	now := l.clock.Unix()
	if claims.Audience != audience {
		return PeerEvidence{}, errors.New("test launcher: audience")
	}
	if now >= claims.Expires {
		return PeerEvidence{}, errors.New("test launcher: expired")
	}
	if claims.IssuedAt > now+60 {
		return PeerEvidence{}, errors.New("test launcher: not yet valid")
	}
	evidence := PeerEvidence{
		ImageDigest: claims.Digest,
		IssuedAt:    time.Unix(claims.IssuedAt, 0),
		ExpiresAt:   time.Unix(claims.Expires, 0),
		Zone:        claims.Zone,
		InstanceID:  claims.Instance,
	}
	nonce, err := hex.DecodeString(claims.Nonce)
	if err != nil || len(nonce) != len(evidence.Nonce) {
		return PeerEvidence{}, errors.New("test launcher: nonce")
	}
	copy(evidence.Nonce[:], nonce)
	return evidence, nil
}

// stubTokens is a token verifier that answers the same for every token.
type stubTokens struct {
	evidence PeerEvidence
	err      error
}

func (s stubTokens) VerifyToken(context.Context, []byte, string) (PeerEvidence, error) {
	return s.evidence, s.err
}

// testSigner stands in for the publish workflow and for the sidecar's
// signature check. A bundle is "test-bundle <workflow> <integrated time>
// <mac>"; only the gcp workflow verifies.
type testSigner struct {
	mu     sync.Mutex
	secret []byte
	calls  int
	down   bool
	// during, if set, runs inside every check, as time passes during one.
	during func()
}

const gcpWorkflow = "gcp"

func newTestSigner() *testSigner { return &testSigner{secret: []byte("test publish workflow")} }

func (s *testSigner) sign(workflow string, document []byte, integrated int64) []byte {
	mac := hmac.New(sha256.New, s.secret)
	fmt.Fprintf(mac, "%s %d ", workflow, integrated)
	mac.Write(document)
	return []byte(fmt.Sprintf("test-bundle %s %d %s", workflow, integrated, hex.EncodeToString(mac.Sum(nil))))
}

func (s *testSigner) VerifyCustodyList(_ context.Context, document, bundle []byte) (time.Time, error) {
	s.mu.Lock()
	s.calls++
	down, during := s.down, s.during
	s.mu.Unlock()
	if during != nil {
		during()
	}
	if down {
		return time.Time{}, errors.New("test signer: the check is unavailable")
	}
	fields := strings.Fields(string(bundle))
	if len(fields) != 4 || fields[0] != "test-bundle" {
		return time.Time{}, errors.New("test signer: not a bundle in the accepted format")
	}
	integrated, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return time.Time{}, errors.New("test signer: integrated time")
	}
	// A refusal comes with the time the bundle claims all the same, as a
	// careless verifier might return it: the error alone must be enough.
	if fields[1] != gcpWorkflow {
		return time.Unix(integrated, 0), errors.New("test signer: signed by another workflow")
	}
	if !bytes.Equal(bundle, s.sign(fields[1], document, integrated)) {
		return time.Unix(integrated, 0), errors.New("test signer: signature")
	}
	return time.Unix(integrated, 0), nil
}

func (s *testSigner) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *testSigner) setDown(down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down = down
}

// listDocument writes a custody list in the publisher's layout: two-space
// indentation and a final line break.
func listDocument(issuedAt, expiresAt int64, digests ...string) []byte {
	sorted := slices.Clone(digests)
	slices.Sort(sorted)
	var b strings.Builder
	b.WriteString("{\n")
	fmt.Fprintf(&b, "  \"schema\": %q,\n", custodyListSchema)
	fmt.Fprintf(&b, "  \"plane\": %q,\n", custodyListPlane)
	fmt.Fprintf(&b, "  \"issued_at\": %d,\n", issuedAt)
	fmt.Fprintf(&b, "  \"expires_at\": %d,\n", expiresAt)
	b.WriteString("  \"image_digests\": [\n")
	for i, digest := range sorted {
		fmt.Fprintf(&b, "    %q", digest)
		if i < len(sorted)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ]\n}\n")
	return []byte(b.String())
}

const listLifetime = 14 * 24 * 60 * 60

// testFleet is several instances in one process: one clock, one launcher,
// one publish workflow, and a drop that is a map.
type testFleet struct {
	t        *testing.T
	clock    *fakeClock
	launcher *testLauncher
	signer   *testSigner
	// drop holds requests and responses by name, as the bucket would.
	drop      map[string][]byte
	instances []*testInstance
	started   int
}

func newTestFleet(t *testing.T) *testFleet {
	t.Helper()
	clock := newFakeClock()
	return &testFleet{
		t:        t,
		clock:    clock,
		launcher: newTestLauncher(clock),
		signer:   newTestSigner(),
		drop:     map[string][]byte{},
	}
}

// publish signs a list issued now and valid for 14 days.
func (f *testFleet) publish(digests ...string) (document, bundle []byte) {
	return f.publishAt(f.clock.Unix(), digests...)
}

func (f *testFleet) publishAt(issuedAt int64, digests ...string) (document, bundle []byte) {
	document = listDocument(issuedAt, issuedAt+listLifetime, digests...)
	return document, f.signer.sign(gcpWorkflow, document, issuedAt)
}

// testInstance is one enclave of a test fleet.
type testInstance struct {
	fleet    *testFleet
	name     string
	digest   string
	zone     string
	identity *Identity
	lists    *ListState
	keyring  *Keyring
	handoff  *Handoff
	// refresh, if set, runs when the hand-off asks for the list once more.
	refresh   func()
	refreshes int
	stopped   bool
}

// start boots an instance of an image in a zone. It has no accepted list
// and no epoch yet.
func (f *testFleet) start(name, digest, zone string) *testInstance {
	f.t.Helper()
	f.started++
	instance := &testInstance{fleet: f, name: name, digest: digest, zone: zone}
	random := newTestRand(fmt.Sprintf("instance %d %s", f.started, name))
	var err error
	if instance.identity, err = NewIdentity(random); err != nil {
		f.t.Fatalf("NewIdentity: %v", err)
	}
	if instance.lists, err = NewListState(digest, f.signer, f.clock.Now); err != nil {
		f.t.Fatalf("NewListState: %v", err)
	}
	instance.keyring, err = NewKeyring(KeyringOptions{
		Now: f.clock.Now, Rand: random, SelfDigest: digest, SelfZone: zone, Lists: instance.lists,
	})
	if err != nil {
		f.t.Fatalf("NewKeyring: %v", err)
	}
	instance.handoff, err = NewHandoff(HandoffOptions{
		Identity: instance.identity,
		Keyring:  instance.keyring,
		Lists:    instance.lists,
		Tokens:   f.launcher,
		Now:      f.clock.Now,
		Rand:     random,
		RefreshList: func(context.Context) {
			instance.refreshes++
			if instance.refresh != nil {
				instance.refresh()
			}
		},
	})
	if err != nil {
		f.t.Fatalf("NewHandoff: %v", err)
	}
	f.instances = append(f.instances, instance)
	return instance
}

// startWith boots an instance and has it accept a list.
func (f *testFleet) startWith(name, digest, zone string, document, bundle []byte) *testInstance {
	f.t.Helper()
	instance := f.start(name, digest, zone)
	instance.mustAccept(document, bundle)
	return instance
}

// token mints the instance's peer token: bound to its card, for the peer
// audience.
func (i *testInstance) token() []byte {
	return i.fleet.launcher.mint(AudiencePeer, i.digest, i.zone, "vm-"+i.name, i.identity.Binding())
}

func (i *testInstance) mustAccept(document, bundle []byte) {
	i.fleet.t.Helper()
	adopted, err := i.lists.Offer(context.Background(), document, bundle)
	if err != nil || !adopted {
		i.fleet.t.Fatalf("%s: list not accepted: adopted=%v err=%v", i.name, adopted, err)
	}
}

func (i *testInstance) mustCreate() EpochRecord {
	i.fleet.t.Helper()
	record, err := i.keyring.Create()
	if err != nil {
		i.fleet.t.Fatalf("%s: Create: %v", i.name, err)
	}
	return record
}

func (i *testInstance) mustRequest() ([]byte, RequestID) {
	i.fleet.t.Helper()
	message, id, err := i.handoff.BuildRequest(i.token())
	if err != nil {
		i.fleet.t.Fatalf("%s: BuildRequest: %v", i.name, err)
	}
	return message, id
}

func (i *testInstance) mustAnswer(request []byte) []byte {
	i.fleet.t.Helper()
	response, _, err := i.handoff.Answer(context.Background(), request, i.token())
	if err != nil {
		i.fleet.t.Fatalf("%s: Answer: %v", i.name, err)
	}
	return response
}

func (i *testInstance) mustMerge(response []byte) MergeResult {
	i.fleet.t.Helper()
	result, err := i.handoff.Accept(context.Background(), response)
	if err != nil {
		i.fleet.t.Fatalf("%s: Accept: %v", i.name, err)
	}
	return result
}

// take has this instance request, donor answer, and this instance merge.
func (i *testInstance) take(donor *testInstance) MergeResult {
	i.fleet.t.Helper()
	request, _ := i.mustRequest()
	return i.mustMerge(donor.mustAnswer(request))
}

// epochIDs returns the ids of the unexpired epochs the instance holds, in
// ascending order.
func (i *testInstance) epochIDs() []EpochID { return i.keyring.heldIDs(i.keyring.now().Unix()) }

// mustHex decodes fixed test input.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex in test: %v", err)
	}
	return b
}

func ids(list ...EpochID) []EpochID { return list }
