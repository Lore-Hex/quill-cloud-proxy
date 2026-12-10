package manager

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
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

const testListLifetime int64 = 14 * 24 * 60 * 60

// testRand is a deterministic, concurrency-safe byte stream.
type testRand struct {
	mu      sync.Mutex
	label   string
	counter uint64
	buf     []byte
}

func newTestRand(label string) *testRand {
	return &testRand{label: label}
}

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

func testDigest(name string) string {
	sum := sha256.Sum256([]byte("image:" + name))
	return "sha256:" + hex.EncodeToString(sum[:])
}

type memObject struct {
	name       string
	data       []byte
	size       int64
	generation int64
	created    time.Time
}

type storeReadEvent struct {
	name       string
	generation int64
	limit      int64
	bytesRead  int64
	at         time.Time
}

type storeListEvent struct {
	prefix     string
	startAfter string
	limit      int
	returned   int
	at         time.Time
}

// virtualClock reads synctest's time.Now() plus an adjustable offset so tests
// that exercise multi-day epoch lifetimes (6-day rotation, 42-day expiry) can
// fast-forward idle days without simulating hundreds of thousands of 5s polls.
type virtualClock struct {
	offsetNs atomic.Int64
}

func (c *virtualClock) Now() time.Time {
	return time.Now().Add(time.Duration(c.offsetNs.Load()))
}

func (c *virtualClock) Jump(d time.Duration) {
	c.offsetNs.Add(int64(d))
}

// memStore is an in-memory Store that enforces create-only semantics,
// monotonic generations, name ordering, read limits and virtual-clock
// creation times. It also supports planting arbitrary objects and recording
// operations for budget assertions.
type memStore struct {
	mu sync.Mutex

	nowFn   func() time.Time
	objects map[string]memObject
	nextGen int64

	// Fault and test hooks.
	failAll         bool
	failCreateReq   bool
	ignoreLockExist bool // when true, Create on lockCreateObject overwrites instead of ErrExists
	panicOnceOnOp   string
	panicked        bool
	forbidWritesAt  *atomic.Bool
	writeAfterStop  int

	// Operation logs for assertions.
	listCalls      []storeListEvent
	readCalls      []storeReadEvent
	createCalls    []string
	deleteCalls    []ObjectInfo
	lockReadCount  int
	maxReadBytes   int64
	totalReadBytes int64
}

func newMemStore() *memStore {
	return &memStore{
		nowFn:   time.Now,
		objects: map[string]memObject{},
		nextGen: 1,
	}
}

func (s *memStore) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// plant inserts an arbitrary object directly into the store without going
// through a manager. If sizeOverride > 0, ObjectInfo.Size reports sizeOverride
// even if data is smaller (handy for huge synthetic objects without allocating
// gigabytes in tests), while Read enforces limit against sizeOverride too.
func (s *memStore) plant(name string, data []byte, created time.Time, sizeOverride int64) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	gen := s.nextGen
	s.nextGen++
	sz := int64(len(data))
	if sizeOverride > 0 {
		sz = sizeOverride
	}
	s.objects[name] = memObject{
		name:       name,
		data:       bytes.Clone(data),
		size:       sz,
		generation: gen,
		created:    created,
	}
	return gen
}

func (s *memStore) countPrefix(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) {
			n++
		}
	}
	return n
}

func (s *memStore) namesWithPrefix(prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (s *memStore) get(name string) (memObject, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj, ok := s.objects[name]
	return obj, ok
}

func (s *memStore) maybePanicLocked(op string) {
	if s.panicOnceOnOp == op && !s.panicked {
		s.panicked = true
		panic("test store panic on " + op)
	}
}

func (s *memStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybePanicLocked("list")
	if s.failAll {
		return nil, errors.New("store unavailable")
	}
	names := make([]string, 0, len(s.objects))
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) && name > startAfter {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if limit > 0 && len(names) > limit {
		names = names[:limit]
	}
	out := make([]ObjectInfo, 0, len(names))
	for _, name := range names {
		obj := s.objects[name]
		out = append(out, ObjectInfo{
			Name:       obj.name,
			Size:       obj.size,
			Generation: obj.generation,
			Created:    obj.created,
		})
	}
	s.listCalls = append(s.listCalls, storeListEvent{
		prefix:     prefix,
		startAfter: startAfter,
		limit:      limit,
		returned:   len(out),
		at:         s.now(),
	})
	return out, nil
}

func (s *memStore) Read(ctx context.Context, name string, generation int64, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybePanicLocked("read")
	if strings.HasPrefix(name, prefixLocks) {
		s.lockReadCount++
	}
	if s.failAll {
		return nil, errors.New("store unavailable")
	}
	obj, ok := s.objects[name]
	if !ok || obj.generation != generation {
		return nil, errors.New("object or generation not found")
	}
	sz := int64(len(obj.data))
	if obj.size > sz {
		sz = obj.size
	}
	s.readCalls = append(s.readCalls, storeReadEvent{
		name:       name,
		generation: generation,
		limit:      limit,
		bytesRead:  sz,
		at:         s.now(),
	})
	if obj.size > limit || int64(len(obj.data)) > limit {
		return nil, errors.New("object exceeds read limit")
	}
	if sz > s.maxReadBytes {
		s.maxReadBytes = sz
	}
	s.totalReadBytes += sz
	return bytes.Clone(obj.data), nil
}

func (s *memStore) Create(ctx context.Context, name string, data []byte) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forbidWritesAt != nil && s.forbidWritesAt.Load() {
		s.writeAfterStop++
	}
	s.maybePanicLocked("create")
	if s.failAll {
		return 0, errors.New("store unavailable")
	}
	if s.failCreateReq && strings.HasPrefix(name, prefixRequests) {
		return 0, errors.New("request create unavailable")
	}
	if _, exists := s.objects[name]; exists {
		if !(s.ignoreLockExist && name == lockCreateObject) {
			return 0, ErrExists
		}
	}
	gen := s.nextGen
	s.nextGen++
	s.objects[name] = memObject{
		name:       name,
		data:       bytes.Clone(data),
		size:       int64(len(data)),
		generation: gen,
		created:    s.now(),
	}
	s.createCalls = append(s.createCalls, name)
	return gen, nil
}

func (s *memStore) Delete(ctx context.Context, name string, generation int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forbidWritesAt != nil && s.forbidWritesAt.Load() {
		s.writeAfterStop++
	}
	s.maybePanicLocked("delete")
	if s.failAll {
		return errors.New("store unavailable")
	}
	obj, ok := s.objects[name]
	if !ok {
		return nil
	}
	if obj.generation != generation {
		return nil
	}
	delete(s.objects, name)
	s.deleteCalls = append(s.deleteCalls, ObjectInfo{
		Name:       obj.name,
		Size:       obj.size,
		Generation: obj.generation,
		Created:    obj.created,
	})
	return nil
}

type testTokenClaims struct {
	Audience string `json:"aud"`
	Digest   string `json:"digest"`
	Nonce    string `json:"nonce"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	Zone     string `json:"zone"`
	Instance string `json:"instance"`
}

type mintRecord struct {
	audience string
	binding  [32]byte
	at       time.Time
	err      error
}

// testLauncher mints and verifies compact HMAC tokens for tests without
// external cryptography. It can fail, delay, gate, or record concurrency.
type testLauncher struct {
	mu              sync.Mutex
	nowFn           func() time.Time
	verifyNowFn     func() time.Time // issuer and verifier clocks may differ
	secret          []byte
	failVerify      bool
	failPeerMint    bool
	failDocMint     bool
	mintDelay       time.Duration
	mintGate        chan struct{} // if non-nil, Mint blocks until closed or ctx.Done
	verifyDelay     time.Duration
	verifyEnteredCh chan struct{}
	verifyGate      chan struct{}

	activeMints       int
	maxConcurrentMint int
	mints             []mintRecord

	activeVerifies       int
	maxConcurrentVerify  int
	verifyCalls          int
	selfClaimsFailRemain int
}

func newTestLauncher() *testLauncher {
	return &testLauncher{nowFn: time.Now, secret: []byte("manager-test-launcher")}
}

func (l *testLauncher) now() time.Time {
	if l.nowFn != nil {
		return l.nowFn()
	}
	return time.Now()
}

func (l *testLauncher) mintFor(digest, zone, instanceID string) func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
	return func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
		l.mu.Lock()
		l.activeMints++
		if l.activeMints > l.maxConcurrentMint {
			l.maxConcurrentMint = l.activeMints
		}
		delay := l.mintDelay
		gate := l.mintGate
		failPeer := l.failPeerMint
		failDoc := l.failDocMint
		l.mu.Unlock()

		defer func() {
			l.mu.Lock()
			l.activeMints--
			l.mu.Unlock()
		}()

		if gate != nil {
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if delay > 0 {
			if !waitTimer(ctx, delay) {
				return nil, ctx.Err()
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		var err error
		if audience == custody.AudiencePeer && failPeer {
			err = errors.New("peer mint failed")
		}
		if audience == custody.AudienceSealingKey && failDoc {
			err = errors.New("doc mint failed")
		}
		now := l.now()
		l.mu.Lock()
		l.mints = append(l.mints, mintRecord{audience: audience, binding: binding, at: now, err: err})
		l.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return l.signClaims(testTokenClaims{
			Audience: audience,
			Digest:   digest,
			Nonce:    hex.EncodeToString(binding[:]),
			IssuedAt: now.Unix(),
			Expires:  now.Unix() + 3600,
			Zone:     zone,
			Instance: instanceID,
		}), nil
	}
}

func (l *testLauncher) signClaims(claims testTokenClaims) []byte {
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

func (l *testLauncher) SelfClaims(token []byte) (digest, zone, instanceID string, err error) {
	l.mu.Lock()
	if l.selfClaimsFailRemain > 0 {
		l.selfClaimsFailRemain--
		l.mu.Unlock()
		return "", "", "", errors.New("self claims unavailable")
	}
	l.mu.Unlock()
	parts := strings.Split(string(token), ".")
	if len(parts) != 3 {
		return "", "", "", errors.New("not a token")
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return "", "", "", err
	}
	var claims testTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", "", "", err
	}
	return claims.Digest, claims.Zone, claims.Instance, nil
}

func (l *testLauncher) VerifyToken(ctx context.Context, token []byte, audience string) (custody.PeerEvidence, error) {
	l.mu.Lock()
	l.verifyCalls++
	l.activeVerifies++
	if l.activeVerifies > l.maxConcurrentVerify {
		l.maxConcurrentVerify = l.activeVerifies
	}
	delay := l.verifyDelay
	entered := l.verifyEnteredCh
	gate := l.verifyGate
	fail := l.failVerify
	l.mu.Unlock()

	defer func() {
		l.mu.Lock()
		l.activeVerifies--
		l.mu.Unlock()
	}()

	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return custody.PeerEvidence{}, ctx.Err()
		}
	}
	if delay > 0 {
		if !waitTimer(ctx, delay) {
			return custody.PeerEvidence{}, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return custody.PeerEvidence{}, err
	}
	if fail {
		return custody.PeerEvidence{}, errors.New("token verifier failed")
	}

	parts := strings.Split(string(token), ".")
	if len(parts) != 3 {
		return custody.PeerEvidence{}, errors.New("not a token")
	}
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	given, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || !hmac.Equal(given, mac.Sum(nil)) {
		return custody.PeerEvidence{}, errors.New("bad signature")
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return custody.PeerEvidence{}, errors.New("bad payload")
	}
	var claims testTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return custody.PeerEvidence{}, errors.New("bad claims")
	}
	now := l.now().Unix()
	if l.verifyNowFn != nil {
		now = l.verifyNowFn().Unix()
	}
	if claims.Audience != audience {
		return custody.PeerEvidence{}, errors.New("wrong audience")
	}
	if now >= claims.Expires {
		return custody.PeerEvidence{}, errors.New("expired")
	}
	if claims.IssuedAt > now+60 {
		return custody.PeerEvidence{}, errors.New("future iat")
	}
	nonceBytes, err := hex.DecodeString(claims.Nonce)
	if err != nil || len(nonceBytes) != 32 {
		return custody.PeerEvidence{}, errors.New("bad nonce")
	}
	var ev custody.PeerEvidence
	ev.ImageDigest = claims.Digest
	ev.IssuedAt = time.Unix(claims.IssuedAt, 0)
	ev.ExpiresAt = time.Unix(claims.Expires, 0)
	ev.Zone = claims.Zone
	ev.InstanceID = claims.Instance
	copy(ev.Nonce[:], nonceBytes)
	return ev, nil
}

// testListPublisher publishes and verifies signed custody lists in tests.
type testListPublisher struct {
	mu sync.Mutex

	nowFn           func() time.Time
	secret          []byte
	pairs           []ListPair
	failVerify      bool
	failFetch       bool
	verifyDelay     time.Duration
	verifyEnteredCh chan struct{}
	verifyGate      chan struct{}

	// Optional independent trust hosts; nil keeps the original one-pair fixture.
	hostPairs           []ListPair
	hostFailed          []bool
	fetchCount          int
	verifyCount         int
	activeVerifies      int
	maxConcurrentVerify int
}

func newTestListPublisher() *testListPublisher {
	return &testListPublisher{nowFn: time.Now, secret: []byte("manager-test-list-signer")}
}

func (p *testListPublisher) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

func (p *testListPublisher) buildPair(issuedAt int64, digests ...string) ListPair {
	sorted := slices.Clone(digests)
	slices.Sort(sorted)
	var b strings.Builder
	b.WriteString("{\n")
	b.WriteString("  \"schema\": \"tr.custody-accepted/1\",\n")
	b.WriteString("  \"plane\": \"gcp\",\n")
	fmt.Fprintf(&b, "  \"issued_at\": %d,\n", issuedAt)
	fmt.Fprintf(&b, "  \"expires_at\": %d,\n", issuedAt+testListLifetime)
	b.WriteString("  \"image_digests\": [\n")
	for i, d := range sorted {
		fmt.Fprintf(&b, "    %q", d)
		if i < len(sorted)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ]\n}\n")
	doc := []byte(b.String())
	return ListPair{Document: doc, Bundle: p.sign(doc, issuedAt)}
}

func (p *testListPublisher) publish(digests ...string) ListPair {
	pair := p.buildPair(p.now().Unix(), digests...)
	p.mu.Lock()
	p.pairs = []ListPair{pair}
	p.mu.Unlock()
	return pair
}

func (p *testListPublisher) publishAt(issuedAt int64, digests ...string) ListPair {
	pair := p.buildPair(issuedAt, digests...)
	p.mu.Lock()
	p.pairs = []ListPair{pair}
	p.mu.Unlock()
	return pair
}

func (p *testListPublisher) setPairs(pairs ...ListPair) {
	p.mu.Lock()
	p.pairs = slices.Clone(pairs)
	p.mu.Unlock()
}

func (p *testListPublisher) sign(doc []byte, integrated int64) []byte {
	mac := hmac.New(sha256.New, p.secret)
	fmt.Fprintf(mac, "gcp %d ", integrated)
	mac.Write(doc)
	return []byte(fmt.Sprintf("test-bundle gcp %d %s", integrated, hex.EncodeToString(mac.Sum(nil))))
}

func (p *testListPublisher) FetchLists(ctx context.Context) ([]ListPair, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fetchCount++
	if p.failFetch {
		return nil, errors.New("trust hosts unavailable")
	}
	pairs := p.pairs
	if p.hostPairs != nil {
		pairs = nil
		for i, pair := range p.hostPairs {
			if i >= len(p.hostFailed) || !p.hostFailed[i] {
				pairs = append(pairs, pair)
			}
		}
		if len(pairs) == 0 {
			return nil, errors.New("both trust hosts unavailable")
		}
	}
	out := make([]ListPair, len(pairs))
	for i, pair := range pairs {
		out[i] = ListPair{Document: bytes.Clone(pair.Document), Bundle: bytes.Clone(pair.Bundle)}
	}
	return out, nil
}

func (p *testListPublisher) VerifyCustodyList(ctx context.Context, document, bundle []byte) (time.Time, error) {
	p.mu.Lock()
	p.verifyCount++
	p.activeVerifies++
	if p.activeVerifies > p.maxConcurrentVerify {
		p.maxConcurrentVerify = p.activeVerifies
	}
	delay := p.verifyDelay
	entered := p.verifyEnteredCh
	gate := p.verifyGate
	fail := p.failVerify
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		p.activeVerifies--
		p.mu.Unlock()
	}()

	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		}
	}
	if delay > 0 {
		if !waitTimer(ctx, delay) {
			return time.Time{}, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if fail {
		return time.Time{}, errors.New("list signature failed")
	}
	fields := strings.Fields(string(bundle))
	if len(fields) != 4 || fields[0] != "test-bundle" || fields[1] != "gcp" {
		return time.Time{}, errors.New("bad bundle format")
	}
	integrated, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return time.Time{}, errors.New("bad integrated time")
	}
	if !bytes.Equal(bundle, p.sign(document, integrated)) {
		return time.Time{}, errors.New("bad list mac")
	}
	return time.Unix(integrated, 0), nil
}

// testLog captures log lines safely across goroutines.
type testLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *testLog) Logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
}

func (l *testLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

func (l *testLog) countPrefix(prefix string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if strings.HasPrefix(line, prefix) {
			n++
		}
	}
	return n
}

func (l *testLog) contains(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

// testNode runs one Manager instance in a test cluster.
type testNode struct {
	name     string
	digest   string
	zone     string
	mgr      *Manager
	logs     *testLog
	cancel   context.CancelFunc
	done     chan struct{}
	stopOnce sync.Once
}

func startNode(
	t *testing.T,
	parentCtx context.Context,
	store Store,
	launcher *testLauncher,
	lists *testListPublisher,
	name, digest, zone string,
	beforeRun func(*Manager),
) *testNode {
	return startNodeWithClock(t, parentCtx, store, launcher, lists, time.Now, name, digest, zone, beforeRun)
}

func startNodeWithClock(
	t *testing.T,
	parentCtx context.Context,
	store Store,
	launcher *testLauncher,
	lists *testListPublisher,
	nowFn func() time.Time,
	name, digest, zone string,
	beforeRun func(*Manager),
) *testNode {
	t.Helper()
	logs := &testLog{}
	mgr, err := New(Options{
		Store:      store,
		Mint:       launcher.mintFor(digest, zone, "vm-"+name),
		SelfClaims: launcher.SelfClaims,
		Tokens:     launcher,
		Lists:      lists,
		FetchLists: lists.FetchLists,
		Now:        nowFn,
		Rand:       newTestRand("node-" + name),
		Logf:       logs.Logf,
	})
	if err != nil {
		t.Fatalf("New(%s): %v", name, err)
	}
	if beforeRun != nil {
		beforeRun(mgr)
	}
	ctx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.Run(ctx)
	}()
	return &testNode{
		name:   name,
		digest: digest,
		zone:   zone,
		mgr:    mgr,
		logs:   logs,
		cancel: cancel,
		done:   done,
	}
}

func (n *testNode) stop() {
	n.stopOnce.Do(func() {
		n.cancel()
		<-n.done
	})
}

// decodedEnvelope parses a /sealing-key body and verifies its attestation token
// and document binding against launcher.
type decodedEnvelope struct {
	Document []byte
	Token    []byte
	AttKind  string
	Evidence custody.PeerEvidence
}

func verifySealingKeyEnvelope(t *testing.T, launcher *testLauncher, body []byte) decodedEnvelope {
	t.Helper()
	var wire struct {
		Document string `json:"document"`
		Att      string `json:"att"`
		AttKind  string `json:"att_kind"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		t.Fatalf("unmarshal sealing-key envelope: %v", err)
	}
	if wire.AttKind != custody.AttestationKind {
		t.Fatalf("att_kind = %q, want %q", wire.AttKind, custody.AttestationKind)
	}
	docBytes, err := base64.StdEncoding.Strict().DecodeString(wire.Document)
	if err != nil {
		t.Fatalf("decode document base64: %v", err)
	}
	wantBinding, err := custody.DocumentBinding(docBytes)
	if err != nil {
		t.Fatalf("DocumentBinding: %v", err)
	}
	ev, err := launcher.VerifyToken(context.Background(), []byte(wire.Att), custody.AudienceSealingKey)
	if err != nil {
		t.Fatalf("VerifyToken on published sealing key: %v", err)
	}
	if ev.Nonce != wantBinding {
		t.Fatalf("published token nonce mismatch: got %x, want %x", ev.Nonce, wantBinding)
	}
	return decodedEnvelope{
		Document: docBytes,
		Token:    []byte(wire.Att),
		AttKind:  wire.AttKind,
		Evidence: ev,
	}
}

func documentEpochIDs(t *testing.T, docBytes []byte) (advertised, pending, openOnly []string) {
	t.Helper()
	var doc struct {
		Epochs []struct {
			EpochID string `json:"epoch_id"`
		} `json:"epochs"`
		Pending []struct {
			EpochID string `json:"epoch_id"`
		} `json:"pending"`
		OpenOnly []struct {
			EpochID string `json:"epoch_id"`
		} `json:"open_only"`
	}
	if err := json.Unmarshal(docBytes, &doc); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	for _, e := range doc.Epochs {
		advertised = append(advertised, e.EpochID)
	}
	for _, e := range doc.Pending {
		pending = append(pending, e.EpochID)
	}
	for _, e := range doc.OpenOnly {
		openOnly = append(openOnly, e.EpochID)
	}
	return advertised, pending, openOnly
}

func epochIDSet(kr *custody.Keyring) []string {
	if kr == nil {
		return nil
	}
	pub := kr.Public()
	out := make([]string, 0, len(pub))
	for _, e := range pub {
		out = append(out, e.Record.EpochID.String())
	}
	sort.Strings(out)
	return out
}

// waitTimer waits for duration d or until ctx ends, for the stand-ins of
// these tests. It returns true if the timer fired while ctx was still active.
// The manager itself waits through waitLoop and loopTimer.
func waitTimer(ctx context.Context, d time.Duration) bool {
	if err := ctx.Err(); err != nil {
		return false
	}
	timer := time.NewTimer(max(d, 0))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

// scriptedStore adds only dependency boundaries: latency/errors before a call,
// an ambiguous/blocked acknowledged create, a blocked read, and listing
// observations. Hooks run outside memStore's mutex and must respect ctx. Tests
// install hooks before Run; mutable scripts synchronize their own state.
type scriptedStore struct {
	Store
	before      func(context.Context, string, string) error
	afterCreate func(context.Context, string, []byte) error
	afterRead   func(context.Context, string, []byte) error
	afterList   func(string, string, int, []ObjectInfo)
}

func (s *scriptedStore) enter(ctx context.Context, op, name string) error {
	if s.before != nil {
		return s.before(ctx, op, name)
	}
	return ctx.Err()
}
func (s *scriptedStore) List(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, error) {
	if err := s.enter(ctx, "list", prefix); err != nil {
		return nil, err
	}
	objects, err := s.Store.List(ctx, prefix, after, limit)
	if s.afterList != nil {
		s.afterList(prefix, after, limit, objects)
	}
	return objects, err
}
func (s *scriptedStore) Read(ctx context.Context, name string, gen, limit int64) ([]byte, error) {
	if err := s.enter(ctx, "read", name); err != nil {
		return nil, err
	}
	b, err := s.Store.Read(ctx, name, gen, limit)
	if err == nil && s.afterRead != nil {
		err = s.afterRead(ctx, name, b)
	}
	return b, err
}
func (s *scriptedStore) Create(ctx context.Context, name string, b []byte) (int64, error) {
	if err := s.enter(ctx, "create", name); err != nil {
		return 0, err
	}
	gen, err := s.Store.Create(ctx, name, b)
	if err == nil && s.afterCreate != nil {
		err = s.afterCreate(ctx, name, b)
	}
	return gen, err
}
func (s *scriptedStore) Delete(ctx context.Context, name string, gen int64) error {
	if err := s.enter(ctx, "delete", name); err != nil {
		return err
	}
	return s.Store.Delete(ctx, name, gen)
}
