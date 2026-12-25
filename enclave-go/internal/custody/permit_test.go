package custody

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// runningPermit is a permit whose running clock the test moves, and which the
// test can give up. Its custody end lies after every clock of the tests.
type runningPermit struct {
	reading atomic.Int64
	end     time.Duration
	givenUp atomic.Bool
}

func (p *runningPermit) permit() Permit {
	return Permit{
		CustodyEnd: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
		Running:    func() time.Duration { return time.Duration(p.reading.Load()) },
		RunningEnd: p.end,
		Stands:     func() bool { return !p.givenUp.Load() },
	}
}

// pastEnd moves the running clock to the permit's end.
func (p *runningPermit) pastEnd() { p.reading.Store(int64(p.end)) }

// The steady clock takes no lock: once the platform clock has answered, a
// reading waits for nothing, so no wait can come between a reading and the
// decision made with it.
func TestSteadyClockTakesNoLock(t *testing.T) {
	locker := reflect.TypeOf((*sync.Locker)(nil)).Elem()
	clock := reflect.TypeOf((*steadyClock)(nil)).Elem()
	for i := 0; i < clock.NumField(); i++ {
		if field := clock.Field(i); reflect.PointerTo(field.Type).Implements(locker) {
			t.Errorf("the steady clock has the lock %s, which a reader could wait for", field.Name)
		}
	}
}

// A reader whose platform clock is slow to answer holds up no other reader
// of the same steady clock, and is given, once its platform clock has
// answered, the later of that answer and what the clock gave meanwhile.
func TestSteadyClockReaderWaitsForNoOtherReader(t *testing.T) {
	var clock steadyClock
	entered, resume := make(chan struct{}), make(chan struct{})
	slow := make(chan time.Time, 1)
	go func() {
		slow <- clock.read(func() time.Time {
			close(entered)
			<-resume
			return time.Unix(100, 0)
		})
	}()
	<-entered
	fast := make(chan time.Time, 1)
	go func() { fast <- clock.read(func() time.Time { return time.Unix(200, 0) }) }()
	select {
	case got := <-fast:
		if got.Unix() != 200 {
			t.Errorf("the other reader was given %d, want 200", got.Unix())
		}
	case <-time.After(2 * time.Minute):
		t.Error("a reader waited for another reader whose platform clock had not answered")
	}
	close(resume)
	if got := <-slow; got.Unix() != 200 {
		t.Errorf("the slow reader was given %d, want 200: the clock had given 200 meanwhile", got.Unix())
	}
	if got := clock.read(func() time.Time { return time.Unix(150, 0) }); got.Unix() != 200 {
		t.Errorf("a platform clock that went back gave %d, want 200", got.Unix())
	}
}

// Each key operation that is given a permit judges it after the keyring's
// lock is held: a permit that ends, or that the caller gives up, while the
// operation waits for the lock refuses, and one that lasts through the same
// wait does not.
func TestPermitIsJudgedOnceTheKeyringsLockIsHeld(t *testing.T) {
	for _, how := range []string{"ends", "given up", "lasts"} {
		ends := how != "lasts"
		for _, operation := range []string{"WrapDEK", "UnwrapDEK", "ResultSigningPublicKey", "Sign", "MAC", "NewRecipient"} {
			t.Run(how+"/"+operation, func(t *testing.T) {
				// A new epoch, inside its seal window, so that only the
				// permit can refuse.
				_, a := soloInstance(t)
				k := a.keyring
				record := a.mustCreate()
				key := k.Public()[0].Keys[0]
				dek := make([]byte, dekSize)
				wrapped, err := k.WrapDEK(record.EpochID, lastingPermit, dek, nil)
				if err != nil {
					t.Fatal(err)
				}
				enc, _ := sealTo(t, hpke.DHKEM(ecdh.X25519()), key.PublicKey, nil, nil, []byte("item"))
				running := &runningPermit{end: time.Hour}
				act := func() error {
					var err error
					switch operation {
					case "WrapDEK":
						_, err = k.WrapDEK(record.EpochID, running.permit(), dek, nil)
					case "UnwrapDEK":
						_, err = k.UnwrapDEK(record.EpochID, running.permit(), wrapped, nil)
					case "ResultSigningPublicKey":
						_, err = k.ResultSigningPublicKey(record.EpochID, running.permit())
					case "Sign":
						_, err = k.Sign(record.EpochID, running.permit(), []byte("message"))
					case "MAC":
						_, err = k.MAC(record.EpochID, running.permit(), []byte("message"))
					case "NewRecipient":
						_, err = k.NewRecipient(record.EpochID, key.KeyID, running.permit(), enc, nil)
					}
					return err
				}
				k.mu.Lock()
				result := make(chan error, 1)
				go func() { result <- act() }()
				select {
				case err := <-result:
					k.mu.Unlock()
					t.Fatalf("%s returned %v while the keyring's lock was held", operation, err)
				case <-time.After(100 * time.Millisecond):
				}
				switch how {
				case "ends":
					running.pastEnd()
				case "given up":
					running.givenUp.Store(true)
				}
				k.mu.Unlock()
				err = <-result
				if ends && !errors.Is(err, ErrPermitEnded) {
					t.Errorf("%s = %v, want ErrPermitEnded: the permit ended while it waited for the keyring", operation, err)
				}
				if !ends && err != nil {
					t.Errorf("%s = %v with the permit lasting", operation, err)
				}
			})
		}
	}
}

// pausingReader is randomness that waits, at its first read once armed,
// until the test lets it go on.
type pausingReader struct {
	inner   interface{ Read([]byte) (int, error) }
	armed   atomic.Bool
	once    sync.Once
	entered chan struct{}
	resume  chan struct{}
}

func (r *pausingReader) Read(p []byte) (int, error) {
	if r.armed.Load() {
		r.once.Do(func() {
			close(r.entered)
			<-r.resume
		})
	}
	return r.inner.Read(p)
}

// A wrap reads its randomness before it decides: a permit that ends while
// the randomness is waited for refuses the wrap.
func TestWrapJudgesThePermitAfterItsRandomness(t *testing.T) {
	for _, ends := range []bool{true, false} {
		w := newWaitingKeyring(t)
		k := w.a.keyring
		random := &pausingReader{inner: k.rand, entered: make(chan struct{}), resume: make(chan struct{})}
		k.rand = random
		random.armed.Store(true)
		running := &runningPermit{end: time.Hour}
		result := make(chan error, 1)
		go func() {
			_, err := k.WrapDEK(w.record.EpochID, running.permit(), w.dek, nil)
			result <- err
		}()
		<-random.entered
		if ends {
			running.pastEnd()
		}
		close(random.resume)
		err := <-result
		if ends && !errors.Is(err, ErrPermitEnded) {
			t.Errorf("WrapDEK = %v, want ErrPermitEnded: the permit ended while the randomness was read", err)
		}
		if !ends && err != nil {
			t.Errorf("WrapDEK = %v with the permit lasting", err)
		}
	}
}

// One reading of the keyring's clock judges the epoch's open_not_after and
// the permit's custody end, and the running clock is read after it: a
// running clock that reaches the permit's end while the keyring's clock is
// waited for refuses the act.
func TestPermitReadsTheRunningClockAfterTheKeyringsClock(t *testing.T) {
	w := newWaitingKeyring(t)
	k := w.a.keyring
	running := &runningPermit{end: time.Hour}
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var armed atomic.Bool
	base := w.fleet.clock.Now
	k.now = k.lists.clock.over(func() time.Time {
		if armed.Load() {
			once.Do(func() {
				close(entered)
				<-resume
			})
		}
		return base()
	})
	armed.Store(true)
	result := make(chan error, 1)
	go func() {
		_, err := k.MAC(w.record.EpochID, running.permit(), []byte("message"))
		result <- err
	}()
	<-entered
	running.pastEnd()
	close(resume)
	if err := <-result; !errors.Is(err, ErrPermitEnded) {
		t.Errorf("MAC = %v, want ErrPermitEnded: the running clock reached the end while the keyring's clock was read", err)
	}
}

// Whether the caller still stands by the act is asked last, once the running
// clock has answered: an act given up during that reading is refused. A permit
// that does not say is bound by its ends alone.
func TestPermitAsksLastWhetherTheActStands(t *testing.T) {
	w := newWaitingKeyring(t)
	k := w.a.keyring
	var givenUp atomic.Bool
	permit := lastingPermit
	permit.Running = func() time.Duration {
		givenUp.Store(true)
		return 0
	}
	if _, err := k.Sign(w.record.EpochID, permit, []byte("message")); err != nil {
		t.Fatalf("Sign with a permit that does not say whether it stands: %v", err)
	}
	givenUp.Store(false)
	permit.Stands = func() bool { return !givenUp.Load() }
	if _, err := k.Sign(w.record.EpochID, permit, []byte("message")); !errors.Is(err, ErrPermitEnded) {
		t.Errorf("Sign = %v, want ErrPermitEnded: the act was given up while the running clock was read", err)
	}
	permit.Running = lastingPermit.Running
	givenUp.Store(false)
	if _, err := k.Sign(w.record.EpochID, permit, []byte("message")); err != nil {
		t.Errorf("Sign with the act standing: %v", err)
	}
}

// The permit's custody end is a time of the keyring's own clock.
func TestPermitCustodyEndIsOnTheKeyringsClock(t *testing.T) {
	fleet, a := soloInstance(t)
	k := a.keyring
	record := a.mustCreate()
	now := k.CurrentTime()
	permit := Permit{CustodyEnd: now.Add(time.Second), Running: func() time.Duration { return 0 }, RunningEnd: 1}
	if _, err := k.Sign(record.EpochID, permit, []byte("message")); err != nil {
		t.Fatalf("Sign before the custody end: %v", err)
	}
	fleet.clock.Set(now.Add(time.Second).Unix())
	if _, err := k.Sign(record.EpochID, permit, []byte("message")); !errors.Is(err, ErrPermitEnded) {
		t.Errorf("Sign at the custody end = %v, want ErrPermitEnded", err)
	}
	if _, err := k.Sign(record.EpochID, Permit{CustodyEnd: now.Add(time.Hour)}, []byte("message")); !errors.Is(err, ErrPermitEnded) {
		t.Errorf("Sign with a permit without a running clock = %v, want ErrPermitEnded", err)
	}
}

// An opening of a request judges the permit once the recipient is the
// call's: a permit that ends while the call waits for another open refuses.
func TestRecipientOpenJudgesThePermitAfterItsLock(t *testing.T) {
	for _, ends := range []bool{true, false} {
		w := newWaitingKeyring(t)
		running := &runningPermit{end: time.Hour}
		w.recipient.mu.Lock()
		result := make(chan error, 1)
		go func() {
			_, err := w.recipient.Open(running.permit(), nil, w.ciphertext)
			result <- err
		}()
		select {
		case err := <-result:
			w.recipient.mu.Unlock()
			t.Fatalf("Open returned %v while the recipient's lock was held", err)
		case <-time.After(100 * time.Millisecond):
		}
		if ends {
			running.pastEnd()
		}
		w.recipient.mu.Unlock()
		err := <-result
		if ends && !errors.Is(err, ErrPermitEnded) {
			t.Errorf("Open = %v, want ErrPermitEnded", err)
		}
		if !ends && err != nil {
			t.Errorf("Open = %v with the permit lasting", err)
		}
	}
}

// NewRecipient opens a context only with a key of the epoch it names: the
// key of another held epoch is unknown to it.
func TestNewRecipientUsesOnlyTheNamedEpoch(t *testing.T) {
	fleet, a := soloInstance(t)
	first := a.mustCreate()
	fleet.clock.Advance(time.Hour)
	second := a.mustCreate()
	var secondKey PublicKeyInfo
	for _, epoch := range a.keyring.Public() {
		if epoch.Record.EpochID == second.EpochID {
			secondKey = epoch.Keys[0]
		}
	}
	if secondKey.KeyID == "" {
		t.Fatal("the second epoch has no advertised key")
	}
	enc, _ := sealTo(t, hpke.DHKEM(ecdh.X25519()), secondKey.PublicKey, nil, nil, []byte("item"))
	if _, err := a.keyring.NewRecipient(first.EpochID, secondKey.KeyID, lastingPermit, enc, nil); !errors.Is(err, ErrUnknownKeyID) {
		t.Errorf("NewRecipient under the first epoch with the second's key = %v, want ErrUnknownKeyID", err)
	}
	if _, err := a.keyring.NewRecipient(second.EpochID, secondKey.KeyID, lastingPermit, enc, nil); err != nil {
		t.Errorf("NewRecipient under the key's own epoch: %v", err)
	}
}

func TestPossessionDrainAfterCustodyClockWait(t *testing.T) {
	for _, advance := range []time.Duration{0, time.Second} {
		t.Run(advance.String(), func(t *testing.T) {
			f := newBootHoldFixture(t)
			k := f.protected.keyring
			record := f.donor.mustCreate()
			f.protected.take(f.donor)
			k.SetDraining(false)
			ch, err := k.IssueBootHoldChallenge()
			if err != nil {
				t.Fatal(err)
			}
			permit := f.permitFor(ch, ids(record.EpochID), ch.IssuedAt, ch.ExpiresAt)
			if _, err := k.ApplyBootHoldPermit(f.signPermit(t, permit, f.priv)); err != nil {
				t.Fatal(err)
			}
			f.steady.Advance(119 * time.Second)
			if k.Draining() {
				t.Fatal("lease did not last to second 119")
			}
			// Keep wall time fixed. The lease can end on steady time
			// while the proof waits for its custody clock reading.
			now := k.now
			var once sync.Once
			k.now = func() time.Time {
				once.Do(func() { f.steady.Advance(advance) })
				return now()
			}
			_, drain, proofs, err := k.possessionProofs([32]byte{}, f.protected.identity.BootID())
			if err != nil || len(proofs) != 1 || drain != (advance != 0) || drain != k.Draining() {
				t.Fatalf("draining %t, proofs %d, error %v", drain, len(proofs), err)
			}
		})
	}
}

// Possession proofs judge which epochs are live by a reading of the
// keyring's clock taken after the boot hold's clock was read: an epoch that
// reaches open_not_after while the boot hold's clock is read has no proof.
func TestPossessionProofsJudgeEpochsAfterTheBootHoldsClock(t *testing.T) {
	f := newBootHoldFixture(t)
	k := f.protected.keyring
	record := f.donor.mustCreate()
	f.protected.take(f.donor)
	f.fleet.clock.Set(record.OpenNotAfter - 1)
	boot := f.protected.identity.BootID()
	if _, _, proofs, err := k.possessionProofs([32]byte{}, boot); err != nil || len(proofs) != 1 {
		t.Fatalf("before open_not_after: %d proofs, %v", len(proofs), err)
	}

	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	base := k.bootHold.steadyBase
	k.bootHold.steadyBase = func() time.Time {
		once.Do(func() {
			close(entered)
			<-resume
		})
		return base()
	}
	type answer struct {
		proofs []possessionProof
		err    error
	}
	result := make(chan answer, 1)
	go func() {
		_, _, proofs, err := k.possessionProofs([32]byte{}, boot)
		result <- answer{proofs, err}
	}()
	<-entered
	f.fleet.clock.Set(record.OpenNotAfter)
	close(resume)
	got := <-result
	if got.err != nil {
		t.Fatal(got.err)
	}
	for _, proof := range got.proofs {
		if proof.epoch == record.EpochID {
			t.Error("a proof was made for an epoch that reached open_not_after while the boot hold's clock was read")
		}
	}
}
