package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// pollStore is a store that may refuse the scan's way of listing, page by page.
// The other listing, behind a name, works.
type pollStore struct {
	*fakeTimedStore
	unlisted bool
}

func (s *pollStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if s.unlisted {
		return nil, "", errors.New("no listing")
	}
	return s.fakeTimedStore.List(ctx, prefix, limit, pageToken)
}

// readFor is a read that takes this long on a clock. When its context has an
// end, that is taken to be when the book is asked again: a read that would last
// longer is given up then.
func readFor(ctx context.Context, clock *fakeServiceClock, takes time.Duration, askedAgain time.Time) error {
	if _, limited := ctx.Deadline(); limited {
		if left := askedAgain.Sub(clock.now()); left < takes {
			clock.advance(max(left, 0))
			return context.DeadlineExceeded
		}
	}
	clock.advance(takes)
	return nil
}

// A gateway that can work on sealed Pool jobs, but whose stored Pool jobs are
// all ordinary ones, asks the book at the same seconds as the release before
// sealed Pool jobs, whatever it reads in between and however long that takes.
// The seconds are those of that release: this test uses nothing that came later
// and passes there too.
func TestPoolBookIsAskedWhenItWasBefore(t *testing.T) {
	seconds := func(all ...int) (reads []time.Duration) {
		for _, n := range all {
			reads = append(reads, time.Duration(n)*time.Second)
		}
		return reads
	}
	for name, c := range map[string]struct {
		// book says for each question whether the book answers it (a), answers
		// with a whole page, which has another behind it (f), or does not (-).
		book string
		// call is how long the book takes for a question, and reads how long
		// the store takes for the record of each job.
		call     time.Duration
		reads    []time.Duration
		unlisted bool
		want     string
	}{
		"silent":                              {book: "----", reads: seconds(0, 0, 0), want: "0 60 120 180"},
		"silent, one slow read":               {book: "----", reads: seconds(0, 12, 0), want: "0 60 120 180"},
		"silent, several slow reads":          {book: "----", reads: seconds(6, 6, 6, 6, 6), want: "0 60 120 180"},
		"silent, reads of twelve seconds":     {book: "----", reads: seconds(12, 12, 12, 12, 12, 12), want: "0 60 120 180"},
		"silent, a read longer than a minute": {book: "----", reads: seconds(0, 100, 0), want: "0 60 120 180"},
		"silent after five seconds":           {book: "----", call: 5 * time.Second, reads: seconds(6, 6, 6, 6, 6), want: "0 65 130 195"},
		"silent for a time":                   {book: "a--aaa", reads: seconds(6, 6, 6), want: "0 21 81 141 162 183"},
		"silent every second time":            {book: "-a-a-a", reads: seconds(0, 12, 0), want: "0 60 87 147 162 222"},
		"silent at the second page":           {book: "f-f-a", reads: seconds(6, 6, 6), want: "0 6 66 87 147"},
		"no listing":                          {book: "aaaaaa", reads: seconds(6, 6, 6), unlisted: true, want: "0 15 30 45 60 75"},
		"no listing, one slow read":           {book: "aaaaaa", reads: seconds(0, 12, 0), unlisted: true, want: "0 15 30 45 60 75"},
		"no listing, a very slow read":        {book: "aaaaaa", reads: seconds(0, 100, 0), unlisted: true, want: "0 15 30 45 60 75"},
		"no listing, silent at times":         {book: "-a-aa-", reads: seconds(6, 6, 6, 6, 6), unlisted: true, want: "0 60 75 135 150 165"},
		"no listing, silent at a second page": {book: "f-aaaa", reads: seconds(6, 6, 6, 6, 6), unlisted: true, want: "0 0 60 60 75 90"},
	} {
		t.Run(name, func(t *testing.T) {
			clocks, clock := newFakeClocks(), &fakeServiceClock{at: time.Unix(1_800_000_000, 0)}
			began := clock.now()
			store, grants := &pollStore{fakeTimedStore: newFakeTimedStore(), unlisted: c.unlisted}, &fakeAuctionGrants{}
			keys := newFakeSealedKeyring(t, clocks.clocks().Custody().Unix())
			svc, err := New(Options{
				Store: store, Protector: noCloudProtector{t}, Keys: allowKeys{}, Executor: &fakeOrdinaryExecutor{}, WorkerID: "worker-a", Now: clock.now,
				Auction: &AuctionOptions{Orders: &fakeAuctionOrders{}, Grants: grants, Executor: &fakeAuctionGrantExecutor{}, Route: trustedrouter.ConfidentialAuctionRoute},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.ConfigureHeldStorage(HeldRuntime{Keys: newFakeKeyring(heldTestEpoch), Sealed: keys, Signer: keys, Clocks: clocks.clocks()}); err != nil {
				t.Fatal(err)
			}
			// Jobs that wait for grants: nothing is due for any of them.
			for i := range c.reads {
				id := "batch_pool_" + strings.Repeat(strconv.Itoa(i), 32)
				aj := newAuctionJob(id, auctionOrderIDForBatch(id), trustedrouter.LookupHash("owner"), CreateRequest{
					Endpoint: "/v1/chat/completions", Model: "efficient", Requests: defaultSealedRunRequests(),
					pool: &auctionPoolConfig{
						Grade: "efficient", LimitBPS: 5000, LifetimeSeconds: 28 * 86400,
						OnDeadline: auctionOnDeadlineCancel, MinPrivacy: auctionMinPrivacyConfidential, MaxPrice: "50%", FinishWithin: "28d",
					},
				}, began)
				aj.State, aj.WorkspaceID = auctionStateRegistered, "workspace-test"
				record, err := json.Marshal(aj)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.Put(t.Context(), auctionActiveJobName(id), record, PutCondition{}); err != nil {
					t.Fatal(err)
				}
			}
			var asked []string
			var askedAgain time.Time
			store.beforeGet = func(ctx context.Context, name string) error {
				id, ok := auctionBatchIDFromActiveObject(name)
				if !ok {
					return nil
				}
				return readFor(ctx, clock, c.reads[id[len(id)-1]-'0'], askedAgain)
			}
			grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				answer := c.book[min(len(asked), len(c.book)-1)]
				asked = append(asked, fmt.Sprint(int(clock.now().Sub(began).Seconds())))
				clock.advance(c.call)
				askedAgain = clock.now().Add(15 * time.Second)
				result := &trustedrouter.AuctionOrdersReadyResult{}
				switch answer {
				case '-':
					askedAgain = clock.now().Add(time.Minute)
					return nil, errors.New("no answer")
				case 'f':
					for i := range auctionReadyLimit {
						result.Orders = append(result.Orders, trustedrouter.AuctionReadyOrder{OrderID: fmt.Sprintf("order-%03d", i)})
					}
				}
				return result, nil
			}
			// The worker's loop, on this clock.
			for ticks := 0; len(asked) < len(c.book); ticks++ {
				if ticks == 100 {
					t.Fatalf("100 ticks, and the book was asked only at %q", asked)
				}
				wait := svc.runAuctionTick(t.Context())
				svc.waitAuctionWorkerIdle()
				clock.advance(wait)
			}
			if got := strings.Join(asked, " "); got != c.want {
				t.Fatalf("the book was asked at the seconds %s, want %s", got, c.want)
			}
		})
	}
}
