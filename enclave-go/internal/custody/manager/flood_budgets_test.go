package manager

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// Test 5: A flooded prefix with thousands of objects in requests/ and
// responses/<id>/: oversized, empty, not JSON, valid JSON of the wrong shape,
// and copies of a valid request under other names.
//
// Budget timing calculation for the valid request:
//   - requests/ contains 1,000 oversized objects (> 256 KiB) sorting before
//     200 small junk objects, followed by 10 copies of a valid request under
//     arbitrary names plus the original valid request.
//   - Oversized objects are skipped without reading at up to 200 listed names
//     per 5s poll: 1,000 / 200 = 5 polls (25s).
//   - Small junk objects are examined at 20 per 5s poll: 200 / 20 = 10 polls (50s).
//   - The next poll (poll 16, at t <= 75s) reaches the first copy of the valid
//     request, decodes the inner request_id (not the object name), and writes
//     the answer under responses/<request_id>/<holder boot_id>.json.
//   - Thus the valid request must be answered within 85 seconds (<= 17 polls).
func TestFloodedPrefixStaysWithinBudgetsAndAnswersValidRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		// Start holder and give it an epoch.
		holder := startNode(t, context.Background(), store, launcher, lists, "holder", digest, "us-central1-a", nil)
		defer holder.stop()
		synctest.Wait()

		rec, err := holder.mgr.Keyring().Create()
		if err != nil {
			t.Fatalf("holder Create: %v", err)
		}

		// Build a valid peer request from a separate requester identity/handoff.
		reqRand := newTestRand("requester")
		reqIDObj, err := custody.NewIdentity(reqRand)
		if err != nil {
			t.Fatalf("NewIdentity: %v", err)
		}
		reqLists, err := custody.NewListState(digest, lists, time.Now)
		if err != nil {
			t.Fatalf("NewListState: %v", err)
		}
		pair := lists.publish(digest)
		if adopted, err := reqLists.Offer(context.Background(), pair.Document, pair.Bundle); err != nil || !adopted {
			t.Fatalf("requester Offer: adopted=%v err=%v", adopted, err)
		}
		reqKR, err := custody.NewKeyring(custody.KeyringOptions{
			Now: time.Now, Rand: reqRand, SelfDigest: digest, SelfZone: "us-east1-a", Lists: reqLists,
		})
		if err != nil {
			t.Fatalf("NewKeyring: %v", err)
		}
		reqHO, err := custody.NewHandoff(custody.HandoffOptions{
			Identity: reqIDObj, Keyring: reqKR, Lists: reqLists, Tokens: launcher, Now: time.Now, Rand: reqRand,
		})
		if err != nil {
			t.Fatalf("NewHandoff: %v", err)
		}
		reqTok, err := launcher.mintFor(digest, "us-east1-a", "vm-req")(context.Background(), custody.AudiencePeer, reqIDObj.Binding())
		if err != nil {
			t.Fatalf("mint requester token: %v", err)
		}
		validReqBytes, validReqID, err := reqHO.BuildRequest(reqTok)
		if err != nil {
			t.Fatalf("BuildRequest: %v", err)
		}

		now := time.Now()
		// 1,000 oversized request objects sorting first (0000..0999).
		for i := 0; i < 1000; i++ {
			store.plant(fmt.Sprintf("%s0-over-%04d.json", prefixRequests, i), []byte("x"), now, maxRequestObjectBytes+1)
		}
		// 200 small junk objects: empty, non-JSON, valid JSON of wrong shape.
		junkPayloads := [][]byte{
			{},
			[]byte("not json at all {{{"),
			[]byte(`{"wrong":1,"shape":"yes"}`),
			[]byte(`{"v":1,"request_id":"not-hex"}`),
		}
		for i := 0; i < 200; i++ {
			store.plant(fmt.Sprintf("%s1-junk-%04d.json", prefixRequests, i), junkPayloads[i%len(junkPayloads)], now, 0)
		}
		// 10 copies of the valid request under other names, plus its canonical name.
		for i := 0; i < 10; i++ {
			store.plant(fmt.Sprintf("%s2-copy-%02d.json", prefixRequests, i), validReqBytes, now, 0)
		}
		store.plant(fmt.Sprintf("%s%s.json", prefixRequests, validReqID.String()), validReqBytes, now, 0)

		// Also flood the holder's own response prefix once it publishes a request,
		// by planting 1,000 junk/oversized responses under a known active request.
		holder.mgr.AskPeers()
		synctest.Wait()
		var holderReqID string
		for _, name := range store.namesWithPrefix(prefixRequests) {
			if strings.HasPrefix(name, prefixRequests) &&
				!strings.Contains(name, "0-over-") &&
				!strings.Contains(name, "1-junk-") &&
				!strings.Contains(name, "2-copy-") &&
				!strings.HasSuffix(name, validReqID.String()+".json") {
				trimmed := strings.TrimPrefix(name, prefixRequests)
				holderReqID = strings.TrimSuffix(trimmed, ".json")
				break
			}
		}
		if holderReqID == "" {
			t.Fatal("holder did not publish an active request to flood responses for")
		}
		respPrefix := prefixResponses + holderReqID + "/"
		for i := 0; i < 500; i++ {
			store.plant(fmt.Sprintf("%s0-over-%04d.json", respPrefix, i), []byte("y"), now, maxResponseObjectBytes+1)
		}
		for i := 0; i < 500; i++ {
			store.plant(fmt.Sprintf("%s1-junk-%04d.json", respPrefix, i), junkPayloads[i%len(junkPayloads)], now, 0)
		}

		// Wait 85 seconds: budget allows <= 16 polls * 5s = 80s to reach valid request.
		time.Sleep(85 * time.Second)
		synctest.Wait()

		// Verify the holder answered under the INNER request_id (not the copy object name).
		wantRespPrefix := prefixResponses + validReqID.String() + "/"
		respNames := store.namesWithPrefix(wantRespPrefix)
		if len(respNames) != 1 {
			t.Fatalf("expected 1 response under %s, got %d (%v)", wantRespPrefix, len(respNames), respNames)
		}
		respObj, ok := store.get(respNames[0])
		if !ok {
			t.Fatal("response object missing")
		}
		res, err := reqHO.Accept(context.Background(), respObj.data)
		if err != nil {
			t.Fatalf("requester Accept: %v", err)
		}
		if len(res.NewEpochs) != 1 || res.NewEpochs[0] != rec.EpochID {
			t.Fatalf("expected epoch %s, got %v", rec.EpochID, res.NewEpochs)
		}

		// Verify budgets in the store's recorded calls.
		store.mu.Lock()
		listCalls := append([]storeListEvent(nil), store.listCalls...)
		readCalls := append([]storeReadEvent(nil), store.readCalls...)
		store.mu.Unlock()

		for _, lc := range listCalls {
			if lc.prefix == prefixRequests && lc.limit > requestPollListLimit {
				t.Fatalf("requests list limit %d > %d", lc.limit, requestPollListLimit)
			}
			if strings.HasPrefix(lc.prefix, prefixResponses) && lc.prefix != prefixResponses && lc.limit > responsePollListLimit {
				t.Fatalf("responses list limit %d > %d", lc.limit, responsePollListLimit)
			}
		}

		// Group reads by timestamp (each poll happens at one virtual-clock instant).
		reqReadsPerInstant := map[int64]int{}
		reqBytesPerInstant := map[int64]int64{}
		respReadsPerInstant := map[int64]int{}
		respBytesPerInstant := map[int64]int64{}
		for _, rc := range readCalls {
			ts := rc.at.UnixNano()
			if strings.HasPrefix(rc.name, prefixRequests) {
				if strings.Contains(rc.name, "0-over-") {
					t.Fatalf("oversized request object was read: %s", rc.name)
				}
				if rc.limit > maxRequestObjectBytes || rc.bytesRead > maxRequestObjectBytes {
					t.Fatalf("request read exceeded 256 KiB: %+v", rc)
				}
				reqReadsPerInstant[ts]++
				reqBytesPerInstant[ts] += rc.bytesRead
			}
			if strings.HasPrefix(rc.name, prefixResponses) {
				if strings.Contains(rc.name, "0-over-") {
					t.Fatalf("oversized response object was read: %s", rc.name)
				}
				if rc.limit > maxResponseObjectBytes || rc.bytesRead > maxResponseObjectBytes {
					t.Fatalf("response read exceeded 1 MiB: %+v", rc)
				}
				respReadsPerInstant[ts]++
				respBytesPerInstant[ts] += rc.bytesRead
			}
		}
		for ts, count := range reqReadsPerInstant {
			if count > requestPollExamineLimit {
				t.Fatalf("requests examined at %d = %d > %d", ts, count, requestPollExamineLimit)
			}
			if reqBytesPerInstant[ts] > int64(requestPollExamineLimit)*maxRequestObjectBytes {
				t.Fatalf("request bytes read at %d exceeded budget", ts)
			}
		}
		for ts, count := range respReadsPerInstant {
			if count > responsePollExamineLimit {
				t.Fatalf("responses examined at %d = %d > %d", ts, count, responsePollExamineLimit)
			}
			if respBytesPerInstant[ts] > int64(responsePollExamineLimit)*maxResponseObjectBytes {
				t.Fatalf("response bytes read at %d exceeded budget", ts)
			}
		}
		if holder.mgr.reqInState.seen.order.Len() > maxSeenRequests {
			t.Fatalf("seen cache size %d > %d", holder.mgr.reqInState.seen.order.Len(), maxSeenRequests)
		}
	})
}

// Test 6a: At most three own requests are out at a time.
func TestBudgetAtMostThreeOwnRequestsOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// Cold instance publishes at t=0s, t=45s, t=90s (3 active).
		// Also trigger AskPeers at t=31s and t=62s to try pushing past 3 active.
		maxObserved := 0
		for sec := 0; sec < 150; sec++ {
			if sec == 31 || sec == 62 || sec == 93 {
				node.mgr.AskPeers()
			}
			time.Sleep(time.Second)
			synctest.Wait()
			count := store.countPrefix(prefixRequests)
			if count > maxObserved {
				maxObserved = count
			}
			if count > maxOwnRequestsOut {
				t.Fatalf("at t=%ds: %d own requests in store, want <= %d", sec, count, maxOwnRequestsOut)
			}
		}
		if maxObserved != maxOwnRequestsOut {
			t.Fatalf("maxObserved own requests = %d, want %d (test did not exercise the cap)", maxObserved, maxOwnRequestsOut)
		}
	})
}

// Test 6b: A request and every answer listed for it are deleted after two minutes by generation.
func TestBudgetRequestAndAnswersDeletedAfterTwoMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// Give it an epoch so it stays in steady state (only the initial request is out).
		if _, err := node.mgr.Keyring().Create(); err != nil {
			t.Fatalf("Create: %v", err)
		}

		reqNames := store.namesWithPrefix(prefixRequests)
		if len(reqNames) != 1 {
			t.Fatalf("expected 1 published request, got %d", len(reqNames))
		}
		reqObj, _ := store.get(reqNames[0])
		reqID := strings.TrimSuffix(strings.TrimPrefix(reqNames[0], prefixRequests), ".json")

		// Plant 3 valid-sized answers under responses/<reqID>/ (not eligible for
		// 1-minute oversized/1-hour cleanup, so they stay until the 2m retirement).
		respPrefix := prefixResponses + reqID + "/"
		g1 := store.plant(respPrefix+"a1.json", []byte(`{"bad":1}`), time.Now(), 0)
		g2 := store.plant(respPrefix+"a2.json", []byte(`{"bad":2}`), time.Now(), 0)
		g3 := store.plant(respPrefix+"a3.json", []byte(`{"bad":3}`), time.Now(), 0)

		// At 1m50s, request and answers must still exist.
		time.Sleep(1*time.Minute + 50*time.Second)
		synctest.Wait()
		if _, ok := store.get(reqNames[0]); !ok {
			t.Fatal("request was deleted before 2 minutes")
		}
		if store.countPrefix(respPrefix) != 3 {
			t.Fatalf("expected 3 responses still present before 2m, got %d", store.countPrefix(respPrefix))
		}

		// Advance past 2 minutes: request and all 3 listed answers must be deleted by generation.
		time.Sleep(15 * time.Second)
		synctest.Wait()

		if _, ok := store.get(reqNames[0]); ok {
			t.Fatal("request was not deleted after 2 minutes")
		}
		if store.countPrefix(respPrefix) != 0 {
			t.Fatalf("expected 0 responses remaining after 2m, got %d", store.countPrefix(respPrefix))
		}

		// Verify exact generations were passed to Delete.
		store.mu.Lock()
		dels := append([]ObjectInfo(nil), store.deleteCalls...)
		store.mu.Unlock()
		wantGens := map[string]int64{
			reqNames[0]:            reqObj.generation,
			respPrefix + "a1.json": g1,
			respPrefix + "a2.json": g2,
			respPrefix + "a3.json": g3,
		}
		for name, gen := range wantGens {
			found := false
			for _, d := range dels {
				if d.Name == name && d.Generation == gen {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected deletion of %s generation %d; deletes=%+v", name, gen, dels)
			}
		}
	})
}

// Test 6c: Answer poll lists at most 64 names and examines at most 8 new objects per poll.
func TestBudgetAnswerPoll64And8(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// Create an epoch so no further requests are published for ~15m.
		if _, err := node.mgr.Keyring().Create(); err != nil {
			t.Fatalf("Create: %v", err)
		}
		reqNames := store.namesWithPrefix(prefixRequests)
		if len(reqNames) != 1 {
			t.Fatalf("expected 1 request, got %d", len(reqNames))
		}
		reqID := strings.TrimSuffix(strings.TrimPrefix(reqNames[0], prefixRequests), ".json")
		respPrefix := prefixResponses + reqID + "/"

		// Plant 100 small junk responses.
		now := time.Now()
		for i := 0; i < 100; i++ {
			store.plant(fmt.Sprintf("%sans-%03d.json", respPrefix, i), []byte(`{"bad":true}`), now, 0)
		}

		// Advance 2s (1st poll) -> 8 reads, list limit 64.
		time.Sleep(2 * time.Second)
		synctest.Wait()

		store.mu.Lock()
		list1 := append([]storeListEvent(nil), store.listCalls...)
		reads1 := append([]storeReadEvent(nil), store.readCalls...)
		store.mu.Unlock()

		respLists := 0
		for _, lc := range list1 {
			if lc.prefix == respPrefix {
				respLists++
				if lc.limit != responsePollListLimit || lc.returned != responsePollListLimit {
					t.Fatalf("answer poll list: limit=%d returned=%d, want %d", lc.limit, lc.returned, responsePollListLimit)
				}
			}
		}
		if respLists != 1 {
			t.Fatalf("expected 1 response list after 2s, got %d", respLists)
		}
		respReads1 := 0
		for _, rc := range reads1 {
			if strings.HasPrefix(rc.name, respPrefix) {
				respReads1++
			}
		}
		if respReads1 != responsePollExamineLimit {
			t.Fatalf("expected %d response reads in 1st poll, got %d", responsePollExamineLimit, respReads1)
		}

		// Advance another 2s (2nd poll) -> 8 NEW reads (total 16 distinct objects).
		time.Sleep(2 * time.Second)
		synctest.Wait()

		store.mu.Lock()
		reads2 := append([]storeReadEvent(nil), store.readCalls...)
		store.mu.Unlock()
		distinct := map[string]bool{}
		respReadsTotal := 0
		for _, rc := range reads2 {
			if strings.HasPrefix(rc.name, respPrefix) {
				respReadsTotal++
				distinct[rc.name] = true
			}
		}
		if respReadsTotal != 2*responsePollExamineLimit || len(distinct) != 2*responsePollExamineLimit {
			t.Fatalf("after 2 polls: total=%d distinct=%d, want %d", respReadsTotal, len(distinct), 2*responsePollExamineLimit)
		}
	})
}

// Test 6d: Request poll lists at most 200 names, examines at most 20 per poll,
// continues after the last examined name, and wraps to the start at the end.
func TestBudgetRequestPoll200And20ContinueAndWrap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		// Plant 250 small junk requests BEFORE starting the node.
		now := time.Now()
		for i := 0; i < 250; i++ {
			store.plant(fmt.Sprintf("%sp-%03d.json", prefixRequests, i), []byte(`{"bad":1}`), now, 0)
		}

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// Create an epoch so the node doesn't spam cold requests.
		if _, err := node.mgr.Keyring().Create(); err != nil {
			t.Fatalf("Create: %v", err)
		}

		// 250 items / 20 per poll = 13 polls (poll 1 at t=0s ... poll 13 at t=60s)
		// plus poll 14 at t=65s which must wrap back to startAfter == "".
		time.Sleep(66 * time.Second)
		synctest.Wait()

		store.mu.Lock()
		listsSnap := append([]storeListEvent(nil), store.listCalls...)
		readsSnap := append([]storeReadEvent(nil), store.readCalls...)
		store.mu.Unlock()

		var reqLists []storeListEvent
		for _, lc := range listsSnap {
			if lc.prefix == prefixRequests && lc.limit == requestPollListLimit {
				reqLists = append(reqLists, lc)
			}
		}
		if len(reqLists) < 14 {
			t.Fatalf("expected at least 14 request polls, got %d", len(reqLists))
		}
		// Poll 0 starts at "".
		if reqLists[0].startAfter != "" {
			t.Fatalf("first poll startAfter = %q, want empty", reqLists[0].startAfter)
		}
		// Poll 1 continues after p-019.json (the 20th examined object).
		want1 := fmt.Sprintf("%sp-%03d.json", prefixRequests, 19)
		if reqLists[1].startAfter != want1 {
			t.Fatalf("second poll startAfter = %q, want %q", reqLists[1].startAfter, want1)
		}
		// Poll 2 continues after p-039.json.
		want2 := fmt.Sprintf("%sp-%03d.json", prefixRequests, 39)
		if reqLists[2].startAfter != want2 {
			t.Fatalf("third poll startAfter = %q, want %q", reqLists[2].startAfter, want2)
		}
		// After scanning all 250 objects, a subsequent poll wraps back to "".
		wrapped := false
		for i := 1; i < len(reqLists); i++ {
			if reqLists[i].startAfter == "" {
				wrapped = true
				break
			}
		}
		if !wrapped {
			t.Fatalf("request poll cursor never wrapped to start: %+v", reqLists)
		}

		// Verify at most 20 reads per poll instant.
		perInstant := map[int64]int{}
		for _, rc := range readsSnap {
			if strings.HasPrefix(rc.name, prefixRequests) {
				perInstant[rc.at.UnixNano()]++
			}
		}
		for ts, n := range perInstant {
			if n > requestPollExamineLimit {
				t.Fatalf("examined %d requests at %d, want <= %d", n, ts, requestPollExamineLimit)
			}
		}
	})
}

// Test 6e: Cleanup deletes objects older than 1 hour or over their kind's size
// limit, at most 100 total per minute, leaving fresh valid-sized objects intact.
func TestBudgetCleanupHourSizeAnd100PerMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()
		if _, err := node.mgr.Keyring().Create(); err != nil {
			t.Fatalf("Create: %v", err)
		}

		// Plant fresh valid-sized objects (must NOT be deleted).
		now := time.Now()
		freshReq := prefixRequests + "keep-fresh.json"
		freshResp := prefixResponses + "keep-fresh/a.json"
		freshLock := prefixLocks + "keep-fresh.json"
		store.plant(freshReq, []byte("ok"), now, maxRequestObjectBytes)
		store.plant(freshResp, []byte("ok"), now, maxResponseObjectBytes)
		store.plant(freshLock, []byte("ok"), now, maxLockObjectBytes)

		// Plant 60 old (> 1h) objects and 60 oversized objects (120 eligible total).
		oldTime := now.Add(-61 * time.Minute)
		for i := 0; i < 20; i++ {
			store.plant(fmt.Sprintf("%sold-%02d.json", prefixRequests, i), []byte("old"), oldTime, 0)
			store.plant(fmt.Sprintf("%sold-%02d/x.json", prefixResponses, i), []byte("old"), oldTime, 0)
			store.plant(fmt.Sprintf("%sold-%02d.json", prefixLocks, i), []byte("old"), oldTime, 0)

			store.plant(fmt.Sprintf("%sbig-%02d.json", prefixRequests, i), []byte("big"), now, maxRequestObjectBytes+1)
			store.plant(fmt.Sprintf("%sbig-%02d/x.json", prefixResponses, i), []byte("big"), now, maxResponseObjectBytes+1)
			store.plant(fmt.Sprintf("%sbig-%02d.json", prefixLocks, i), []byte("big"), now, maxLockObjectBytes+1)
		}

		// Clear recorded deletes before the 1-minute cleanup tick.
		store.mu.Lock()
		store.deleteCalls = nil
		store.mu.Unlock()

		// Advance 1 minute: exactly 100 of the 120 eligible objects must be deleted.
		time.Sleep(time.Minute)
		synctest.Wait()

		store.mu.Lock()
		delAfter1m := len(store.deleteCalls)
		store.mu.Unlock()
		if delAfter1m != cleanupMaxDeletes {
			t.Fatalf("after 1st cleanup tick: deleted %d, want %d", delAfter1m, cleanupMaxDeletes)
		}

		// Fresh boundary-sized objects must still exist.
		for _, keep := range []string{freshReq, freshResp, freshLock} {
			if _, ok := store.get(keep); !ok {
				t.Fatalf("cleanup deleted fresh valid-sized object %s", keep)
			}
		}

		// Advance another minute: the remaining 20 eligible objects are deleted.
		time.Sleep(time.Minute)
		synctest.Wait()

		for _, keep := range []string{freshReq, freshResp, freshLock} {
			if _, ok := store.get(keep); !ok {
				t.Fatalf("cleanup deleted fresh valid-sized object %s on 2nd tick", keep)
			}
		}
		// All 120 old/oversized objects must now be gone.
		for _, prefix := range []string{prefixRequests, prefixResponses, prefixLocks} {
			for _, name := range store.namesWithPrefix(prefix) {
				if strings.Contains(name, "old-") || strings.Contains(name, "big-") {
					t.Fatalf("stale/oversized object %s survived 2nd cleanup tick", name)
				}
			}
		}
	})
}

// Test 6f: Refusal summary lines appear once a minute with counts by reason,
// never one line per refused message.
func TestBudgetRefusalLineOncePerMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		goodPair := lists.buildPair(time.Now().Unix(), digest)
		badPair := ListPair{Document: goodPair.Document, Bundle: []byte("bad-bundle")}
		lists.setPairs(goodPair, badPair, badPair, badPair)

		// Plant 15 malformed requests.
		now := time.Now()
		for i := 0; i < 15; i++ {
			store.plant(fmt.Sprintf("%sbad-%02d.json", prefixRequests, i), []byte("not-json"), now, 0)
		}

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()

		// At 30 seconds: no refusal summary lines yet.
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if n := node.logs.countPrefix("custody.handoff_refused"); n != 0 {
			t.Fatalf("got %d handoff_refused lines before 1m, want 0", n)
		}
		if n := node.logs.countPrefix("custody.list_refused"); n != 0 {
			t.Fatalf("got %d list_refused lines before 1m, want 0", n)
		}

		// At 60 seconds: exactly 1 handoff_refused line (malformed=15) and 1 list_refused line (signature_invalid=3).
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if n := node.logs.countPrefix("custody.handoff_refused"); n != 1 {
			t.Fatalf("got %d handoff_refused lines at 1m, want 1; logs=%v", n, node.logs.snapshot())
		}
		if !node.logs.contains("custody.handoff_refused malformed=15") {
			t.Fatalf("expected malformed=15 in logs: %v", node.logs.snapshot())
		}
		if n := node.logs.countPrefix("custody.list_refused"); n != 1 {
			t.Fatalf("got %d list_refused lines at 1m, want 1; logs=%v", n, node.logs.snapshot())
		}
		if !node.logs.contains("custody.list_refused signature_invalid=3") {
			t.Fatalf("expected signature_invalid=3 in logs: %v", node.logs.snapshot())
		}
	})
}

// Test 6g: At most one token verification and one list verification run at a
// time across the manager, and a caller waiting for its turn leaves when its
// context ends.
func TestBudgetSerializedVerifiersAndContextCancel(t *testing.T) {
	t.Run("one token verification at a time", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			launcher := newTestLauncher()
			launcher.verifyEnteredCh = make(chan struct{}, 4)
			launcher.verifyGate = make(chan struct{})
			wrapped := newSerializedTokens(launcher)

			tok, err := launcher.mintFor(testDigest("v1"), "us-central1-a", "vm-1")(
				context.Background(), custody.AudiencePeer, [32]byte{1},
			)
			if err != nil {
				t.Fatalf("mint token: %v", err)
			}

			done1 := make(chan error, 1)
			go func() {
				_, err := wrapped.VerifyToken(context.Background(), tok, custody.AudiencePeer)
				done1 <- err
			}()
			<-launcher.verifyEnteredCh

			// Second caller blocks waiting for the semaphore.
			done2 := make(chan error, 1)
			go func() {
				_, err := wrapped.VerifyToken(context.Background(), tok, custody.AudiencePeer)
				done2 <- err
			}()

			// Third caller waits, then its context is cancelled and it leaves promptly.
			ctx3, cancel3 := context.WithCancel(context.Background())
			done3 := make(chan error, 1)
			go func() {
				_, err := wrapped.VerifyToken(ctx3, tok, custody.AudiencePeer)
				done3 <- err
			}()
			synctest.Wait()

			launcher.mu.Lock()
			active := launcher.activeVerifies
			maxConc := launcher.maxConcurrentVerify
			launcher.mu.Unlock()
			if active != 1 || maxConc != 1 {
				t.Fatalf("active=%d maxConcurrent=%d, want 1 and 1", active, maxConc)
			}

			cancel3()
			if err := <-done3; err == nil {
				t.Fatal("cancelled waiter succeeded, want context.Canceled")
			}

			// Release first verification: second now runs and completes.
			close(launcher.verifyGate)
			if err := <-done1; err != nil {
				t.Fatalf("first verify: %v", err)
			}
			if err := <-done2; err != nil {
				t.Fatalf("second verify: %v", err)
			}

			launcher.mu.Lock()
			finalMax := launcher.maxConcurrentVerify
			launcher.mu.Unlock()
			if finalMax != 1 {
				t.Fatalf("maxConcurrentVerify = %d, want 1", finalMax)
			}
		})
	})

	t.Run("one list verification at a time", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			lists := newTestListPublisher()
			lists.verifyEnteredCh = make(chan struct{}, 4)
			lists.verifyGate = make(chan struct{})
			wrapped := newSerializedLists(lists)
			pair := lists.buildPair(time.Now().Unix(), testDigest("v1"))

			done1 := make(chan error, 1)
			go func() {
				_, err := wrapped.VerifyCustodyList(context.Background(), pair.Document, pair.Bundle)
				done1 <- err
			}()
			<-lists.verifyEnteredCh

			done2 := make(chan error, 1)
			go func() {
				_, err := wrapped.VerifyCustodyList(context.Background(), pair.Document, pair.Bundle)
				done2 <- err
			}()

			ctx3, cancel3 := context.WithCancel(context.Background())
			done3 := make(chan error, 1)
			go func() {
				_, err := wrapped.VerifyCustodyList(ctx3, pair.Document, pair.Bundle)
				done3 <- err
			}()
			synctest.Wait()

			lists.mu.Lock()
			active := lists.activeVerifies
			maxConc := lists.maxConcurrentVerify
			lists.mu.Unlock()
			if active != 1 || maxConc != 1 {
				t.Fatalf("active=%d maxConcurrent=%d, want 1 and 1", active, maxConc)
			}

			cancel3()
			if err := <-done3; err == nil {
				t.Fatal("cancelled list waiter succeeded, want context.Canceled")
			}

			close(lists.verifyGate)
			if err := <-done1; err != nil {
				t.Fatalf("first list verify: %v", err)
			}
			if err := <-done2; err != nil {
				t.Fatalf("second list verify: %v", err)
			}

			lists.mu.Lock()
			finalMax := lists.maxConcurrentVerify
			lists.mu.Unlock()
			if finalMax != 1 {
				t.Fatalf("maxConcurrentVerify = %d, want 1", finalMax)
			}
		})
	})
}

// Additional budget tests: list fetch 2/min rate limit, AskPeers 30s cooldown,
// seenCache 4096 FIFO eviction and 10-minute expiry, decodeRequestID strictness.
func TestBudgetListFetchRateLimitAndAskPeersCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// Put node into steady state immediately so only 1 initial request is active
		// (leaving room under maxOwnRequestsOut=3 for two AskPeers requests).
		if _, err := node.mgr.Keyring().Create(); err != nil {
			t.Fatalf("Create: %v", err)
		}

		// 1 scheduled fetch already ran at start; call refreshListOnDemand 5 times in 10s.
		for i := 0; i < 5; i++ {
			node.mgr.refreshListOnDemand(context.Background())
		}
		lists.mu.Lock()
		gotFetches := lists.fetchCount
		lists.mu.Unlock()
		if gotFetches != listMaxFetchesPerWindow {
			t.Fatalf("fetches within 1 minute = %d, want %d", gotFetches, listMaxFetchesPerWindow)
		}

		// After 1 minute, another fetch is permitted.
		time.Sleep(time.Minute)
		synctest.Wait()
		node.mgr.refreshListOnDemand(context.Background())
		lists.mu.Lock()
		gotAfter := lists.fetchCount
		lists.mu.Unlock()
		if gotAfter != listMaxFetchesPerWindow+1 {
			t.Fatalf("fetches after 1 minute = %d, want %d", gotAfter, listMaxFetchesPerWindow+1)
		}

		// Test AskPeers 30s cooldown in steady state.
		synctest.Wait()
		store.mu.Lock()
		before := len(store.createCalls)
		store.mu.Unlock()

		// Call AskPeers 5 times over 10 seconds: at most 1 request immediately.
		for i := 0; i < 5; i++ {
			node.mgr.AskPeers()
			time.Sleep(2 * time.Second)
			synctest.Wait()
		}
		store.mu.Lock()
		after10s := len(store.createCalls)
		store.mu.Unlock()
		if after10s-before != 1 {
			t.Fatalf("AskPeers published %d requests within 10s, want 1", after10s-before)
		}

		// After the 30s cooldown passes, the pending AskPeers fires once more.
		time.Sleep(22 * time.Second)
		synctest.Wait()
		store.mu.Lock()
		after32s := len(store.createCalls)
		store.mu.Unlock()
		if after32s-before != 2 {
			t.Fatalf("AskPeers total after 32s = %d, want 2", after32s-before)
		}
	})
}

func TestSeenCacheBoundsAndExpiry(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	c := newSeenCache()

	// Fill past maxSeenRequests (4096): oldest entries must be evicted first.
	for i := 0; i < maxSeenRequests+10; i++ {
		c.add(seenKey{name: fmt.Sprintf("r-%05d", i), generation: int64(i + 1)}, base.Add(time.Duration(i)*time.Millisecond))
	}
	if c.order.Len() != maxSeenRequests || len(c.index) != maxSeenRequests {
		t.Fatalf("cache size = %d/%d, want %d", c.order.Len(), len(c.index), maxSeenRequests)
	}
	if c.has(seenKey{name: "r-00000", generation: 1}, base.Add(time.Minute)) {
		t.Fatal("oldest entry was not evicted when cache exceeded 4096")
	}
	if !c.has(seenKey{name: "r-00010", generation: 11}, base.Add(time.Minute)) {
		t.Fatal("entry 10 should still be retained")
	}
	// After 10 minutes + 1s, all entries expire.
	if c.has(seenKey{name: "r-00010", generation: 11}, base.Add(seenRequestMemory+time.Minute)) {
		t.Fatal("entry did not expire after 10 minutes")
	}
}

func TestDecodeRequestIDStrictness(t *testing.T) {
	valid := []byte(`{"v":1,"request_id":"00112233445566778899aabbccddeeff","created_at":1,"card":{},"have":[],"list":{},"sig":""}`)
	id, err := decodeRequestID(valid)
	if err != nil || id.String() != "00112233445566778899aabbccddeeff" {
		t.Fatalf("valid decode failed: id=%s err=%v", id, err)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"oversized", bytes.Repeat([]byte(" "), int(maxRequestObjectBytes)+1)},
		{"duplicate key", []byte(`{"v":1,"request_id":"00112233445566778899aabbccddeeff","request_id":"00112233445566778899aabbccddeeff","created_at":1,"card":{},"have":[],"list":{},"sig":""}`)},
		{"unknown field", []byte(`{"v":1,"request_id":"00112233445566778899aabbccddeeff","extra":1,"created_at":1,"card":{},"have":[],"list":{},"sig":""}`)},
		{"trailing data", append(bytes.Clone(valid), []byte(" {}")...)},
		{"missing request_id", []byte(`{"v":1,"created_at":1,"card":{},"have":[],"list":{},"sig":""}`)},
		{"non-object", []byte(`[]`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeRequestID(tc.data); err == nil {
				t.Fatalf("decodeRequestID(%s) succeeded, want error", tc.name)
			}
		})
	}
}

// TestAnswerPollCursorThrough500InvalidObjects verifies that each own request
// advances a response-listing cursor across full 64-name pages once a poll
// examines fewer than 8 new objects, resets to the start when a listing is not
// full, accepts a valid answer sorting after 500 invalid objects within the
// two-minute watch window, and stays inside the 64-name / 8-read budgets.
func TestAnswerPollCursorThrough500InvalidObjects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		pair := lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "joiner", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// Give node a local epoch so it stays in steady state (only the initial
		// outgoing request is active for the next ~15 minutes).
		if _, err := node.mgr.Keyring().Create(); err != nil {
			t.Fatalf("joiner Create: %v", err)
		}

		reqNames := store.namesWithPrefix(prefixRequests)
		if len(reqNames) != 1 {
			t.Fatalf("expected 1 active request, got %d", len(reqNames))
		}
		reqObj, ok := store.get(reqNames[0])
		if !ok {
			t.Fatal("active request object missing")
		}
		reqID := strings.TrimSuffix(strings.TrimPrefix(reqNames[0], prefixRequests), ".json")
		respPrefix := prefixResponses + reqID + "/"

		// Build two independent peers via the core's exported API so each can
		// produce a real hand-off response for this request.
		buildPeerAnswer := func(label, zone string) (custody.EpochRecord, []byte) {
			t.Helper()
			pr := newTestRand(label)
			pid, err := custody.NewIdentity(pr)
			if err != nil {
				t.Fatalf("NewIdentity(%s): %v", label, err)
			}
			pls, err := custody.NewListState(digest, lists, time.Now)
			if err != nil {
				t.Fatalf("NewListState(%s): %v", label, err)
			}
			if adopted, err := pls.Offer(context.Background(), pair.Document, pair.Bundle); err != nil || !adopted {
				t.Fatalf("Offer(%s): adopted=%v err=%v", label, adopted, err)
			}
			pkr, err := custody.NewKeyring(custody.KeyringOptions{
				Now: time.Now, Rand: pr, SelfDigest: digest, SelfZone: zone, Lists: pls,
			})
			if err != nil {
				t.Fatalf("NewKeyring(%s): %v", label, err)
			}
			rec, err := pkr.Create()
			if err != nil {
				t.Fatalf("peer Create(%s): %v", label, err)
			}
			pho, err := custody.NewHandoff(custody.HandoffOptions{
				Identity: pid, Keyring: pkr, Lists: pls, Tokens: launcher, Now: time.Now, Rand: pr,
			})
			if err != nil {
				t.Fatalf("NewHandoff(%s): %v", label, err)
			}
			tok, err := launcher.mintFor(digest, zone, "vm-"+label)(context.Background(), custody.AudiencePeer, pid.Binding())
			if err != nil {
				t.Fatalf("mint(%s): %v", label, err)
			}
			respBytes, _, err := pho.Answer(context.Background(), reqObj.data, tok)
			if err != nil {
				t.Fatalf("Answer(%s): %v", label, err)
			}
			return rec, respBytes
		}

		peer1Epoch, peer1Resp := buildPeerAnswer("donor-1", "us-east1-a")
		peer2Epoch, peer2Resp := buildPeerAnswer("donor-2", "us-west1-a")

		// Plant 500 invalid objects sorting BEFORE z-valid-1.json:
		// 100 small invalid JSON objects (occupying page 1 and part of page 2)
		// plus 400 oversized (> 1 MiB) objects.
		now := time.Now()
		junkPayloads := [][]byte{
			{},
			[]byte("not-json"),
			[]byte(`{"wrong":"shape"}`),
			[]byte(`{"v":1,"request_id":"bad"}`),
		}
		for i := 0; i < 100; i++ {
			store.plant(fmt.Sprintf("%s0-small-%03d.json", respPrefix, i), junkPayloads[i%len(junkPayloads)], now, 0)
		}
		for i := 0; i < 400; i++ {
			store.plant(fmt.Sprintf("%s1-over-%03d.json", respPrefix, i), []byte("x"), now, maxResponseObjectBytes+1)
		}
		store.plant(respPrefix+"z-valid-1.json", peer1Resp, now, 0)

		// Advance 45 seconds (before the 1-minute cleanup tick and well inside
		// the 2-minute watch window): 100 small objects need 14 polls + 400
		// oversized need 6 polls = 20 polls (40s), all while all 500 invalid
		// objects remain in the store.
		time.Sleep(45 * time.Second)
		synctest.Wait()

		if got := store.countPrefix(respPrefix); got != 501 {
			t.Fatalf("expected all 501 objects still in store before 1m cleanup, got %d", got)
		}
		if !node.mgr.Keyring().Has(peer1Epoch.EpochID) {
			t.Fatalf("valid answer sorting after 500 invalid objects was not accepted within 45s; logs=%v", node.logs.snapshot())
		}

		// After the final non-full listing (< 64 names), the cursor must have
		// reset to "" so a valid answer planted at the beginning of the prefix
		// is found within one wrap-around sweep (<= 8 polls = 16s).
		store.plant(respPrefix+"0-000-late-valid.json", peer2Resp, time.Now(), 0)
		time.Sleep(20 * time.Second)
		synctest.Wait()

		if !node.mgr.Keyring().Has(peer2Epoch.EpochID) {
			t.Fatalf("valid answer planted after cursor wrap was not accepted; logs=%v", node.logs.snapshot())
		}

		// Inspect store calls to confirm budgets, completeness, and cursor wrap.
		store.mu.Lock()
		listCalls := append([]storeListEvent(nil), store.listCalls...)
		readCalls := append([]storeReadEvent(nil), store.readCalls...)
		store.mu.Unlock()

		var respLists []storeListEvent
		for _, lc := range listCalls {
			if lc.prefix == respPrefix {
				respLists = append(respLists, lc)
				if lc.limit > responsePollListLimit || lc.returned > responsePollListLimit {
					t.Fatalf("response list exceeded 64-name budget: %+v", lc)
				}
			}
		}
		sawNonEmptyCursor := false
		sawWrapAfterNonFull := false
		for i, lc := range respLists {
			if lc.startAfter != "" {
				sawNonEmptyCursor = true
			}
			if i > 0 && respLists[i-1].startAfter != "" && respLists[i-1].returned < responsePollListLimit && lc.startAfter == "" {
				sawWrapAfterNonFull = true
			}
		}
		if !sawNonEmptyCursor {
			t.Fatalf("answer poll never advanced cursor past first page: %+v", respLists)
		}
		if !sawWrapAfterNonFull {
			t.Fatalf("answer poll did not reset cursor to start after non-full listing: %+v", respLists)
		}

		readsPerInstant := map[int64]int{}
		smallReadNames := map[string]bool{}
		for _, rc := range readCalls {
			if !strings.HasPrefix(rc.name, respPrefix) {
				continue
			}
			if strings.Contains(rc.name, "1-over-") {
				t.Fatalf("oversized response object was read: %s", rc.name)
			}
			if rc.limit > maxResponseObjectBytes || rc.bytesRead > maxResponseObjectBytes {
				t.Fatalf("response read exceeded 1 MiB budget: %+v", rc)
			}
			readsPerInstant[rc.at.UnixNano()]++
			if strings.Contains(rc.name, "0-small-") {
				smallReadNames[rc.name] = true
			}
		}
		for ts, count := range readsPerInstant {
			if count > responsePollExamineLimit {
				t.Fatalf("response reads at %d = %d, want <= %d", ts, count, responsePollExamineLimit)
			}
		}
		// All 100 small invalid objects must have been examined (proving the
		// cursor did not advance early while a poll still hit the 8-read cap).
		if len(smallReadNames) != 100 {
			t.Fatalf("examined %d of 100 small invalid objects, want 100", len(smallReadNames))
		}
	})
}

// TestRetireOutRequestBoundedTo64Deletes verifies that retiring a request
// deletes at most 64 objects (the request itself first, then up to 63
// remembered listed answers), caps remembered listed answers at 63, and leaves
// the remainder to cleanupLoop after an hour.
func TestRetireOutRequestBoundedTo64Deletes(t *testing.T) {
	t.Run("retirement deletes request first plus at most 63 answers, cleanup removes rest after 1h", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()

			if _, err := node.mgr.Keyring().Create(); err != nil {
				t.Fatalf("Create: %v", err)
			}

			reqNames := store.namesWithPrefix(prefixRequests)
			if len(reqNames) != 1 {
				t.Fatalf("expected 1 active request, got %d", len(reqNames))
			}
			reqObj, _ := store.get(reqNames[0])
			reqID := strings.TrimSuffix(strings.TrimPrefix(reqNames[0], prefixRequests), ".json")
			respPrefix := prefixResponses + reqID + "/"

			// Plant 200 valid-sized invalid responses so cleanup does not remove
			// them before 1 hour, while multiple answer polls list them all.
			const totalAnswers = 200
			now := time.Now()
			for i := 0; i < totalAnswers; i++ {
				store.plant(fmt.Sprintf("%sa-%03d.json", respPrefix, i), []byte(`{"bad":1}`), now, 0)
			}

			// Advance to 1m50s: polls have walked across all 200 responses, yet
			// remembered listedAnswers must stay capped at maxListedAnswersPerRequest (63).
			time.Sleep(1*time.Minute + 50*time.Second)
			synctest.Wait()

			if len(node.mgr.reqOutState.active) != 1 {
				t.Fatalf("expected 1 active request at 1m50s, got %d", len(node.mgr.reqOutState.active))
			}
			if got := len(node.mgr.reqOutState.active[0].listedAnswers); got != maxListedAnswersPerRequest {
				t.Fatalf("remembered listedAnswers = %d, want %d", got, maxListedAnswersPerRequest)
			}

			// Clear recorded deletes right before the 2-minute retirement.
			store.mu.Lock()
			store.deleteCalls = nil
			store.mu.Unlock()

			// Advance 15s (to 2m05s): request retires.
			time.Sleep(15 * time.Second)
			synctest.Wait()

			store.mu.Lock()
			dels := append([]ObjectInfo(nil), store.deleteCalls...)
			store.mu.Unlock()

			if len(dels) != retireMaxDeletes {
				t.Fatalf("retirement delete count = %d, want %d", len(dels), retireMaxDeletes)
			}
			if dels[0].Name != reqNames[0] || dels[0].Generation != reqObj.generation {
				t.Fatalf("first retirement delete = (%s gen=%d), want request (%s gen=%d)",
					dels[0].Name, dels[0].Generation, reqNames[0], reqObj.generation)
			}
			if _, ok := store.get(reqNames[0]); ok {
				t.Fatal("retired request object still exists")
			}
			wantRemain := totalAnswers - (retireMaxDeletes - 1)
			if got := store.countPrefix(respPrefix); got != wantRemain {
				t.Fatalf("remaining responses after retirement = %d, want %d", got, wantRemain)
			}

			// Advance 62 minutes (past 1h cleanupMaxAge + 2 cleanup ticks at 100/min):
			// cleanupLoop removes every remaining response under respPrefix.
			time.Sleep(62 * time.Minute)
			synctest.Wait()

			if got := store.countPrefix(respPrefix); got != 0 {
				t.Fatalf("remaining responses after 1h cleanup = %d, want 0", got)
			}
		})
	})

	t.Run("retireOutRequest queues at most 64 deletes without deleting inline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "n2", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()

			reqName := prefixRequests + "direct-retire.json"
			reqGen := store.plant(reqName, []byte("{}"), time.Now(), 0)
			listed := make(map[seenKey]struct{}, 100)
			for i := 0; i < 100; i++ {
				name := fmt.Sprintf("%sdirect/%03d.json", prefixResponses, i)
				gen := store.plant(name, []byte("{}"), time.Now(), 0)
				listed[seenKey{name: name, generation: gen}] = struct{}{}
			}

			store.mu.Lock()
			store.deleteCalls = nil
			store.mu.Unlock()

			node.mgr.retireOutRequest(context.Background(), &outRequest{
				name:          reqName,
				generation:    reqGen,
				listedAnswers: listed,
			})
			synctest.Wait()

			store.mu.Lock()
			dels := append([]ObjectInfo(nil), store.deleteCalls...)
			store.mu.Unlock()

			if len(dels) != retireMaxDeletes {
				t.Fatalf("queued retireOutRequest delete count = %d, want %d", len(dels), retireMaxDeletes)
			}
			if dels[0].Name != reqName {
				t.Fatalf("first delete = %s, want %s", dels[0].Name, reqName)
			}
		})
	})
}
