package manager

import "time"

// Every compiled constant of package manager. No environment variable, flag or
// metadata value changes any of them.
const (
	// loopWaitFloor prevents an overdue deadline from turning a loop into a
	// busy loop. Ten milliseconds is 1/200 of the shortest polling interval
	// (2 seconds); it does not replace any protocol interval or retry budget.
	loopWaitFloor = 10 * time.Millisecond

	// prefixRequests is the drop prefix for hand-off request objects.
	prefixRequests = "trustedrouter-custody/v1/requests/"
	// prefixResponses is the drop prefix for hand-off response objects.
	prefixResponses = "trustedrouter-custody/v1/responses/"
	// prefixLocks is the drop prefix for lock objects.
	prefixLocks = "trustedrouter-custody/v1/locks/"
	// lockCreateObject is the single create-only lock object used to reduce
	// duplicate epoch creations during cold start and rotation.
	lockCreateObject = "trustedrouter-custody/v1/locks/create.json"

	// maxRequestObjectBytes bounds the encoded size of a request object (256 KiB).
	// Objects above this limit are skipped without reading and deleted by cleanup.
	maxRequestObjectBytes int64 = 256 << 10
	// maxResponseObjectBytes bounds the encoded size of a response object (1 MiB).
	// Objects above this limit are skipped without reading and deleted by cleanup.
	maxResponseObjectBytes int64 = 1 << 20
	// maxLockObjectBytes bounds the encoded size of a lock object (4 KiB).
	// A lock object above this limit is treated as old and deleted by cleanup.
	maxLockObjectBytes int64 = 4 << 10

	// storeCallTimeout bounds one call to Store (List, Read, Create or Delete)
	// so a stalled store cannot block any loop indefinitely.
	storeCallTimeout = 20 * time.Second
	// verifyAttemptTimeout bounds one token verification or custody list check
	// (30 seconds), covering both waiting for its serialization turn and the
	// underlying verifier call.
	verifyAttemptTimeout = 30 * time.Second
	// fetchListsTimeout bounds one call to Options.FetchLists so a stalled
	// list fetch cannot block listsLoop or an on-demand refresh indefinitely.
	fetchListsTimeout = 45 * time.Second

	// mintAttemptTimeout bounds one call to Options.Mint (90 seconds).
	mintAttemptTimeout = 90 * time.Second
	// mintBackoffInitial is the starting retry delay after a mint or startup claim failure.
	mintBackoffInitial = 5 * time.Second
	// mintBackoffMax is the maximum retry delay after repeated mint failures.
	mintBackoffMax = time.Minute

	// peerTokenRefreshInterval is how often the peer attestation token is minted again.
	peerTokenRefreshInterval = 30 * time.Minute
	// docTokenRefreshInterval is the refresh target: how old a published sealing-key
	// document's token gets before the next mint is due.
	docTokenRefreshInterval = 30 * time.Minute
	// docChangeMinInterval is the wait from the end of a sealing-key document mint that
	// counts to the start of the next one. A failed mint does not count and is repeated
	// sooner (mintBackoffInitial). One dropped mint in a process does not count either
	// (tokensLoopState.docRepeated).
	docChangeMinInterval = 5 * time.Minute
	// docCheckInterval is how often the document content is checked for changes.
	docCheckInterval = 15 * time.Second
	// docTokenWithdrawAge is the age at which a published sealing-key answer is
	// withdrawn when no fresher token has been minted.
	docTokenWithdrawAge = 55 * time.Minute

	// listFetchInterval is the scheduled cadence for fetching custody lists.
	listFetchInterval = 2 * time.Minute
	// listRefreshWindow and listMaxFetchesPerWindow bound list fetches (scheduled and
	// on-demand combined) to at most two per minute.
	listRefreshWindow       = time.Minute
	listMaxFetchesPerWindow = 2

	// requestIntervalNeedsEpoch is how often an instance publishes a request while
	// it holds no epoch inside its seal window.
	requestIntervalNeedsEpoch = 45 * time.Second
	// requestIntervalSteady is the base interval between steady-state requests.
	requestIntervalSteady = 15 * time.Minute
	// requestJitterPercent is the +/- percentage jitter applied to requestIntervalSteady.
	requestJitterPercent = 10
	// askPeersMinInterval is the minimum interval between on-demand requests triggered
	// by AskPeers.
	askPeersMinInterval = 30 * time.Second
	// maxOwnRequestsOut bounds how many of this instance's own requests may be active
	// at once.
	maxOwnRequestsOut = 3
	// ownRequestWatchDuration is how long an active request's responses are polled
	// before the request and its listed answers are deleted.
	ownRequestWatchDuration = 2 * time.Minute
	// responsePollInterval is how often an active request's response prefix is polled.
	responsePollInterval = 2 * time.Second
	// responsePollListLimit bounds the number of response object names listed per poll.
	responsePollListLimit = 64
	// responsePollExamineLimit bounds the number of new response objects examined per poll.
	responsePollExamineLimit = 8
	// retireMaxDeletes bounds the total number of deletions queued when retiring
	// one outgoing request (the request object itself first, then up to 63
	// remembered listed answers; any remainder is left to the hourly cleanup).
	retireMaxDeletes = 64
	// maxListedAnswersPerRequest bounds the response entries remembered for
	// retirement deletion on a single active request to match retireMaxDeletes
	// after queueing the request object itself first.
	maxListedAnswersPerRequest = retireMaxDeletes - 1
	// maxPendingDeletes bounds the queue of retired request and answer deletions
	// handed to cleanupLoop; excess entries are left to the hourly cleanup rule.
	maxPendingDeletes = 256
	// ownRequestMemory is how long an own published request object name is
	// remembered so requestsInLoop skips it without reading from storage.
	ownRequestMemory = 10 * time.Minute
	// maxOwnRequestNames bounds the size of the own-request skip map; oldest
	// entries are evicted first when full.
	maxOwnRequestNames = 64
	// handoffForgetAge is the cutoff passed to Handoff.Forget when cleaning up finished
	// requests.
	handoffForgetAge = 10 * time.Minute
	// refusalWrongRequest is the refusal reason counted when a polled response's
	// inner request_id does not match the active request whose prefix is polled.
	refusalWrongRequest = "wrong_request"

	// requestPollInterval is how often incoming peer requests are polled.
	requestPollInterval = 5 * time.Second
	// requestPollListLimit bounds the number of request object names listed per poll.
	requestPollListLimit = 200
	// requestPollExamineLimit bounds the number of request objects examined per poll.
	requestPollExamineLimit = 20
	// seenRequestMemory is how long an examined incoming (name, generation) is skipped.
	seenRequestMemory = 10 * time.Minute
	// maxSeenRequests bounds the size of the examined incoming request cache; oldest
	// entries are evicted first when full.
	maxSeenRequests = 4096

	// coldStartWait is how long after the first written request an instance without a
	// sealable epoch waits before attempting cold-start epoch creation.
	coldStartWait = 5 * time.Minute
	// coldStartMinRequests is the minimum number of written requests required before
	// attempting cold-start epoch creation.
	coldStartMinRequests = 3
	// rotationMargin is the remaining seal window (4 days) at which the next
	// epoch is due, as in Keyring.NeedsRotation. The manager wakes at that time,
	// and goes by it when it asks its peers and before it creates.
	rotationMargin = 4 * 24 * time.Hour
	// rotationMaxDelay is the upper bound of the random delay before asking peers when
	// rotation first becomes due.
	rotationMaxDelay = 10 * time.Minute
	// createLockMaxAge is the age below which an existing create lock defers creation
	// and at or above which the lock is treated as stale and deleted by generation.
	createLockMaxAge = 10 * time.Minute
	// createRefusalLogInterval bounds how often a repeated Keyring.Create refusal of
	// the same reason is logged.
	createRefusalLogInterval = 10 * time.Minute

	// sweepInterval is how often Keyring.Sweep and drop cleanup run.
	sweepInterval = time.Minute
	// cleanupListLimit bounds the number of objects listed per prefix during cleanup.
	cleanupListLimit = 200
	// deleteRateWindow and cleanupMaxDeletes bound all Store.Delete attempts of
	// the manager combined (retired requests, cleanup pass, and stale locks) to
	// at most 100 per minute.
	deleteRateWindow  = time.Minute
	cleanupMaxDeletes = 100
	// cleanupMaxAge is the store creation age beyond which any drop object is deleted.
	cleanupMaxAge = time.Hour

	// summaryLogInterval is the cadence of aggregated refusal, publish and error logs.
	summaryLogInterval = time.Minute
	// maxConflictLogSamples bounds how many distinct epoch ids are reported as
	// samples on one aggregated custody.epoch_conflict summary line per minute.
	maxConflictLogSamples = 3
	// shadowReportWriteLimit bounds one write of a shadow fact snapshot to the
	// reporting bucket, as the reporting client bounds each request: an
	// answer that has not come by then is an uncertain write, never retried.
	shadowReportWriteLimit = 15 * time.Second
	// shadowReportMarkMinutes: periodic snapshots are taken at every UTC hour
	// mark, whose first minute is a multiple of 60.
	shadowReportMarkMinutes int64 = 60

	// panicRestartDelay is how long a loop waits after recovering from a panic before
	// starting again.
	panicRestartDelay = time.Minute

	// maxConcurrentVerifications limits token verifications and list verifications to
	// one at a time each across the whole manager.
	maxConcurrentVerifications = 1
)
