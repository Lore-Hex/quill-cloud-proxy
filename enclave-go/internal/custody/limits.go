package custody

import "time"

// Every limit of this package. They are compiled constants: no option, no
// environment value and no message changes one.
const (
	// seedSize: an epoch seed is 32 random bytes, the strength of every key
	// derived from it.
	seedSize = 32

	// idSize: epoch, boot and request ids are 16 random bytes, long enough
	// that ids chosen independently do not collide. A key id is the first 16
	// bytes of a SHA-256.
	idSize = 16

	// epochVersion is the only record version this build reads or writes.
	epochVersion = 1

	// sealWindowSeconds: clients may seal to an epoch for 7 days after it is
	// made (seal_not_after = created_at + 7 days).
	sealWindowSeconds int64 = 7 * 24 * 60 * 60

	// openWindowSeconds: a holder may use a seed for 35 more days
	// (open_not_after = seal_not_after + 35 days), the longest Pool deadline
	// of 28 days plus 7 days.
	openWindowSeconds int64 = 35 * 24 * 60 * 60

	// maxEpochLifetimeSeconds: a record whose open_not_after is more than 60
	// days after its created_at is refused, so that no build can be handed a
	// key that outlives the design's lifetime by much.
	maxEpochLifetimeSeconds int64 = 60 * 24 * 60 * 60

	// clockSkewSeconds: a custody list's issued_at may be at most 5 minutes
	// ahead of this instance's clock and of the log's integrated time of its
	// signature, and an imported record's created_at at most 5 minutes ahead
	// of this instance's clock.
	clockSkewSeconds int64 = 5 * 60

	// recipientGraceSeconds: a sealed create is still opened for two minutes
	// after seal_not_after, for a request that was sealed just in time.
	recipientGraceSeconds int64 = 2 * 60

	// advertiseAfterSeconds: an instance advertises an epoch for sealing no
	// sooner than 30 minutes after it made or first imported it, unless the
	// epoch is already 12 hours old (oldEpochSeconds). The 30 minutes are the
	// time a new epoch is given to spread.
	advertiseAfterSeconds int64 = 30 * 60

	// oldEpochSeconds: an epoch that was made at least 12 hours ago is old.
	// It has had its time to spread, so an instance that has only just
	// imported it does not hold it back for advertiseAfterSeconds.
	//
	// The next epoch is due when the newest one has 4 days of its seal
	// window left (rotationMarginSeconds), and is normally made within
	// minutes. It is then old long before that window ends, so an instance
	// that holds both has an old one to offer. If it is made about three and
	// a half days late or later, there can be a time without one, as in the
	// first 12 hours after a cold start. A client also wants a minute of the
	// window left.
	oldEpochSeconds int64 = 12 * 60 * 60

	// heardWindowSeconds: a region counts as heard from while a valid
	// request from it was seen in the last 30 minutes. An epoch is not
	// advertised before every such region holds it, so that it has normally
	// spread before a client uses it.
	heardWindowSeconds int64 = 30 * 60

	// maxKnownRegions bounds the regions remembered as holding one epoch.
	maxKnownRegions = 16

	// maxHeardRegions bounds the regions remembered as heard from. When a
	// further region cannot be remembered, no epoch starts to be advertised
	// for heardWindowSeconds.
	maxHeardRegions = 64

	// maxZoneLength bounds a zone name taken from a token.
	maxZoneLength = 64

	// rotationMarginSeconds: the next epoch is due when no held epoch has
	// more than 4 days of seal window left. That is 3 days after the newest
	// one was made, so clients normally have two or three epochs they can
	// seal to. No epoch is made while the custody list is a release's
	// transitional one, so a release that does not end has these 4 days
	// before clients have none.
	rotationMarginSeconds int64 = 4 * 24 * 60 * 60

	// maxInteger: an integer in a message is a whole number from 0 to 2^53,
	// the range every JSON reader keeps exact.
	maxInteger int64 = 1 << 53

	// maxEpochs is the keyring's capacity, the most epochs one bundle may
	// hold, and the most ids a request's have list may name. About fourteen
	// epochs are alive in steady state; the rest of the room is for
	// duplicates from separate cold starts. A held epoch is never dropped to
	// make room.
	maxEpochs = 256

	// maxListDigests: a custody list names 1 to 64 image digests, the images
	// of one or two releases.
	maxListDigests = 64

	// maxListLifetimeSeconds: a custody list is issued for 14 days; a parser
	// accepts up to 15.
	maxListLifetimeSeconds int64 = 15 * 24 * 60 * 60

	// maxRuleLength bounds the id of a recipient rule in a record.
	maxRuleLength = 64

	// dekSize: a batch data key is 32 bytes (AES-256).
	dekSize = 32

	// wrapNonceSize and wrapTagSize are the AES-GCM nonce and tag sizes of a
	// wrapped data key, whose length is therefore fixed.
	wrapNonceSize = 12
	wrapTagSize   = 16

	// possessionNonceSize: the nonce of a possession check is 32 bytes,
	// chosen by the party that asks.
	possessionNonceSize = 32

	// The size limits fit inside each other. Limits of messages are on the
	// encoded JSON bytes, limits of what a message carries on the decoded
	// bytes. A request with a custody list and its bundle at their limits, a
	// token at its limit and a full have list is 182 KiB, under the request
	// limit; a response whose bundle holds maxEpochs epochs and such a list
	// is 329 KiB, under the response limit. A test measures both.

	// maxRequestBytes: a hand-off request is at most 256 KiB encoded.
	maxRequestBytes = 256 << 10

	// maxResponseBytes: a hand-off response is at most 1 MiB encoded.
	maxResponseBytes = 1 << 20

	// maxTokenBytes: an attestation token is at most 64 KiB of compact text.
	// That is the limit of the token verifier (package cstoken) and of the
	// client that asks the launcher for a token, so custody carries every
	// token the instance can get and check. A token holds the image's whole
	// environment and grows with it: the production image's is about 14 KiB.
	// A smaller limit here would stop every hand-off of an image whose
	// token had grown past it, and nothing else would say why.
	maxTokenBytes = 64 << 10

	// maxListDocumentBytes: a custody list is at most 16 KiB. An instance
	// accepts no larger list, so it never accepts one that does not fit a
	// request.
	maxListDocumentBytes = 16 << 10

	// maxListBundleBytes: a custody list's Sigstore bundle is at most 64 KiB,
	// for the same reason.
	maxListBundleBytes = 64 << 10

	// maxDocumentBytes bounds the sealing-key document. An epoch inside its
	// seal window takes about 2.5 KiB there, so maxEpochs of them stay under
	// 1 MiB.
	maxDocumentBytes = 1 << 20

	// requestFreshnessSeconds: a holder answers a request whose created_at
	// is within 10 minutes of its clock.
	requestFreshnessSeconds int64 = 10 * 60

	// requestMemory: a requester accepts a response to a request it
	// published in the last 10 minutes.
	requestMemory = 10 * time.Minute

	// maxOutstandingRequests bounds the requests an instance remembers
	// having published. At most one is published every 30 seconds and each
	// is remembered for requestMemory, which is 20 at a time.
	maxOutstandingRequests = 64

	// maxAnsweredRequests: a holder remembers at most 4096 answered request
	// ids. At that bound it answers no further request until one is
	// forgotten.
	maxAnsweredRequests = 4096

	// maxJSONDepth bounds the nesting of a message, and with it the memory
	// the strict decoder uses before it has refused one. The deepest format,
	// the bundle, nests four levels.
	maxJSONDepth = 8

	// maxShadowSnapshotBytes: a shadow fact snapshot is at most 96 KiB
	// encoded (Appendix B). One whose token is at maxTokenBytes is about
	// 66 KiB (67,452 bytes); a test measures it.
	maxShadowSnapshotBytes = 96 << 10

	// shadowHourMinutes: the periodic snapshot is taken on every UTC hour
	// mark, whose first minute is a multiple of 60.
	shadowHourMinutes int64 = 60

	// shadowFreshBehindSeconds: an open snapshot is fresh while its minute
	// starts at most 66 minutes before it is first received: one hourly
	// cadence, the minute's rounding and the clock bound. It may start at
	// most clockSkewSeconds after its receipt. clockSkewSeconds, step 1's
	// five-minute bound, is also the margin a sample's interval has on each
	// side.
	shadowFreshBehindSeconds int64 = 66 * 60

	// bootHoldPermitVersion is the only boot-hold permit version this build
	// reads or writes.
	bootHoldPermitVersion = 1

	// maxBootHoldPermitBytes bounds the encoded JSON size of a boot-hold
	// clearance permit (16 KiB). A permit naming maxEpochs (256) epochs and
	// max-length identity strings is under 10 KiB.
	maxBootHoldPermitBytes = 16 << 10

	// maxBootHoldPermitSeconds and maxBootHoldPermitDuration strictly bound
	// both a boot-hold clearance permit window (expires_at - not_before) and
	// the lifetime of a locally issued challenge to at most 120 seconds.
	maxBootHoldPermitSeconds  int64 = 120
	maxBootHoldPermitDuration       = 120 * time.Second

	// maxInstanceIDLength bounds a canonical decimal uint64 GCP VM instance
	// identifier (len("18446744073709551615") == 20).
	maxInstanceIDLength = 20
)
