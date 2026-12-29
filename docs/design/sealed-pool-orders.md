# Sealed Pool orders: the first version

A sealed batch is one whose requests the client encrypts to a key that only
attested gateway releases hold, and whose answers come back encrypted to the
client and signed. The first launch takes sealed managed batches and refuses
a sealed create with a `pool` block. This text says what has to be true
before such a create is taken, for the smallest useful kind of Pool order.

It builds on three texts beside it: `batch-api.md` (what a Pool job is),
`sealed-batches-step-3.md` ("step 3": the formats, the create, the hard end)
and `sealed-batches-first-launch.md` ("the first launch": what of it is
live). **Where this text says nothing, a sealed Pool job follows the rules of a
sealed managed job of the first launch.** Where step 3 says something else about
Pool jobs, this text holds.

The gateway's code follows this text. A switch of its own in that code
(`sealedPoolCreateMode`) says from whom such a create is taken: from nobody, from
the test workspace or from everybody.

Names used below. **The book** is the control plane's record of all orders. *C* is
the job's create time and *L* its order's life, both from the manifest. From them
follow three times, read on the custody clock:

- *R* = C + L, or C + one hour if that is earlier: until then the order may be
  registered.
- *D*, the deadline: the order's expiry, or C + L + one hour if that is earlier.
- *H* = C + L + 25 hours: the hard end, as in step 3.

## What is taken

| Member of `pool` | A sealed create may say | Refused in this version |
| --- | --- | --- |
| `finish_within` | 60 seconds to three days, both included | longer; `"instant"` |
| `on_deadline` | `"cancel"`, and it has to say so | `"spot"`, which is also what a missing member means |
| `min_privacy` | `"confidential"`, or nothing | `"open"` |
| `max_price` | what it may say today | |

A refused value is answered `400 sealed_pool_unavailable` with `param`
`pool.finish_within`, `pool.on_deadline` or `pool.min_privacy`: the first of the
three, in this order, that is not taken. The check comes after the form of the
`pool` object and of each member has been checked, which is answered as today, and
before today's checks that look at two members together. Nothing is opened before
it. `finish_within` is compared in seconds, so `72h` is three days.

Why these limits:

- **No spot run.** Without it a sealed Pool job is charged in one way only,
  by the settlement of a portion of its order, and an item runs only at the
  confidential provider that the portion names.
- **At most three days.** The store may delete each object 30 days after its own
  write, and a job's first answer can be almost as old as the job. Such an order
  runs at the latest until H, four days and one hour after its create. A finished
  job can be read until 25 days after its summary was made, or after H if that is
  earlier: at most 697 hours after the create, which leaves the oldest answer 23
  hours to spare, as for a managed job. A summary that is made after H leaves less
  time for reading, and possibly none. A longer life needs a shorter time for
  reading or another rule of the store, and has to be worked out again.
- Orders of about 28 days would also need a rotation margin of more than a day
  (step 3, "Epochs"). It is four days. The check at the create, that H is at least
  seven days before the epoch's `open_not_after`, stays and is made with this H.

**The numbers fit the signed summary**, whose integers end at 2^53. The sum of
the input bounds and the sum of the output caps of a create's requests are each at
most 2^53; a create with more is refused as one with a request that is not valid.
A hold above 2^53 microdollars, nine billion dollars, is an answer of the book that
cannot be used (rule 4). An item's reported tokens are held to its own bounds before
they are added up.

Partial fills stay: the book fills an order in portions, and an item that no
portion covered is not run. As for managed jobs there are no results before the
end, no cancel by the customer and no delete. A read by id before the end says how
far the job is, with a signed receipt.

## Accepted by its record, as every sealed job

**A sealed Pool job is accepted by the create-only write of its record, by the
code and the rules of the managed create**: what is looked for before anything is
opened and again after the write, what a repeated create is answered, which
instance signs a receipt, and what is taken over from an attempt that did not get
to its record. The manifest and the record carry the Pool's terms, and what the
caller sees carries the `pool` block.

From that write on no clean-up of a registration removes the job. It ends with a signed
summary, or is found to be lost, on the same conditions as a managed one: the store
keeps what it was given, and while it does, a worker that may use the epoch gets to the
job, or the epoch is found to be lost. So the receipt means what it means for a managed
job.

Today's Pool create does it the other way round. It registers the order in the book
before it answers, and a job whose registration was left behind is swept: the sweep
tries to cancel its order, and deletes its record and input. A receipt for such a job
would be a signed promise that the sweep breaks. For a sealed job **registering the
order is the first step of its work instead**, and can be repeated:

1. The record is written with the state `registering`. Whichever worker takes the job up in
   that state goes on with it. The gateways scan the stored jobs again and again. When a
   scan has read a job's record, it tries to hand the job to a worker, provided that the
   job is due, that no worker of that gateway has it already, and that one is free. Once
   its lease and the time for the next try that its record may name allow it, a job whose
   order is still to be registered is due before H if the gateway has the Pool's clients
   or R has come (rule 5). Rule 16 covers H and later, and rule 17 says when the gateways
   look. So that a short order need not wait for a scan, the create also tries to start
   the work on its own gateway, and does not wait for it with its answer to the caller. It
   tries when the store has acknowledged its write, and when it has read the job's active
   record after a write that was not acknowledged. In both cases the epoch's permission
   has to hold at the check that follows, and the create's last look must not have
   confirmed the job's summary; a look that fails does not keep it from trying. In every
   other case it starts nothing. So a create that is told that its write was refused,
   because the record is there, starts nothing: the job is another create's. One whose
   refusal got lost on the way, and that then reads the record, cannot tell whose write
   that was. Under the same conditions it tries, by its own clocks, and a clock that is
   far ahead can so end a short order before it was registered. Then nothing has run or
   was charged. The sweep of ordinary Pool jobs never takes a sealed one.
2. Only the worker that holds the job's lease registers, and only after it has looked
   for the job's summary, as the managed worker does before it starts. It sends what
   the stored manifest and input say, so the same every time, and runs the items from
   those same requests and bounds.
3. The book answers a registration that it has seen with the order as it is now. So
   there is at most one order and one hold, however often and from wherever it is
   registered.
4. What the answer means, after today's mapping of a registration's errors has been
   applied to it. An answer that names another order cannot be used, whatever else it
   says, a rejection included:

   | The answer | The worker does |
   | --- | --- |
   | The order is new, filled, in part or in full, cancelled or expired, and the answer can be used: an expiry in today's form, the workspace, a ceiling price that is not negative, and a hold from 0 to 2^53 | Writes the record as registered, with D, the hold and the workspace, and goes on with the job. D is the record's deadline and what is compared with the manifest's bound: a book whose expiry is later than that bound is no reason to refuse its answer. A cancelled or expired order is brought to its end at once. One that is only filled has not ended yet |
   | The order is rejected, or the call is refused for certain with any code but `429` and `503`, or with a `429` of the type `key_window_limit_exceeded` | Decides to end the job as `failed`, with the mapped code for every item (rule 18) |
   | Anything else: the order is still being placed, another `429`, a `503`, which is also what a route that is not there is mapped to, an answer that cannot be used, or none | Lets the job go and tries again after the usual delay |

   A `429` of the type `key_window_limit_exceeded` says that the order's hold is above
   what is left of the key's daily, weekly or monthly limit. The control plane gives it
   only for an order that the book has rejected, and a rejected order stays rejected: a
   later registration of it could not succeed, also when the limit has room again.

   The worker maps an answer that says only that the order is rejected to the code
   `pool_insufficient_balance`. This can mean too little credit, or a limit of the key
   that the control plane could no longer confirm when it read the key and its usage
   again.
5. **From R on no registration is sent, and the job no longer leaves `registering`
   because of what the book said**, a refusal included. The custody clock is read for
   this right before each of the two is sent. A job that is still `registering` then is
   decided as `expired`, with `batch_item_not_run` for every item. A write that was sent
   before R can land later. The store decides: the first change out of `registering` that
   it takes stands, and a worker that does not know which it was reads the record before
   it does anything else.

**What is different for the caller.** Too little credit is no longer an answer to
the create. A new create is answered `202`, a repeated one, or one whose write was
confirmed by reading, `200`. The worker then learns of the refusal, and the job ends. If the
write that decides on the refusal stands, it ends as `failed`, and every item says
`pool_insufficient_balance`. If the one made at R stands, it ends as `expired`, and every item
says `batch_item_not_run`. The items are signed and nothing is charged in both cases. The bytes
are used up with either, as those of every job that has ended, so after adding credit the
requests are sealed again. The text of the error says so. A caller that does not know
whether a create was accepted sends the same bytes again, or reads the batch by its id.
The order's life counts from the moment at which the book has it.

**What can be left behind.** A registration can still be on its way when rule 5 ends
the job, and reach the book afterwards. No worker claims a portion of an order whose job
is ending, so nothing is charged, and the hold comes back as "Money" says.

## Running

6. Portions are claimed only for a job whose record says that it is registered. A
   worker that is offered one for a job that is still `registering` registers first.
7. A portion is worked off in today's order: claim it, run its items, store each
   answer, name the answers in the record, write the portion's numbers to the record,
   settle, note the settlement in the record. So nothing is charged for an item that the
   record did not name for that portion when it wrote the numbers. A claim that the
   record does not know does no work, and lapses.
8. An item that the record has named once is never run again, whatever became of its
   answer since. An item can be run a second time when a worker stopped after a provider
   had answered and before the record named the item. Nothing is charged for the first run.
9. **One check, at every step.** At the last moment before each write to the store,
   each call to the book for the job, each request that carries anything of an item to a
   provider and each signature, after every wait, the job's one operation is asked
   whether this worker still holds the job's lease, may use the epoch, sees no marker and
   is before H, by both clocks that a managed job goes by. That is the check of the
   managed worker, with the lease of the Pool's worker joined to it. The pass that
   finishes a job after H (rule 16) is asked the same, but for the time, and so is
   letting go of the lease. What a gateway fetches to check a provider, its public
   evidence, carries nothing of an item, is not paid and serves all items, so it need
   not ask. What was sent before one of these ended can still arrive after it. Then the
   store's generation and the book decide whether it counts.

   Each worker reads the end of a lease on its own service clock, and the clocks of two
   gateways can be a minute apart. So a worker takes a job whose lease another one did not
   let go only a minute after the lease's end. By then the one before sends nothing more.
10. **An item also needs its portion.** It is started, sent and sent again only while the worker holds
    the claim on the portion, and is started only while the longest time that an item takes, nine
    minutes today, is left before H on the custody clock. The worker renews a claim as soon as it has
    it, and starts nothing under it before the book has confirmed one renewal. A claim's time counts
    from the sending of the last renewal that the book confirmed. So it does not matter how old a claim
    is when the worker learns of it, after an answer that was lost for example: the book's own clock
    says whether it still stands, and no clock is compared with another one. As today, an item's result
    counts if it was ready while the claim was held, and is dropped if not. That deadline of nine
    minutes and the rules for what an outcome means are the ordinary Pool's ("Worker execution" in
    `batch-api.md`): an outcome that an ordinary Pool job would keep becomes the item's signed answer,
    and where an ordinary job leaves the item to a later portion, so does a sealed one. What an answer
    may say and how it is stored follow the rules of sealed items.
11. **A settlement needs no claim.** Its numbers are in the record before it is sent and never change
    after that. Until H, whoever holds the job sends them again until the book has decided. A refusal
    such as `503` decides nothing, and neither does a success that names another portion or does not
    say that the portion is settled. Then one write of the record takes the portion out and adds what
    the book confirmed, once: its amount, or zero when it refused for good. The book decides whether it
    still pays for the portion, books it once, and refuses other numbers.
12. An item is marked as sealed for the whole of its way, so that the refusals and the
    content-free log lines of sealed items hold for it. Its local authorization is made
    only for the item's own key, a batch route and the one confidential provider of its
    portion, and carries the mark. Its settlement and its refund, which are local too,
    ask for the same mark and the same portion. Today all three refuse a marked item that
    has a portion, or an authorization without the mark; they change together. Nothing is
    billed by the item. Only the worker settles the portion.
13. An answer is stored under a name with its run, and the run is signed, as step 3 says. The state
    that is stored with it is bound to the item and the run, and holds the portion's id and the item's
    tokens after they were held to its bounds. **What a portion is settled for is fixed when the record
    first says that it is closing**, from the stored answers that the record names for it then, and
    from nothing else. Which of them are stored is what the worker's pass knows: it read them when it
    began, and the store has confirmed its own since. It does not ask again before it closes a portion.
    An answer that the store said is gone is left out and noted, and its item is closed to further runs
    all the same. An error answer that is made at the end has no portion, no tokens and no charge. What
    is lost or replaced after the pass read it or stored it changes no portion's numbers.

**The buyer's key.** Disabling a key stops new authorizations for the items of a managed job.
What was authorized before goes on. Once an order is registered, the order and its portions
allow new items and charges without another look at the buyer's key, as for every Pool order
today. So disabling the key does not cancel an order, and the public text says so. It can make
the owner's reads, status checks and cancellation fail. Finishing needs no live key.

**A provider behind a separate process.** Maple and Privatemode are reached through a separate process of the
gateway, which cannot ask the question of rule 9 itself. For an item at Maple the gateway asks for it: the process
of that one request gets its connections from the gateway, which asks before each of them and right before each
piece that the process sends goes out, until Maple's answer begins. A refusal ends the attempt, and nothing more
is let out. An answer that comes although nothing went to Maple in this way is not taken.

**A provider that a sealed item does not go to.** Privatemode's process serves many requests over connections of
its own, so nobody can ask there for one item. No sealed item goes there, that of a managed job neither. The book
does not know which orders are sealed, and can match one with an offer of Privatemode's. The worker runs nothing
under such a portion, reports nothing about the provider, and settles the portion with nothing delivered, as it
does today for one that its gateway cannot run. Nothing is charged, and the order goes on for the rest of its life.
If only Privatemode sells in that time, the job ends as `expired`. The public text names it.

## The end

14. **Early:** when every item has a kept answer and every portion is settled.
15. **At D** the worker asks the book to cancel the order if it still stands. A pass that begins after
    D does so before anything else that it asks the book, also when a settlement is still undecided.
    What the book matched before it closed the order, also between D and the cancellation, is brought
    to its end and settled as for an ordinary order with `"cancel"` today, up to H. Then the job is
    finished. If the book does not answer, the worker tries again later. A pass that D comes in and
    that breaks off asks for the cancellation before it lets the job go. The day after which an
    ordinary job is given up has no meaning here; H takes its place.
16. **At H everything stops**, also a pass that is under way and one that is finishing: no request to a
    provider, no settlement, no answer is sent from then on (rule 9). What was sent before is cut off
    when the custody clock says H. From 45 seconds after H any worker can take the job up anew and
    finish it from what is stored, as a managed one: missing answers, signatures, the finished record
    and the clean-up. That pass needs no portion, and asks neither the book nor the owner's API key.
17. **The look for jobs that are due does not depend on the Pool being on.** Today a tick of the Pool's
    worker ends when the book does not answer its first question, before it has looked through the
    stored jobs. A sealed job would wait until the Pool is back. So when the book does not answer, the
    tick looks through the stored jobs for sealed ones that are due, at the usual interval. That does
    not move the next question to the book (but for a read that cannot be given up, see `batch-api.md`),
    and a look that needs longer goes on until then. A gateway
    without the Pool's clients does nothing else. When the book answers, today's scan of the stored
    jobs finds the sealed ones together with the ordinary ones. While the scan cannot list them, the
    look for sealed ones comes beside it. The scan has the first choice of the free workers when it is
    due. When it has given one to a sealed job, the orders that the book lists have the first choice
    the next time, and the scan has the second in the same tick.
18. **Finishing** is that of a managed job, with these additions, in this order:
    - **The decision.** The record says that the job is ending, with the status that its summary will
      have and the code for every item without an answer. The status is `completed` when every item has
      a kept answer, `failed` after a refusal (rule 4), and otherwise `expired`. The code is the
      refusal's, or `batch_item_not_run`. Which kept answers the store has is read right before the
      decision, or, by a pass that finds it made, when that pass begins. The missing answers and the
      selection go by that one look. The first decision that the store takes stands. Every later
      worker goes on from it, also after H. From then on no portion is claimed and no item is run, and
      the caller sees `finalizing`.
    - **The missing answers.** Every item without a kept answer gets a signed error answer,
      under a run of the worker that finishes. So does an item whose kept answer the store no
      longer has. That is certain only when the store says that there is no such object; a
      read that fails is tried again. This begins as soon as the decision is written, also
      before H: a managed job with missing answers waits until 45 seconds after H, because
      another worker might still run them, and here none does. As for a managed job the input is
      opened for the `custom_id` that such an answer carries, and for nothing else.
    - **The selection.** The record names one answer for every item, with the totals, and
      says that this is final. The counts and the tokens are those of the named answers, each
      once. The cost is the sum of what the book had confirmed in the record. That comes before
      the first signature on a summary. Nothing changes it afterwards: every later worker signs
      that same selection, or finds the summary. An answer that is lost after the look makes the
      read fail, and is a case for "Money".
    - **The summary** carries that list. Then the finished record, the input's deletion, and the
      active record last. If a finished record for this manifest and this summary is there
      already, it is kept as it is, with the portions that are unresolved in it. What it lacks
      is taken only from the active record that has the same selection. A record in the state
      `registering` that a create put there late is cleaned up and never takes its place.

    A record that says that the job is ending is not a finished job: the ordinary paths that
    move, sweep, give up or claim a Pool job never take a sealed record, in any state. An order
    that may still stand is cancelled once the decision is written, before H only. That is an
    effort. The end does not wait for it, so it can go out when the active record is gone, and
    like everything else it does not go out once the worker's lease has ended on its own clock.
    An order that was not cancelled ends with its life. The decision stands either way.
19. A portion that the record names and that is not settled when the job ends stays in the active
    record, beside the final selection, as unresolved: with its closing numbers, or, if it was
    still open, with what is needed to count them. The finished record takes it over when it is
    written. If the key is lost between the summary and that write, the summary stands, and the
    active record stays until the bucket removes it. An error-level line names the portion with its
    numbers before the summary is written, so they are not lost with the key. A charge that the book
    made and the record never heard of leaves the ledger higher than the summary. Work for a
    portion that was not settled can stay unpaid until a person settles it, as step 3 says under
    "Money at the hard end".

A job whose key is lost ends as a managed one: a marker, and `410 sealing_key_lost` if there is no
summary. The search for such jobs already covers the Pool's jobs. It tries to cancel the order in the
owner's name, without the job's lease and also after H. A marker does not say that the order was
cancelled.

## Reading

20. A sealed Pool job is read by the reader of managed jobs and under its rules, with the Pool's
    names: the header says which kind the job is. The batch object in the answer to a create, to a
    repeated create and to a read before the end has the `pool` block and the order's life as its
    window. A read of a finished job is let in until 25 days after its `ended_at`, which is the time
    of its summary, or H if that is earlier. From then on the answer is `410 batch_expired` while the
    summary is there. The 28 days of a managed job do not change.
21. Before it streams, the reader checks that the summary's list covers every item once. It fetches
    exactly the answers that the list names, and ends the response if one is missing or is not of
    that item and run. Answers of other runs are never served.

## Money

The worst case at the caller's limit is held when the order is registered. Each settled portion is
charged once. The rest of the hold comes back when the order has ended, by itself or because it was
cancelled, and what was offered or claimed for it is settled or has lapsed. None of that changes.

A customer who was charged for an item without a delivered answer can ask for the money back, as the
first launch says under "Compensation". The owner says for which batch, and there are two claims:

- **Single items, in results that can be read.** The owner names each item's index. The book charges a
  portion as a whole, so the ledger does not say what one item cost, nor always in which portion it was.
  The amount is agreed with the customer, also when nobody knows the portion, and nobody opens anything
  stored for that.
- **The whole order**, when the customer could verify nothing in the time for reading: its key was lost, an
  answer of the final selection is gone for good, or the results were there to be read only when that time
  was over, whatever time the summary gives. The batch's id is enough. All that the order was charged is
  given back. One read that broke off does not show that an answer is gone.

Nothing is given back before the order is final in the book: it has ended, each of its portions is settled or
has lapsed, and the rest of the hold was released, which can be nothing. No charge can be added after that. What
the order was charged is then its hold less what was released, and all that is given back for it, in either way,
is together at most that. A claim that comes earlier waits.

A claim is made within a year of the create, and the public text says so before `accept`. The ledger keeps an
order's hold for 400 days, and what was released and given back without an end. Whoever takes a claim writes down
at once the owner, the batch, the items, the order and its hold. That record is kept until no claim for the batch
can come any more and the last one is settled. So a claim that came in time can still be settled when the hold's
row is gone, and nobody pays for an item twice.

The tool for this does not take a Pool job's id today. It does before `accept`, and gives nothing back for an order
that is not final. It makes one payment for a claim, under the next number of the order's payments, and only when
it was told how many there were before. The number belongs to the claim: it is written down with the claim before
the payment is made, and every repeat for that claim uses the same number. So two people never make the same one,
one claim is never paid twice, and all together stay within the charge. Which items a payment was for stands in the
claim's record.

## Who sees what

The same releases can open a sealed Pool job as a sealed managed one, and under the same rule: nobody
can read it without first publishing a release that does so. The provider that runs an item sees that
item, as it does for a managed job; here it is always one with a confidential grade.

The book never sees the requests. It sees more than for a managed job, because it has to size the order:
the grade, the price limit, the life, and for every request the length of its stored body in bytes and
its output cap. The public text says so before `accept`.

## The switch

`sealedPoolCreateMode` is a constant in the source, `off`, `test` or `accept`, and is never wider than the
switch for sealed creates. It decides about creates only. Reading, running and finishing do not ask it.

The switch for sealed creates is asked first, and a caller that it does not take is answered as today. For
a caller that it takes the sealed form is checked. Then, if the Pool's switch does not take the caller, the
answer is `400 sealed_pool_unavailable` with `param` `pool`, also for a repeated create. `test` means the same
workspace for both, found by the same check of the key.

- Before a release says `test`, every gateway, and every release that a rollback could return to, reads,
  runs and finishes such a job. An older release does not.
- **Before that can be taken away again**, or a rollback goes behind it: the creates are off everywhere, and
  those that were let in have ended; each create whose write was uncertain is accounted for, those of the
  test workspace included; every job has its summary or is found to be lost; and no result can be read any
  more. A job with a marker can still get a summary from work that was under way, so its time runs until
  25 days after H. Once all jobs have ended, 697 hours after the last possible create are enough for all.
- The answers `410 batch_expired` and `410 sealing_key_lost` need a release that knows the Pool's headers for
  as long as the summary or the marker is there. The releases that a rollback can return to keep them.
- To stop, the switch goes back. The jobs that exist finish and stay readable. As for managed jobs a
  repeated create is refused then, and a client that is not sure reads the batch by its id.

## What has to be shown

**In tests**

- After a stop at every step of a create, a registration, a portion and an end, and with two creates and
  two workers at once: a job with a receipt ends with a signed summary or a marker; the summary names one
  answer for every item; an item that the record has named is not run again; there is at most one order and
  one hold; no portion is settled twice; each item that was charged was named when its portion closed, and
  counts for one portion at most.
- Registration: too little credit, a certain refusal, an order that is still being placed, a route that is
  not there for a moment, no answer until R, an answer that was lost, an answer about another order, a
  rejection among them, an expiry in the book that is later than the manifest's bound, a refusal that comes
  after R, a decision sent before R that lands on either side of the one at R, an order that was filled or
  has ended before the record says that it is registered.
- The lease, the epoch's permission, the portion's claim and H each end while a request, a signature, a
  write and a settlement wait to go out. What needs the one that has ended does not go out after it. A
  settlement whose answer was lost goes out again without the claim.
- An item's deadline on either side of the provider's first response: which of the two gives an answer, and
  which leaves the item to a later portion.
- A match between D and a cancellation that took long.
- An item at Maple: the question comes before the process starts, and until Maple's answer begins before each
  connection and before each piece that is sent. After a refusal at any of them nothing more is let out, and it
  is not held against Maple. An attempt that has ended asks nothing any more.
- A portion at Privatemode: the worker sends the provider no item and the book no overload report. It settles
  the portion with nothing delivered, no tokens and no charge, and a later portion elsewhere fills the order.
- The end with the Pool switched off, with a book that does not answer, with a status check that is refused
  because the key was deleted, with a kept answer that a pass finds gone before and after its portion closed and
  before and after the selection, with a settlement that was confirmed and never noted, and after a stop
  between any two steps of finishing, across H too: the status and the codes are those of the first
  decision, and a summary that was on its way names what every later worker would sign. A refusal whose
  write stands starts the finishing at once, with the same pause at H. A read that fails is no evidence that an answer is gone.
- A second create that lands after the job was finished and cleaned up: the finished record keeps its
  unresolved portion, with the same numbers.
- An API key that is disabled between the registration and the first item: the order goes on.
- Before `test`: the control plane refuses to cancel an order for a key that does not own it, one of the same
  workspace included, and also when a marker is the reason.
- The sums at 2^53, and one above it, which is refused at the create. A hold one above it is tried again.
- The switches: sealed creates at `accept` with the Pool at `off` and at `test`; a finished job past its time
  and a job with a marker, read with the oldest release that a rollback could return to.
- Money given back for one item, then for the whole order: together what the order was charged. Of two payments
  made at the same time, one is refused. For an order that is not final yet, the tool refuses the payment, also
  when it sees only a hold. The claim stays open, with the date it was made and what was written down.
- Nothing changes for other jobs: the bytes that an ordinary Pool job and a sealed managed job store are
  the same as before, by literal examples.
- The clients read a job that the gateway's own code made, with several runs of one item, from the shared
  examples.

**In production, with the test workspace alone, before `accept`**

- An order that is filled, one that is filled in part, one that nobody fills, and one without enough credit.
- A gateway that is stopped in the middle of an order; the same create sent twice; a finished read from a
  gateway without the key; and a release with an order open: gateways of the release before it, at `off`, work on an
  order that one at `test` took. A rollback asks nothing else of them.
- For each order: the hold, the charges and the release, against the order's row in the book, and the
  charges against the signed summary: equal when the record had noted every charge before the selection.
  Whatever the ledger has more belongs to portions that are unresolved in the record.

The orders that are filled need a confidential provider that sells in the book at that time, and not the one that
sealed items do not go to. Without one they cannot be shown, and the switch stays where it is.

## What changes in the other texts

- `sealed-batches-first-launch.md`, "What is deferred": the row about sealed Pool jobs points here.
- `sealed-batches-step-3.md`, "What the enclave does with a sealed create": in this version a Pool job's
  manifest, input and record are written in that order, and its order is registered by the job's worker.
- `batch-api.md`, "Limits": a create may have 10 MiB, which is what the gateway takes, and not 32.
