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

Nothing here is built yet. The formats and the clients' checks for Pool jobs
exist.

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
- **At most three days.** The store deletes an object 30 days after its write,
  and a job's first answer can be almost as old as the job. Such an order ends at
  the latest at H, four days and one hour after its create. Its answers can be
  served for 25 days after that, with the 23 hours to spare that a managed job has.
  A longer life needs a shorter time for reading or another rule of the store, and
  has to be worked out again.
- The longer rotation margin of step 3 ("Epochs", 72 hours) is needed for orders
  of about 28 days. The check at the create, that H is at least seven days before
  the epoch's `open_not_after`, stays and is made with this H.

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

From that write on no clean-up removes the job before its signed summary is stored,
and every job ends, on the same conditions as a managed one: the store keeps what it
was given, and a worker gets to the job in time. So the receipt means what it means
for a managed job.

Today's Pool create does it the other way round. It registers the order in the book
before it answers, and a job whose registration was left behind is swept: the sweep
tries to cancel its order, and deletes its record and input. A receipt for such a job
would be a signed promise that the sweep breaks. For a sealed job **registering the
order is the first step of its work instead**, and can be repeated:

1. The record is written with the state `registering`. The gateway that wrote it
   starts the work at once and does not wait for it with its answer to the caller.
   Any worker that finds the job in that state goes on with it. The sweep of
   ordinary Pool jobs never takes a sealed one.
2. Only the worker that holds the job's lease registers, and only after it has looked
   for the job's summary, as the managed worker does before it starts. It sends what
   the stored manifest and input say, so the same every time, and runs the items from
   those same requests and bounds.
3. The book answers a registration that it has seen with the order as it is now. So
   there is at most one order and one hold, however often and from wherever it is
   registered.
4. What the answer means:

   | The book says | The worker does |
   | --- | --- |
   | The order is new, filled, in part or in full, cancelled or expired | Writes the record as registered, with D, the hold and the workspace, and goes on with the job. An order that has ended by then is one whose deadline has come |
   | The order is rejected, which is too little credit, or the call is refused for certain, as today's create judges it, and not with a `429` or a `503` | Decides to end the job as `failed`, with the refusal's code for every item (rule 18) |
   | Anything else: the order is still being placed, too many requests at a time (`429`), a Pool that is unavailable for the moment (`503`), an answer that cannot be used, or none | Lets the job go and tries again after the usual delay |

5. From R on no registration is sent, and no record is written as registered. A job that
   is still `registering` then is ended as `expired`, with `batch_item_not_run` for
   every item. The store decides between this write and one as registered that was sent
   before R: the first one stands, and a worker that does not know which it was reads the
   record before it does anything else.

**What is different for the caller.** Too little credit is no longer an answer to
the create. The create is `202`, and moments later the job has ended as `failed`: every
item says `pool_insufficient_balance`, signed, and nothing was charged. The bytes are
used up with that, as those of every job that has ended, so after adding credit the
requests are sealed again. The text of the error says so. The order's life counts from
the moment at which the book has it.

**What can be left behind.** A registration can still be on its way when rule 5 ends
the job, and reach the book afterwards. No worker claims a portion of an order whose job
is ending, so nothing is charged, and the hold comes back as "Money" says.

## Running

6. Portions are claimed only for a job whose record says that it is registered. A
   worker that is offered one for a job that is still `registering` registers first.
7. A portion is worked off in today's order: claim it, run its items, store each
   answer, name the answers in the record, write the portion's numbers to the record,
   settle, note the settlement in the record. So nothing is charged whose answer the
   record does not name.
8. An item that the record has named once is never run again, whatever became of its
   answer since. An item can be run a second time when a worker stopped after a provider
   had answered and before the record named the item. Nothing is charged for the first run.
9. **One check, at every step.** At the last moment before each write to the store,
   each call to the book, each request to a provider and each signature, after every
   wait, the job's one operation is asked whether this worker still holds the job's
   lease, may use the epoch, sees no marker and is before H. That is the check of the
   managed worker; the lease of the Pool's worker is not joined to it today and has to
   be. What was sent before one of these ended can still arrive after it. Then the store's
   generation and the book decide whether it counts.
10. **An item also needs its portion.** It is started, sent and sent again only while the
    worker holds the claim on the portion, and is started only while the longest time that
    an item takes, nine minutes today, is left before H. As today, its result counts if it
    was ready while the claim was held, and is dropped if not.
11. **A settlement needs no claim.** Its numbers are in the record before it is sent and
    never change after that. Whoever holds the job sends them again until the book has
    answered. The book decides whether it still pays for the portion, books it once, and
    refuses other numbers.
12. An item is marked as sealed for the whole of its way, so that the refusals and the
    content-free log lines of sealed items hold for it. Its local authorization is made
    only for the item's own key, a batch route and the one confidential provider of its
    portion, and carries the mark. Its settlement and its refund, which are local too,
    ask for the same mark and the same portion. Today all three refuse a marked item that
    has a portion, or an authorization without the mark; they change together. Nothing is
    billed by the item. Only the worker settles the portion.
13. An answer is stored under a name with its run, and the run is signed, as step 3 says.
    The state that is stored with it is bound to the item and the run, and holds the
    portion's id and the item's tokens after they were held to its bounds. What a portion
    is settled for is computed from the stored answers that the record names, and from
    nothing else. An answer that is gone counts for nothing there.

**The buyer's key.** Each item of a managed job is authorized with the owner's key, so
disabling the key stops a job that is running. An order is not stopped that way, as no
Pool order is today: once it is registered, its portions are run and charged. The public
text says so.

## The end

14. **Early:** when every item has a kept answer and every portion is settled.
15. **At D** the order is cancelled if it still stands. What is claimed or on offer is
    brought to its end and settled, as for an ordinary order with `"cancel"` today. Then the
    job is finished. If the book does not answer, the worker tries again later. The day after
    which an ordinary job is given up has no meaning here; H takes its place.
16. **At H everything stops**, also a pass that is under way: no request to a provider, no
    settlement, no answer. From 45 seconds after H the first worker that reaches the job
    finishes it from what is stored, as a managed one. It asks neither the book nor the
    owner's API key.
17. **The look for jobs that are due does not depend on the Pool being on.** Today a tick of
    the Pool's worker ends when the book does not answer its first question, before it has
    looked through the stored jobs. A sealed job would wait until the Pool is back. For
    sealed jobs the look comes first, and it runs at its interval in any case.
18. **Finishing** is that of a managed job, with these additions, in this order:
    - **The decision.** The record says that the job is ending, with the status that its
      summary will have and the code for every item without an answer. The status is
      `completed` when every item has a kept answer, `failed` after a refusal (rule 4), and
      otherwise `expired`. The code is the refusal's, or `batch_item_not_run`. The first such
      write that the store takes stands. Every later worker goes on from it, also after H. From
      then on no portion is claimed and no item is run, and the caller sees `finalizing`.
    - **The missing answers.** Every item without a kept answer gets a signed error answer,
      under a run of the worker that finishes. So does an item whose kept answer the store no
      longer has. That is certain only when the store says that there is no such object; a
      read that fails is tried again. As for a managed job the input is opened for the
      `custom_id` that such an answer carries, and for nothing else.
    - **The selection.** The record names one answer for every item, with the totals, and
      says that this is final. That comes before the first signature on a summary. Nothing
      changes it afterwards: every later worker signs that same selection, or finds the summary.
      An answer that is lost after this makes the read fail, and is a case for "Compensation".
    - **The summary** carries that list. Its cost is the sum of the settlements that the book
      has confirmed. Then the finished record, the input's deletion, and the active record last.

    A record that says that the job is ending is not a finished job: the ordinary paths that
    move, sweep, give up or claim a Pool job never take a sealed record, in any state. An order
    that may still stand is cancelled once the decision is written, before H only. The end does
    not wait for it.
19. A portion that the record names and that is not settled when the job ends stays in the
    finished record as unresolved, with its numbers if it has them, and is named in the job's
    error-level line. If its settlement was booked and the answer never came, the ledger shows
    more than the summary. If it was not, the provider's work stays unpaid until a person
    settles it. Both are as step 3 says under "Money at the hard end".

A job whose key is lost ends as a managed one: a marker, and `410 sealing_key_lost` if there is no
summary. The search for such jobs already covers the Pool's jobs and tries to cancel the order. A
marker does not say that the order was cancelled.

## Reading

20. A sealed Pool job is read by the reader of managed jobs and under its rules, with the Pool's
    names: the header says which kind the job is. The batch object in the answer to a create, to a
    repeated create and to a read before the end has the `pool` block and the order's life as its
    window. A finished job is served for 25 days from its `ended_at`, which is never later than H,
    and answers `410 batch_expired` after that while its summary is there. The 28 days of a managed
    job do not change.
21. Before it streams, the reader checks that the summary's list covers every item once. It fetches
    exactly the answers that the list names, and ends the response if one is missing or is not of
    that item and run. Answers of other runs are never served.

## Money

The worst case at the caller's limit is held when the order is registered. Each settled portion is
charged once. The rest of the hold comes back when the order has ended, by itself or because it was
cancelled, and what was offered or claimed for it is settled or has lapsed. None of that changes.

A customer who was charged for an item without a delivered answer can ask for the money back, as the
first launch says under "Compensation". Two things differ. The book charges a portion as a whole, so
the ledger does not say what one item cost, nor always in which portion it was: the amount is agreed with
the customer, and nobody opens anything stored for that. And the limit for all that is given back for an
order together is what the order was charged. The tool for it does not take a Pool job's id today. It
does before `accept`, and notes what was given back for which item, so that it is given back once.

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

- Everything that reads, runs and finishes such a job is live on every gateway before a release says
  `test`. An older release does not run, finish or serve such a job.
- From the first job on, one of the test workspace included, no rollback goes behind that release while a
  sealed Pool job is without its summary or its marker, or can still be read. That is over at the latest 29
  days and one hour after the last sealed Pool create, if every job has ended by then.
- To stop, the switch goes back. The jobs that exist finish and stay readable. As for managed jobs a
  repeated create is refused then, and a client that is not sure reads the batch by its id.

## What has to be shown

**In tests**

- After a stop at every step of a create, a registration, a portion and an end, and with two creates and
  two workers at once: a job with a receipt ends with a signed summary or a marker; the summary names one
  answer for every item; an item that the record has named is not run again; there is at most one order and
  one hold; no portion is settled twice or for an answer that the record does not name.
- Registration: too little credit, a certain refusal, an order that is still being placed, no answer until
  R, an answer that was lost, one that comes after R, an order that was filled or has ended before the
  record says that it is registered.
- The lease, the epoch's permission, the portion's claim and H each end while a request, a signature, a
  write and a settlement wait to go out. What needs the one that has ended does not go out after it. A
  settlement whose answer was lost goes out again without the claim.
- The end with the Pool switched off, with a book that does not answer, with an API key that has been
  deleted since, with a kept answer that is gone before and after the selection, and after a stop between
  any two steps of finishing: the status and the codes are those of the first decision, and a summary that
  was on its way names what every later worker would sign.
- An API key that is disabled between the registration and the first item: the order goes on.
- The control plane refuses to cancel an order for a key that does not own it.
- The numbers at 2^53 and one above it.
- Nothing changes for other jobs: the bytes that an ordinary Pool job and a sealed managed job store are
  the same as before, by literal examples.
- The clients read a job that the gateway's own code made, with several runs of one item, from the shared
  examples.

**In production, with the test workspace alone, before `accept`**

- An order that is filled, one that is filled in part, one that nobody fills, and one without enough credit.
- A gateway that is stopped in the middle of an order; the same create sent twice; a finished read from a
  gateway without the key; a release and a rollback with an order open.
- For each order: the hold, the charges and the release, against the order's row in the book, and the
  charges against the signed summary.

These need a confidential provider that sells in the book at that time. Without one nothing can be shown,
and the switch stays where it is.

## What changes in the other texts

- `sealed-batches-first-launch.md`, "What is deferred": the row about sealed Pool jobs points here.
- `sealed-batches-step-3.md`, "What the enclave does with a sealed create": a Pool job's order is
  registered by the job's worker and not by the create.
- `batch-api.md`, "Limits": a create may have 10 MiB, which is what the gateway takes, and not 32.
