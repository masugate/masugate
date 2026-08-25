# Time-Aware Policies in MasuGate

**Reading time:** about 10 minutes. **Audience:** policy authors, product teams,
provider implementers, and reviewers. **Status:** MasuGate `0.1.1` research
preview.

An agent asks to send a $50 vendor transfer at 4:55 p.m. Because transfers above
$40 require review, MasuGate sends it to a person. The reviewer approves it at
5:05 p.m.

Should the payment go through?

There is no honest answer until the policy says which moment matters. Did the
request reach the service before 5:00? Did it enter the protected decision path
before 5:00? Was it approved before 5:00? Or must the payment itself finish
before 5:00?

MasuGate makes those choices part of the governed policy. Time comes from a
provider-owned clock or history—not from a timestamp chosen by the agent. Here,
a **provider** is a trusted integration that owns a governed fact, resource, or
effect boundary. Delayed work can be checked again or backed by a reservation.
This guide develops that one transfer into a progressively richer policy.

## One action can have several meaningful times

Our example might follow this timeline:

```text
16:54:58  request reaches the service
16:55:01  MasuGate protects the shared state and admits the operation
16:55:02  policy requests human review
17:05:00  reviewer approves; MasuGate evaluates the operation again
17:05:01  possible effect—but only if the new evaluation allows it
```

These times are not interchangeable. In the reference transfer path, the
governing request-time anchor is created after MasuGate has protected the shared
state needed for the decision. A request that reaches the service just before
closing can therefore be admitted just after closing if it waits for that
protection.

Before writing a time rule, answer four plain questions:

1. **Whose clock counts?** A caller timestamp is a claim, not authority over a
   consequential effect. A provider or server owns the governing clock.
2. **Which moment counts?** Network receipt, protected admission, authorization
   evaluation, commit, and remote completion can produce different answers.
3. **Which events count?** A limit can count attempts, admitted work,
   reservations, committed effects, or settled external outcomes.
4. **What happens while work waits?** Current state can be checked again,
   protected with a scoped hold, or partly preserved with a reservation.

“Trusted” means provider- or server-owned under the declared contract. It does
not mean that every clock is cryptographically attested or synchronized with
every external system.

## Three building blocks

MasuGate represents time with three ideas.

### 1. Trusted clock facts

A provider can certify a simple fact such as “the operating window was open at
protected admission” or “the operating window is open at this authorization
evaluation.” MasuGate calls these **certified inputs** and retains their source,
version, observation time, freshness, and evaluation phase.

Two shipped facts have deliberately different meanings:

- `certified.request_time_window_open` records whether protected admission was
  in-window. It is admission-stable: later review does not rewrite history.
- `certified.live_resolution_window_open` is refreshed for a protected
  authorization evaluation. It can change while an operation is pending.

### 2. Governed history

A policy may need more than the current clock. It may ask how much a team has
spent during the provider's rolling 24-hour window:

```pvl
ledger.sum_sent_by_team(principal.team, 24h)
```

`24h` is a typed `Duration`, not a string. MasuGate supports integer duration
literals ending in `s`, `m`, `h`, or `d`, such as `10s`, `15m`, `24h`, and
`7d`.

The ledger expression is a **governance view**: a bounded, typed read of
provider-owned state. Its **logical scope** names the shared state that must be
coordinated. That scope is why transfers to different vendors can still
conflict when they consume the same team budget.

### 3. Safe waiting

Human review creates a gap between the first decision and the effect. MasuGate
does not turn `pending` into permission. At resolution, the runtime can:

- **revalidate** current policy state;
- **hold** all required scopes; or
- **reserve** a narrow amount of scarce capacity while allowing unrelated work
  to continue.

The rest of the guide shows why each choice means something different.

## The policy language in thirty seconds

The examples use a `transfer` action with `args.receiver_id` and
`args.amount_cents`. A PVL policy reads from top to bottom:

- `deny` names a condition that blocks the action;
- `escalate` sends the operation into durable review; and
- `allow otherwise` closes the policy when no earlier rule matched.

Amounts are stored in cents, so `5000` means $50, `4000` means $40, and
`100000` means $1,000.

## Stage 1: was the operation admitted during business hours?

Start with one question: was the protected admission time inside the provider's
configured window?

```pvl
policy transfer_admission_window on transfer {
  deny admitted_outside_window when
    certified.request_time_window_open == false;
  allow otherwise;
}
```

The provider supplies the IANA timezone and half-open daily interval, such as
09:00–17:00 in `America/New_York`: the start is included and the end is not, so
09:00 qualifies but 17:00 does not. The agent cannot submit an authoritative
`now` value or choose the timezone.

This policy makes a historical claim. If the operation was admitted at 4:55,
that fact remains true at 5:05. It does not answer whether authorization should
still proceed at 5:05.

## Stage 2: is authorization still allowed now?

Add a live check and ask a person to review transfers above $40:

```pvl
policy transfer_live_window on transfer {
  deny admitted_outside_window when
    certified.request_time_window_open == false;
  deny authorization_window_closed when
    certified.live_resolution_window_open == false;
  escalate high_value_review when args.amount_cents > 4000;
  allow otherwise;
}
```

Now the $50 transfer admitted at 4:55 becomes `pending`. When the reviewer
approves at 5:05, resolution re-enters MasuGate and refreshes the live fact. The
admission fact is still true, but the authorization window is closed, so the
operation is denied without a transfer.

This is the simplest useful lesson: one operation can carry several certified
times, and each answers a different business question.

The live fact proves what was true at its recorded evaluation point. By itself,
it does not prove that a later database commit or remote service completed
before closing.

## Stage 3: what has the team spent in the last 24 hours?

Business hours are only one kind of time rule. Add the payer's current balance
and a $1,000 team limit over committed transfers in the provider's rolling
24-hour window:

```pvl
policy transfer_rolling_budget on transfer {
  deny insufficient_funds when
    accounts.balance(principal.id) < args.amount_cents;
  deny daily_team_budget when
    ledger.sum_sent_by_team(principal.team, 24h)
      + args.amount_cents > 100000;
  allow otherwise;
}
```

The reference PostgreSQL provider anchors the rolling view and transfer record
to the same protected operation time and team-budget scope.

Suppose the team has spent $990 and two agents concurrently request $10
transfers. Each request fits when viewed alone. Together they do not. Because
both operations read and update the same team scope, one can commit at the
limit; the other must see the updated budget and deny. They cannot both spend
the same last $10.

This view counts committed provider effects. A rule that counts every attempt,
including denials, needs a separate trusted ingress transition that records
attempts before policy evaluation.

## Stage 4: what if human review takes time?

The full revalidation policy combines admission time, live authorization time,
current balance, rolling spend, and review:

```pvl
policy transfer_revalidate_after_review on transfer {
  deny admitted_outside_window when
    certified.request_time_window_open == false;
  deny authorization_window_closed when
    certified.live_resolution_window_open == false;
  deny insufficient_funds when
    accounts.balance(principal.id) < args.amount_cents;
  deny daily_team_budget when
    ledger.sum_sent_by_team(principal.team, 24h)
      + args.amount_cents > 100000;
  escalate high_value_review when args.amount_cents > 4000;
  allow otherwise;
}
```

On approval, MasuGate reacquires the required scopes, refreshes volatile facts,
and reads current provider state. The operation may commit, or it may deny
because the window closed, the balance changed, or another transfer consumed
the remaining budget. Approval means “continue if the governed conditions are
still true,” not “reuse the old allow.”

Generic transfer revalidation does not impose an automatic approval timeout. A
deployment that needs one must define it in the provider lifecycle.

## Stage 5: what if review must preserve capacity?

Revalidation leaves capacity available to other work. Sometimes a reviewer
expects the displayed capacity to remain available—similar to holding a seat
while checkout is in progress. The reference transfer path has a narrow
reservation policy for that case:

```pvl
policy transfer_reserved_budget on transfer {
  deny daily_team_budget when
    args.amount_cents >
      ledger.available_team_budget(principal.team, 24h);
  escalate high_value_review when args.amount_cents > 4000;
  allow otherwise;
}
```

Admission atomically reserves capacity before returning `pending`, so other
operations see less available capacity. Approved resolution validates and
consumes the live entitlement before applying the database transfer in the same
locked transaction. Rejection releases it; provider expiry processing releases
stale capacity; and late resolution fails closed.

A reservation preserves capacity, not blanket permission. The current transfer
proof is bound to the exact `24h` literal, its reservation-proof identity, and
the provider configuration digest; the entitlement has a fixed one-hour
lifetime. A different duration cannot borrow that proof. A volatile live-window
fact must be refreshed at resolution. A scoped hold may additionally preserve
declared mutable state, while skipping refresh would require an explicitly
provider-defined richer proof.

The current escrow counter is seeded from the rolling sum but does not
automatically shrink as old transfers age out. A long-running deployment needs
a sound reset or rebase before claiming continuously sliding reservation
semantics.

## Stage 6: add richer time concepts

Some time rules ask what the clock says now. Others ask what happened before
the current operation: Was this exact transfer approved recently? How many
attempts came from this team? How much money actually committed?

MasuGate treats that second kind of question as **event history represented by
governed provider state**. A policy reads a small, bounded, typed, scoped, and
versioned answer instead of receiving unrestricted access to an event log. The
shipped rolling-ledger view already follows this shape for committed transfers.
The repository now includes an experimental, opt-in PostgreSQL event-history
provider for authenticated `transfer` lifecycle events. It records protected
admission, authorization, approval/reservation, local-effect, and terminal
boundaries and exposes three fixed views:

```text
history.transfer_attempt_count(team: String, window: Duration) -> Int
history.recent_bound_approval(principal_id: String, request_digest: String,
                              window: Duration) -> Bool
history.distinct_transfer_receivers(team: String, window: Duration) -> Int
```

Here an “attempt” means new work admitted into protected evaluation after the
durable replay check—not a raw network request. The current attempt is visible
inside its locked transaction; a normal denial preserves it, a failed
transaction rolls it back, and an exact idempotency replay adds nothing.

The following advanced policy uses the same transfer story, but its `vendor`,
`sent_count_to`, and `approval` views are illustrative extensions—not bundled
reference functionality:

```pvl
policy transfer_temporal_controls on transfer {
  deny stale_vendor_assessment when
    vendor.assessment_fresh(args.receiver_id, 5m) == false;
  deny recent_duplicate when
    ledger.sent_count_to(
      principal.team,
      args.receiver_id,
      10m
    ) > 0;
  deny missing_bound_approval when
    args.amount_cents >= 50000 and
    approval.valid_for_request(
      principal.id,
      request.digest,
      30m
    ) == false;
  deny daily_team_budget when
    ledger.sum_sent_by_team(principal.team, 24h)
      + args.amount_cents > 100000;
  allow otherwise;
}
```

This layer requires a fresh vendor assessment, no recent committed duplicate,
an unexpired request-bound approval for transfers of at least $500, and enough
rolling budget.

The implemented fixed views demonstrate recent-event counts, distinct vendors,
and request-bound recent approval. The same provider pattern can support
rolling sums, an immediately preceding event, or a condition such as “the
vendor was reviewed after its record last changed.” Those additional views are
not implemented. They remain ordinary scalar policy inputs whose provider owns
the event semantics and bounded history processing.

The provider must define the missing contracts, including:

- `vendor.assessment_fresh(String, Duration) -> Bool`;
- `ledger.sent_count_to(String, String, Duration) -> Int`; and
- `approval.valid_for_request(String, String, Duration) -> Bool`.

It must also declare scopes and effect writes for the assessment, duplicate
control, budget, and consumed approval. State that must change atomically needs
one sound coordination domain. MasuGate does not manufacture a distributed
transaction across unrelated services.

For event history, the contract must additionally say which lifecycle events
count, whether the current operation is included, how equal timestamps are
ordered, how retries are deduplicated, which provider-certified principal,
session, workflow, tenant, or resource identifier partitions the history, and
how long events are retained. Caller trace metadata is not authority. Duration
arguments must be positive and capped by the provider's configured maximum and
retention. A rule that counts attempts, including denied requests, needs a
durable idempotent ingress event that survives denial. A rule about committed
effects can instead update history with the effect transaction; a rule about
remote outcomes needs authoritative connector evidence. Every relevant event
update must advance every affected logical scope version read by those views.

The event-history provider is experimental, disabled by default, and outside
the `0.1.1` release claim. It is not a generic temporal-query language and does
not automatically ingest raw network requests or responses. On first
activation it persists a database-certified completeness baseline and fails
closed until the whole requested window lies after that baseline. It also
fails closed when a scope exceeds its configured lifetime replay cardinality.
See the [bounded event-history guide](event-history-provider.md) for the exact
surface and remaining limitations.

## For implementers: what makes a time rule sound?

The friendly examples depend on precise provider contracts.

### Name the authoritative event

Document whether the fact is anchored to protected admission, authorization
evaluation, provider serialization, connector handoff, or observed completion.
An evaluation-time check is not automatically a physical deadline. A commit or
remote-completion deadline requires a provider or connector that can bind and
authoritatively observe that event.

### Make time-dependent state governable

A duration argument does not automatically create a safe window. The provider
must define the counted event, inclusion boundary, clock, retention period,
scope resolver, and version changes. If the governed effect changes the fact,
its write footprint must overlap the policy's read scope.

A sliding-window value can also change because time advances, even when no new
event is appended. The provider must therefore retain the evaluation anchor and
a provider-assigned event cutoff. It must either replay from that snapshot-bound
pair while validating the time-dependent result at the provider layer, or
create explicit watermark or expiry transitions that advance the scope version.
A query against ambient `now` with an otherwise unchanged version is not
sufficient evidence by itself.

### Preserve the basis of the decision

A terminal receipt or PSS history should retain the protected admission and
evaluation anchors, certified-input provenance and freshness, duration
arguments, values and versions read, policy version, decision, effect, and the
causal links among reservation, resolution, and settlement.

Policy-State Serializability (PSS) asks whether terminal decisions and visible
coordination transitions—such as reservation creation and settlement—fit a
real-time-respecting serial explanation over the declared policy state. The
generic checker does not interpret `evaluation_time` or prove a wall-clock
deadline. Provider-aware decision validation must replay the meaning of the
recorded time predicates.

## What is available today?

| Stage | Implementation status |
| --- | --- |
| 1, 2 | Shipped clock contracts; asynchronous transfer adapter and composition required |
| 3 | Shipped PostgreSQL views; tested transfer policy shape |
| 4 | Shipped clock and ledger contracts; adapter and composition required |
| 5 | Shipped transfer reservation path; tested policy shape |
| 6 | Experimental opt-in provider for three fixed transfer-history views; the policy shown uses additional illustrative contracts |

Stages 1–5 use current syntax and type-check against current contract shapes.
The three fixed Stage 6 `history.*` contracts are implemented, while the full
policy shown type-checks only when its additional illustrative contracts are
supplied. The shipped
certified-context provider currently uses a synchronous connection path, while
the reference transfer ledger uses asynchronous PostgreSQL, so the combined
clocked transfer policies are not a turnkey reference deployment.

MasuGate also ships a separate `spend.purchase` lifecycle with a default
600-second deadline for durably recording initial human approval. That deadline
is not the transfer reservation's one-hour lifetime, and neither requires a
remote purchase to finish within the interval.

## Design checklist

Before deploying a time-aware policy, check that:

- the caller cannot choose the governing clock, timezone, principal, or
  operation identity;
- every temporal view is bounded, typed, scoped, versioned, and anchored;
- the policy names whether it counts attempts, admissions, reservations,
  committed effects, or settlements;
- pending work explicitly chooses revalidation, hold, or reservation;
- where expiry is defined, late resolution fails closed and stale held capacity
  is released;
- physical deadlines are enforced where the relevant event can be observed;
- relevant state mutations pass through the mediated boundary; and
- retained evidence supports provider-aware replay.

## Implementation map

- Experimental event-history provider guide:
  [`docs/event-history-provider.md`](event-history-provider.md)
- Event-history implementation plan and remaining gates:
  [`docs/event-history-provider-plan.md`](event-history-provider-plan.md)
- Duration syntax and parsing:
  [`src/masugate/language/parser.py`](../src/masugate/language/parser.py)
- Certified admission-time and resolution-time windows:
  [`src/masugate/providers/certified_context.py`](../src/masugate/providers/certified_context.py)
- Rolling spend and available-budget views:
  [`src/masugate/resources/postgres.py`](../src/masugate/resources/postgres.py)
- Existing rolling-window policy tests:
  [`tests/test_masugated.py`](../tests/test_masugated.py)
- Separate `spend.purchase` approval-deadline lifecycle:
  [`src/masugate/providers/spend.py`](../src/masugate/providers/spend.py)
- PSS time and semantic-evidence boundary:
  [`src/masugate/pss/README.md`](../src/masugate/pss/README.md)

Time-aware governance in MasuGate is not an ambient clock check. It is an
explicit story connecting authoritative time, shared state, delayed authority,
and the governed effect—from protected admission through the terminal outcome.

Version: `0.1.1` (research preview). Next:
[Event-history provider implementation plan](event-history-provider-plan.md).
