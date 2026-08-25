# Event-history provider implementation plan

**Status:** experimental MVP implemented behind explicit opt-in; not enabled by
default or bundled in the `0.1.1` research-preview claim boundary. **Release
commitment:** none. This document records the implemented substrate, remaining
hardening work, and acceptance gates; it does not extend a published MasuGate
claim.

Related material: [time-aware policies](time-aware-policies.md),
[extending MasuGate](extending-masugate.md), and the
[architecture](architecture.md). The security assumptions and adversarial
controls are recorded separately in the
[event-history threat model](event-history-threat-model.md).

## Outcome

Build a provider-owned event-history subsystem that lets policies ask bounded
questions about authenticated lifecycle history while preserving MasuGate's
coordination, evidence, and replay boundaries.

The first release should support a small library of named, typed views, such
as:

- recent matching approval;
- attempt count within a window;
- distinct receiver count within a window;
- committed-value sum within a window.

Policies receive scalar values through ordinary governance-view contracts.
They do not receive unrestricted log access, arbitrary SQL, an ambient clock,
or an implicit general temporal language.

## Current implementation snapshot

The repository now contains the immutable event model and contracts, fixed
bounded query specifications, same-session PostgreSQL store, lifecycle-recorder
surface and coordinator hooks, three opt-in `transfer` views, provider-aware
complete-prefix replay, protected-execution projection primitives, and PSS
projection/lifecycle-validation building blocks. See the
[experimental provider guide](event-history-provider.md) for the exact callable
surface and activation boundary.

This is not yet the definition of done below. In particular, the PostgreSQL
integration tests require an external database and may be skipped locally;
V1 fails closed after the configured lifetime prefix cardinality; durable
connector projection, predicate-sufficient compaction, a resource-owned PSS
exporter, multi-tenant hardening, and release/claim review remain open.

## Tracking and TODO convention

This file is the durable design plan and completion checklist. Active work,
ownership, sequencing, and review discussion belong in focused
[GitHub issues](https://github.com/masugate/masugate/issues), following
[`CONTRIBUTING.md`](../CONTRIBUTING.md). The repository now provides a
structured enhancement/design issue template. A focused public tracking issue
should be opened before this work is proposed for release support.

Checkboxes below indicate implementation state, not release promises.

## Reusable foundation and missing surface

The existing [`GovernanceViewContract`](../src/masugate/contracts.py) already
defines typed arguments and results, a boundedness declaration, a logical-scope
resolver, a `(value, version)` observation, provider identity, and a declared
latency budget. The provider implementation and conformance tests—not the
boolean declaration alone—must enforce actual duration, cardinality, work, and
latency bounds. [`ProviderModule`](../src/masugate/provider_assembly.py) binds
views to one versioned provider and one coordination domain. Policy dependency
scopes are protected before evaluation, and the current PostgreSQL ledger
demonstrates a rolling committed-effect view whose writes advance the shared
team-budget scope.

That is enough for reading provider-owned history. It is not enough to capture
every lifecycle event. A reusable implementation also needs a provider-owned
lifecycle recorder whose write scopes are known before coordination begins.
In particular, an attempt that must remain visible after denial cannot be
modeled as a write performed by the denial itself; it needs its own causal
history transition inside the protected transaction that durably records the
normal denial.

## Required invariants

1. **Authoritative event meaning.** Every event kind names its producer, source
   version, timestamp meaning, valid lifecycle phase, and typed fields.
2. **Complete, explicit observation.** The provider states whether a view
   counts transport attempts, protected admissions, decisions, reservations,
   committed effects, connector handoffs, or observed settlements.
3. **Deterministic ordering.** A provider-assigned per-scope sequence orders
   equal timestamps and concurrent events. Caller trace metadata is never
   ordering or partition authority.
4. **Idempotent recording.** A retry of the same lifecycle transition does not
   add another event. A reused deduplication key with different content fails
   closed.
5. **Scoped consistency.** Every event update advances every affected logical
   scope version. A policy read and the lifecycle writes that can change its
   answer coordinate over those scopes.
6. **Bounded evaluation.** Every policy-callable query has positive, configured
   duration and result bounds, a maximum latency, indexed or materialized
   execution, and retention sufficient for its largest admitted window.
7. **Honest external outcomes.** Remote success, failure, and unknown remain
   distinct and come from protected connector evidence rather than an HTTP
   return being reinterpreted as completion.
8. **Replayable temporal basis.** Evidence retains the provider identity,
   query specification, evaluation anchor, provider-assigned event cutoff,
   arguments, value, scope version, and access to the complete scoped event
   prefix through the declared replay horizon. A digest of matching events
   alone cannot prove an absence, count, or ordered-history result. A later
   compacted representation must be proven sufficient for each supported view
   before it can extend that horizon.
9. **Continuous completeness.** The provider persists a database-certified
   activation baseline, fails closed while a requested window predates it, and
   prevents governed result writers from committing while the recorder is
   omitted after activation. Deployment-wide mediation remains a premise for
   paths outside that database guard.

## Proposed architecture

### 1. Event contracts and model

Add `src/masugate/providers/event_history/` with separate model, contract,
view, and provider modules. Keep PostgreSQL storage under
`src/masugate/resources/`, following the existing provider/resource split.

Atomic V1 recording must be a capability of the exact governed PostgreSQL
resource and `ResourceSession` already used by the coordinator and local
effect. A separate provider module may own the event contracts, but it must bind
to the same `CoordinationDomain` object and call the event store through the
passed session. A separately pooled connection or nested independent
transaction cannot support same-transaction attempt, denial, or effect claims
and is forbidden for those paths.

A `GovernanceEvent` should carry at least:

- provider event ID and schema version;
- event kind and lifecycle slot;
- operation, attempt, idempotency, and logical-request identities;
- certified principal, action, and provider-owned partition identifiers;
- provider `recorded_at` and, when relevant, authoritative external
  `observed_at`;
- deterministic per-scope sequence;
- explicit outcome such as `confirmed`, `failed`, or `unknown`;
- allowlisted typed facts and a canonical payload digest; and
- producer/source identity and version.

An `EventKindContract` allowlists producers, fields, types, timestamp meaning,
scope derivation, retention, and maximum window. A `HistoryViewSpec` maps fixed
bounded operations—initially existence, count, distinct count, and sum—to
ordinary `GovernanceViewContract` instances. V1 should prefer named views over
policy-supplied event kinds or field paths. Ordered prerequisites remain a
later monitor extension with separate semantics and tests.

### 2. Lifecycle recording

Add a `GovernanceLifecycleRecorder` or equivalent provider contract. Each hook
must declare its complete write scopes before execution so the coordinator can
include them in its protected scope set and pending-operation holds.

Required lifecycle points are:

- protected attempt/admission, after coordination scopes are acquired, the
  provider certifies admission time, and replay lookup confirms this is new
  work, but before policy evaluation;
- authorization decision;
- pending or reservation creation;
- transactional effect application;
- review resolution and terminal decision; and
- protected connector handoff, observation, reconciliation, and settlement.

A protected-attempt event should be appended after the coordinator's durable
replay lookup and before policy evaluation, inside the already locked write
transaction. A normal denial then commits both the attempt event and the
durable denial, while an exact idempotency replay appends nothing. A transaction
failure rolls both back and lets the coordinator retry without double-counting.
The earlier certification step supplies this event's protected admission time
but must not append a policy-visible attempt before replay is checked. This
event means “new protected work admitted to evaluation,” not network arrival. A
deployment that wants to count exact replays, malformed, unauthenticated, or
pre-coordination traffic needs a separately named front-door event source and
must not silently promote that traffic into a principal-scoped governance
event.

A local committed-effect event should be appended in the same provider
transaction as the effect. External events should be projected idempotently
from immutable protected-execution evidence. A response prepared or sent by the
server must not be described as client receipt.

### 3. PostgreSQL storage

Start with an unpartitioned reference implementation containing:

- `governance_events`: immutable event envelope and deduplication identity;
- `governance_history_scopes`: monotonic version, retained baseline, and
  retention checkpoint for each logical scope;
- `governance_event_scopes`: event membership and authoritative per-scope
  sequence;
- `governance_event_facts`: allowlisted typed projections rather than
  arbitrary policy-callable JSON paths; and
- optional materialized monitor state for bounded ordered conditions.

Index by logical scope, event kind, provider time, and scope sequence. Keep
operation and idempotency indexes for lifecycle reconstruction and replay.
Acquire event scopes in deterministic order, compare the canonical digest on a
deduplication conflict, and advance affected scope versions only for a new
event.

Partitioning can follow after the semantics and uniqueness model are stable.
V1 must retain raw scoped events for at least the declared replay horizon. A
checkpoint containing each scope's baseline, high-watermark, and digest can
preserve version continuity and detect accidental checkpoint drift, but it
cannot by itself replay count, distinct-count, absence, sum, or ordered-history
predicates after source events are deleted. Extending replay beyond raw-event
retention requires view-specific bucketed aggregates or witness state proven
sufficient for every supported predicate.

The implemented V1 source marker records the first database-certified instant
of complete recording. Until an entire requested window lies at or after that
marker, temporal views fail closed. Database guards also prevent new governed
pending or terminal transfer records from committing after activation without
their required lifecycle event. This is deliberately stricter than a startup
flag: disabling the recorder later cannot silently create a history gap.

### 4. Initial view library

The first named contracts should be deliberately small:

```text
history.transfer_attempt_count(team: String, window: Duration) -> Int
history.recent_bound_approval(
  principal_id: String,
  request_digest: String,
  window: Duration
) -> Bool
history.distinct_transfer_receivers(
  team: String,
  window: Duration
) -> Int
```

The shipped `ledger.sum_sent_by_team(team, 24h)` remains the current reference
example for committed-effect history. The new attempt view includes the current
request only after its protected-attempt event has been appended in the current
locked transaction. A later normal denial commits that event; exact replay
appends nothing. An effect event is not included in its own pre-effect
authorization unless the specific contract states and implements a reservation
or proposed-effect convention.

Because complete replay currently begins at sequence one, V1 also rejects a
view once its scope cutoff exceeds `max_events_scanned`. This safe limit is a
lifetime prefix cap. Replacing it with a usable long-running bound requires
predicate-sufficient checkpoints or monitor state; a windowed SQL result alone
does not solve replay cardinality.

Each view specification must define its authoritative partition, inclusion
boundaries, current-event semantics, late-event behavior, deduplication model,
maximum duration, retention, and response to incomplete external evidence.

### 5. Evidence and PSS integration

The current resolver result contains only a scalar value and integer version.
Temporal replay also needs an anchor and cutoff. Prefer a backward-compatible
`ViewResolution(value, version, evidence)` result while continuing to accept
legacy `(value, version)` tuples. Retain the new evidence on `ViewRead` or an
equivalent provider-audit record.

Raw scoped events must remain available through the declared replay horizon so
the validator can reconstruct the complete prefix at the cutoff—not merely the
events that happened to match. Otherwise a stored `false`, count, distinct
count, or sequence result cannot be checked for omitted events. Compacted data
extends replay only when its view-specific aggregate or witness state is
demonstrably sufficient to reproduce that predicate.

A sliding-window result can change when time advances without a newly appended
event. The implementation must choose one explicit strategy:

- provider-aware replay at the retained evaluation anchor and event
  high-watermark, with time-dependent values validated at the provider layer;
  or
- visible provider watermark or expiry transitions that advance the relevant
  scope version.

An ambient `now()` query paired with an unchanged generic scope version is not
sufficient evidence.

Event appends that change policy-visible history should appear as their own
committed causal transitions in exported PSS evidence. Extend the transition
model only with a compatibility and lifecycle-pairing decision. The generic PSS
checker can validate declared scope-version ordering; a provider decision
validator must still recompute the event-history predicate from the retained
query specification, anchor, cutoff, and event/checkpoint evidence.

## Delivery phases

### Phase 0 — freeze semantics and compatibility

- [x] Add an enhancement/design issue template.
- [ ] Open a public tracking issue.
- [x] Specify event kinds, lifecycle slots, authoritative times, partitions,
  current-event inclusion, retry identities, and external `unknown` outcomes.
- [x] Require the event store to use the exact coordinated resource/session for
  every path that claims atomic history and effect state; reject an independent
  pool or nested transaction design.
- [x] Decide the backward-compatible view-evidence representation.
- [x] Decide whether PSS gains a `coordination-history-event` transition kind
  or uses a compatible provider-specific projection.
- [x] Write threat-model and retention notes.

**Exit gate:** accepted contracts and adversarial test matrix; no runtime claim.

### Phase 1 — immutable store and fixed views

- [x] Implement event models, contract validation, PostgreSQL migrations, and
  append/deduplication logic.
- [x] Implement bounded existence, count, distinct-count, and sum primitives.
- [x] Register the three initial named views through a versioned
  `ProviderModule`.
- [x] Add indexes, configured bounds, latency checks, and retention checkpoint
  scaffolding.

**Exit gate:** storage and view tests pass against manually seeded,
provider-authenticated events.

### Phase 2 — governed lifecycle integration

- [x] Add the lifecycle-recorder contract and provider-assembly validation.
- [x] Include recorder write scopes in execution, pending, and resolution
  coordination; reject V1 composition with `SCOPED_HOLD`, whose preserved basis
  would otherwise be mutated by a competing admission event.
- [x] Add protected-attempt recording after replay lookup and before policy
  evaluation for attempt-count policies.
- [x] Record decision, pending, reservation, local effect, and resolution
  events at their authoritative transaction boundaries.
- [x] Prove retries do not double-count and conflicting deduplication payloads
  fail closed.

**Exit gate:** normal denied attempts remain visible, exact replays and
transaction retries do not double-count, local effects are atomic with their
history events, and concurrent same-scope operations cannot authorize from one
stale history prefix.

### Phase 3 — protected execution, evidence, and replay

- [ ] Project protected connector lifecycle evidence through an idempotent
  outbox or watermark. The pure fail-closed projector is implemented; its
  durable worker and watermark are not.
- [x] Preserve `unknown` outcomes in the projection model without inventing
  success.
- [x] Retain view anchor, cutoff, scope version, query identity, and access to
  the raw complete scoped prefix through the replay horizon—or proven
  predicate-sufficient checkpoint or witness evidence.
- [ ] Export policy-visible event appends and causal relationships to PSS.
  Version-only projection helpers exist, but no resource-owned exporter yet
  supplies authenticated monotonic intervals and a complete durable history.
- [x] Add lifecycle and provider decision validators.

**Exit gate:** while source events remain inside the declared replay horizon—or
predicate-sufficient view-specific aggregate or witness state is retained—
reference verification detects missing, duplicated, reordered, mis-scoped, or
semantically altered event history.

### Phase 4 — hardening and optional authoring layer

- [ ] Add retention checkpoints, deletion/partition tests, tenant isolation,
  payload minimization, and declared-field access controls.
- [ ] Add incrementally maintained sequence monitors where indexed queries do
  not meet the latency contract.
- [x] Publish focused provider conformance tests and experimental extension
  documentation. Clean-consumer and release-support gates remain open.
- [ ] Consider declarative event schemas or temporal syntax only after the
  fixed-view substrate is stable; any frontend must compile to the same bounded
  provider contracts.

**Exit gate:** performance, recovery, security, and clean-consumer gates pass;
any new public claim receives a separate evidence and release decision.

## Acceptance test matrix

At minimum, cover:

- positive, zero, negative, and over-maximum duration arguments;
- exact lower and upper window boundaries;
- current-event inclusion and exclusion for each lifecycle phase;
- equal timestamps with deterministic scope order;
- identical retry replay and conflicting deduplication payloads;
- protected attempts that survive a normal denial, while failed transactions
  roll back and retry without double-counting;
- two concurrent decisions over the same last available history state;
- one event affecting multiple scopes;
- remote success, failure, timeout, and outcome-unknown reconciliation;
- late external observations and retention checkpoints;
- provider identity, schema, configuration, and query-version changes;
- policy replay with the retained anchor and cutoff;
- malformed or missing event/PSS lifecycle pairing; and
- latency and event-cardinality bounds at the declared maximum window.

## Definition of done

The provider is not “supported” merely because a database query returns the
expected scalar. Completion requires all phase exit gates, a versioned provider
identity, complete-mediation documentation for every recorded event kind,
provider-aware replay, PSS lifecycle validation, retention and recovery tests,
and an explicit claim/release review. Until then, documentation must continue
to label the implemented fixed provider as experimental and any broader generic
history or temporal-query surface as proposed.

Version: `0.1.1` (experimental implementation record). Next:
[Time-aware policies](time-aware-policies.md).
