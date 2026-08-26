# Event-history provider threat model

**Status:** implementation security record for the event-history work described
in the [implementation plan](event-history-provider-plan.md). It does not make
the provider part of the `0.1.1` reference-release claim boundary.

## Protected assets

The provider protects four things that a history-dependent decision relies on:

- the meaning and provenance of each recorded lifecycle event;
- the complete ordered event prefix for each provider-owned logical scope;
- the certified time anchor, event cutoff, and query identity used by a view;
- the atomic relationship between policy-visible history, the decision, and a
  local governed effect.

The event log may contain principal, workflow, tenant, receiver, and request
correlation material. Payload minimization and tenant isolation are therefore
security requirements, not only storage optimizations.

## Trust boundaries

Policy code can call only registered, typed, bounded views. It cannot submit an
event kind, fact path, SQL fragment, clock value, or unrestricted duration.
Event contracts and lifecycle recorders are deployment-owned code bound to an
exact provider identity and coordination domain.

For a transition claimed to be atomic with policy evaluation or a local
effect, the event store must receive the exact `ResourceSession` already held
by the coordinator. A second connection, independent pool, nested transaction,
or post-commit callback is outside that claim. Remote outcomes cross a separate
trust boundary and are accepted only from retained protected-connector
evidence; a server response or dispatch attempt is not remote completion.

“Trusted time” means a provider-owned aware clock under the registered
contract. It is not global clock synchronization, cryptographic timestamping,
or independent witnessing.

## Threats and required controls

### Forged or ambiguous events

An attacker may try to supply a principal, partition, timestamp, outcome, or
fact that changes a history predicate. Each event kind therefore allowlists its
producer/source/version, lifecycle slot, authoritative timestamp meaning,
outcomes, fact names and exact types, and deterministic scope derivation.
Caller trace metadata is never authority for partitioning or order. Unexpected
fields or producers fail closed.

### Retry duplication and identity reuse

Transport retries, transaction retries, and recovery may revisit one logical
transition. A provider-assigned deduplication key identifies the lifecycle
slot, while a canonical payload digest identifies its semantic content. An
identical retry returns the existing event without advancing a scope version;
the same key with a different digest is corruption and fails closed. Exact
durable operation replay is checked before a protected-attempt event is
appended.

### Missing events and false absence

A stored `false`, zero count, or matching-event digest cannot prove that the
provider omitted no event. Replay therefore needs the complete scoped prefix
through an explicit provider sequence cutoff while raw events remain inside
the declared replay horizon. Compaction may extend that horizon only with a
view-specific aggregate or witness proven sufficient for the predicate,
including absence and range completeness. A generic checkpoint digest is not
sufficient.

The experimental PostgreSQL provider persists an immutable, database-clock-
certified activation baseline. A view fails closed unless its complete window
starts at or after that instant. Once the source is activated, database guards
require each new governed pending or terminal transfer record to have the
appropriate protected-admission history transition; a later pending resolution
also requires its original admission and same-transaction review-resolution
transition. This prevents a process from silently disabling the recorder and
creating a gap while continuing to commit governed results.

That guard covers the mediated PostgreSQL result path. Direct resource writes,
an old process that bypasses the governed result tables, or a different service
claiming the same logical history without the recorder invalidate completeness
and must be excluded by deployment controls. Activation must therefore be a
fleet-wide cutover, not a per-process experiment.

### Concurrent stale reads

Two requests may otherwise read the same history prefix and both pass. Every
event advances every affected history scope, and the lifecycle recorder
declares all possible write scopes before locking. A view and the event writes
that can change it must share those scopes and the same coordination domain.
Scope derivation is pure, deterministic, bounded, and based on certified
identities.

V1 rejects composing a lifecycle recorder with `SCOPED_HOLD` for the same
action. A competitor would otherwise append its protected-admission event to a
history scope before the hold-denial check and mutate the basis the pending
operation promised to preserve. A future design may separate held and
attempt-count scopes or introduce an explicit pre-admission gate, but it must
not silently promise both meanings.

### Clock and window manipulation

Callers cannot supply the evaluation clock. Views use an explicit provider
anchor and a documented boundary convention, and they retain that anchor plus
the provider sequence cutoff in evidence. Duration arguments must be positive
and no greater than the provider configuration and retained replay horizon.
Because a sliding value can change as time advances without a new event, a
provider validator replays the predicate at the retained anchor; the generic
scope version alone is not treated as proof of wall-clock semantics.

### Query exhaustion

A bounded time interval does not bound event cardinality. Each callable view
therefore declares and enforces a maximum duration, scan/cardinality or result
limit, indexed or materialized execution plan, and latency budget. Limit
violations and incomplete results fail closed rather than returning a partial
answer.

Complete-prefix replay imposes a stricter V1 limit: once a scope's lifetime
event cutoff exceeds `max_events_scanned`, the provider rejects new temporal
decisions before executing an aggregate. This is a lifetime cap, not merely a
window scan limit. Removing it safely requires a predicate-sufficient baseline
or monitor that can prove complete range and absence semantics after raw-prefix
compaction.

### PSS export provenance

The event-history PSS module provides projection helpers, not a durable
claim-bearing exporter. A persisted event does not currently authenticate the
monotonic `begin_ns` and `commit_ns` supplied to that helper. Production
evidence must obtain intervals from the owning resource, assemble baselines and
terminal operations, validate causal lifecycle pairing, and invoke the
event-history decision validator. Caller-selected intervals are not evidence of
real-time order.

### Cross-tenant and sensitive-data exposure

Event envelopes retain stable digests and the minimum typed facts needed by
registered views. Arbitrary JSON paths are not policy-callable. Provider-
certified tenant, principal, workflow, team, or resource identities define
scope partitions; callers cannot choose a broader partition. Operational
access controls must prevent one tenant from reading another tenant's raw
events or replay material.

### Retention and deletion

Raw events are retained for at least the maximum admitted window plus declared
lateness and replay margin. Deletion cannot reset or reuse per-scope sequence
numbers. Retention checkpoints record the retained baseline and high-watermark,
but do not claim semantic replay unless the retained view-specific state is
predicate-sufficient. Policy evaluation fails closed when its requested window
or replay basis predates retained evidence.

### External uncertainty

Connector handoff, observed success, failure, timeout, unknown outcome,
reconciliation, and settlement are distinct lifecycle events. Projection from
protected-execution evidence is idempotent and records its source identity.
Unknown remains unknown until authoritative reconciliation; neither timeout nor
an HTTP return is rewritten as success or failure.

## Security acceptance gates

Before the provider is described as supported, tests must demonstrate typed
contract rejection, retry deduplication and conflict failure, durable denied
attempts, transaction rollback/retry, multi-scope concurrency, boundary-time
behavior, duration/cardinality limits, tenant isolation, retention failure,
complete-prefix replay, external unknown reconciliation, and malformed causal
PSS lifecycle rejection. Provider identity, schema, query, configuration, and
source-version changes must invalidate incompatible evidence.

Version: `0.1.1` implementation work. Next:
[Event-history provider implementation plan](event-history-provider-plan.md).
