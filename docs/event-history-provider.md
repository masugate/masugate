# Bounded event history for policy

**Status:** experimental, opt-in implementation. It is disabled by default and
is not part of the `0.1.1` reference-release claim boundary.

MasuGate policies normally read current provider state: an account balance, a
team budget, or a certified fact. Some policies need a bounded answer about
what happened earlier. For example:

- How many protected transfer attempts has this team made in the last ten
  minutes?
- Was this exact request approved recently?
- How many different receivers has the team contacted in the last day?

The experimental event-history provider answers those questions without
giving policy code an unrestricted event log. It records authenticated
lifecycle transitions, exposes a small library of typed views, and retains the
clock anchor and event cutoff needed for provider-aware replay.

## What is implemented

The current provider is bound to the asynchronous PostgreSQL `transfer`
resource and its exact coordination domain. It records protected admission,
authorization, reservation, pending, local-effect, review-resolution, and
terminal transitions through the same `PostgresSession` used by the governed
operation.

It registers three fixed views:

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

These are named contracts, not a general query interface. A policy cannot
choose an event kind, field path, SQL expression, clock, or unbounded window.
Provider configuration caps the maximum duration, result, event count, and
latency.

The package also contains two lower-level integration pieces:

- a pure projector from retained protected-execution lifecycle evidence into
  explicit handoff, observation, uncertainty, reconciliation, and settlement
  history events; and
- helpers that project persisted history events and temporal reads into PSS
  operations and version-only accesses.

Neither is a complete production pipeline on its own. The connector projector
still needs a durable outbox/watermark worker. The PSS helpers still need a
resource-owned exporter that supplies authenticated monotonic intervals,
baselines, terminal operations, lifecycle validation, and provider decision
validation.

## A first policy

This policy counts new protected transfer work for the authenticated team:

```pvl
policy transfer_attempt_guard on transfer {
  deny too_many_recent_attempts when
    history.transfer_attempt_count(principal.team, 10m) > 5;
  allow otherwise;
}
```

“Attempt” has a deliberately narrow meaning here. It is a new operation that
has acquired its coordination scopes, received a provider-certified admission
time, passed durable replay lookup, and entered protected policy evaluation. It
does not mean an unauthenticated HTTP request, malformed input, network
arrival, or an exact idempotency replay.

The provider appends the current protected-admission event before evaluating
the policy, inside the same locked transaction. PostgreSQL therefore makes the
current attempt visible to its own view. A normal denial commits both the event
and the denial. A transaction failure rolls both back; a successful retry
appends exactly once. An exact durable replay appends nothing.

The view uses the protected transaction's provider-certified admission anchor
(the resolution admission anchor during review) and the boundary
`(anchor - window, anchor]`: the lower endpoint is excluded and the anchor is
included. Equal timestamps are ordered by the provider-assigned sequence in
the logical scope.

## Other fixed views

A distinct-receiver guard has the same protected-attempt semantics:

```pvl
policy receiver_spread_guard on transfer {
  deny receiver_spread_too_wide when
    history.distinct_transfer_receivers(principal.team, 24h) > 8;
  allow otherwise;
}
```

The approval view is request-bound rather than team-bound:

```pvl
policy recent_approval_guard on transfer {
  escalate request_bound_review when
    history.recent_bound_approval(
      principal.id,
      request.digest,
      30m
    ) == false;
  allow otherwise;
}
```

Its logical scope includes the certified principal and canonical governed
request digest. On initial evaluation no matching approval exists, so the
operation becomes pending. When a reviewer approves, the provider records the
request-bound approval before protected resolution re-evaluates the policy;
the escalation predicate then becomes false and `allow otherwise` can apply. A
similarly named approval for another request does not satisfy it. Consuming a
one-use approval would additionally require the same protected transaction—or
a provider-bound entitlement protocol—not merely a matching scope name.

## Run the policy examples

The repository keeps the three policies above as executable coordinator-level
examples:

```console
.venv/bin/python -m pytest -q -vv \
  tests/test_event_history_provider.py -k policy_example
```

They run the real PVL parser and compiler, coordinator, lifecycle recorder,
fixed provider contracts, temporal evidence, and replay logic against a
deterministic in-memory test store. They demonstrate that denied attempts stay
counted, repeated receivers do not inflate a distinct count, a third receiver
is denied, approval for one request does not authorize another, and an exact
idempotency replay appends no new event. The attempt example also checks the
exact `(anchor - window, anchor]` boundary: an event at 59 seconds remains in a
one-minute window, while an event exactly at the lower endpoint does not.

This fast suite does not replace the PostgreSQL durability tests. With a live
test database or container runtime available, run the `postgres`-marked event
history tests to exercise schema installation, transaction rollback,
concurrency, immutable rows, completeness activation, and database admission
guards.

## Startup and warm-up

The provider is disabled unless an embedder passes an
`EventHistoryProviderConfig`, or the daemon is started with:

```console
masugated ... --event-history
```

The raw embedding API can opt in with:

```python
from masugate.masugated.cli import build_app
from masugate.providers.event_history import EventHistoryProviderConfig

app = build_app(
    dsn=dsn,
    policy_sources=policies,
    principals=principals,
    token_principals=tokens,
    event_history_config=EventHistoryProviderConfig(),
)
```

Trusted catalog assembly must also declare the exact fixed views and their
provider/configuration and query-specification identities. Enabling only the
flag, or declaring a history view without installing the provider, fails
closed.

Each trusted view declaration adds the provider identity and the corresponding
`HistoryViewSpec.digest`:

```json
{
  "provider_identity": {
    "provider_id": "masugate.event-history",
    "implementation_version": "masugate.event-history-postgres.v1",
    "configuration_version": "<digest from EventHistoryProvider.identity>"
  },
  "semantic_contract_sha256": "<matching HistoryViewSpec.digest>"
}
```

Embedders can read the exact values from `EventHistoryProvider.identity` and
`EventHistoryProvider.view_specs` while generating their deployment catalog.
The configuration identity changes when a boundedness or coordination premise
changes; copying a pin from a different deployment is intentionally rejected.

Initialization creates the immutable store and a PostgreSQL-clock-certified
`complete_since` marker. A query fails closed until its entire requested
window lies at or after that marker. For example, a ten-minute count cannot
truthfully return zero immediately after a new deployment starts recording; it
becomes eligible only after ten minutes of complete recording. The marker is
restart-stable and configuration-bound.

Completeness also requires uninterrupted recording across the whole fleet.
Once activated, every writer for the governed resource must keep the recorder
enabled. Database enforcement prevents a governed terminal or pending transfer
record from committing without its protected-admission event. Direct resource
mutations or old writers outside that mediated result path remain outside the
claim and must be excluded operationally.

## Evidence and replay

Every successful temporal view read retains:

- provider and configuration identity;
- the complete query specification and its digest;
- typed arguments and scalar result;
- logical scope and scope version;
- provider-certified protected-transaction anchor, retained in the evidence as
  the query evaluation anchor;
- provider-assigned event cutoff; and
- the persisted completeness baseline and replay horizon.

Provider replay loads the complete scoped prefix from sequence one through the
recorded cutoff and recomputes the predicate at the original anchor. A digest
of matching events is not enough to prove a zero count or a missing approval.
The generic PSS checker sees only the declared scope version; it does not
interpret the clock, window, or scalar temporal result. The event-history
decision validator owns that semantic check.

V1 deliberately fails closed when a scope's lifetime cutoff exceeds
`max_events_scanned`. This preserves complete-prefix replay but creates a
lifetime event cap, not merely a per-query scan cap. A production successor
needs predicate-sufficient checkpoints or bounded monitor state before it can
compact old prefixes without weakening absence, count, distinct-count, or
ordered-history evidence.

## Current boundaries

The implementation is an experimental substrate, not a generic temporal
policy product. In particular:

- it supports the PostgreSQL `transfer` path and the three names above, not
  arbitrary actions or user-authored temporal operators;
- it counts protected admissions, not raw front-door traffic;
- it has no automatic request/response ingestion, sequence-monitor compiler,
  retention deletion, partition maintenance, or predicate-sufficient
  compaction;
- its fixed team/principal partitions are not yet a tenant-isolation boundary;
  mutually untrusted tenants require tenant-qualified scopes and operational
  access controls before sharing one history deployment;
- lifecycle history is rejected with `SCOPED_HOLD` in V1 because an attempted
  history append would mutate the very basis the hold promises to preserve;
- the protected-execution projector is eventual when source and history stores
  differ, and unknown outcomes remain unknown;
- the default transfer provider store does not automatically include the
  projector's connector event contracts; a composed deployment must inject a
  store with the explicit union of event/fact allowlists; and
- retained provider evidence is inspectable governance evidence, not a signed
  or independently witnessed attestation.

See the [implementation plan](event-history-provider-plan.md) for delivery
gates and remaining work, and the [threat model](event-history-threat-model.md)
for the complete authority and failure boundary.

## Implementation map

- Event contracts, views, provider, projector, and PSS helpers:
  [`src/masugate/providers/event_history/`](../src/masugate/providers/event_history/)
- Same-session PostgreSQL store:
  [`src/masugate/resources/postgres_event_history.py`](../src/masugate/resources/postgres_event_history.py)
- Lifecycle recorder and exact provider assembly:
  [`src/masugate/provider_assembly.py`](../src/masugate/provider_assembly.py)
- Protected coordinator hooks:
  [`src/masugate/coordinator.py`](../src/masugate/coordinator.py)
- Opt-in daemon/bootstrap wiring:
  [`src/masugate/masugated/cli.py`](../src/masugate/masugated/cli.py)
- Focused conformance tests:
  [`tests/test_event_history_provider.py`](../tests/test_event_history_provider.py)

Version: `0.1.1` (experimental implementation; outside the release claim).
Next: [Time-aware policies](time-aware-policies.md).
