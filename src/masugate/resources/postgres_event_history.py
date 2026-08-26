"""Same-transaction PostgreSQL storage for provider-owned event history.

The store deliberately owns neither a connection pool nor a transaction.  Every
operation requires the exact :class:`~masugate.resources.postgres.PostgresSession`
already opened by the governed resource.  Consequently an event append rolls
back with the policy decision, pending record, or local effect that caused it.

Policy integrations should expose named views over the four fixed primitives in
this module.  They must not expose this store as an arbitrary event query API.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any, cast
from uuid import uuid4

from psycopg import DatabaseError
from psycopg.abc import Params, QueryNoTemplate

from masugate.contracts import ProviderIdentity
from masugate.errors import ResourceError
from masugate.model import Duration, Scalar, TypeName
from masugate.provider_assembly import LifecycleSlot
from masugate.providers.event_history.model import (
    EventFactValue,
    EventOutcome,
    GovernanceEvent,
    GovernanceEventDraft,
    canonical_scope,
)
from masugate.resources.postgres import PostgresSession

_MAX_SIGNED_64 = 2**63 - 1


@dataclass(frozen=True)
class EventAppendResult:
    """Outcome of one immutable append attempt.

    ``inserted`` is false only for an exact retry.  Such a retry returns the
    original provider event id, scope sequences, and scope versions without
    advancing any history state.
    """

    event: GovernanceEvent
    inserted: bool
    scope_versions: Mapping[str, int]

    def __post_init__(self) -> None:
        versions = dict(self.scope_versions)
        if tuple(versions) != tuple(sorted(versions)):
            raise ValueError("event append scope versions must use canonical scope order")
        for scope, version in versions.items():
            canonical_scope(scope)
            if type(version) is not int or not 1 <= version <= _MAX_SIGNED_64:
                raise ValueError("event append scope versions must be positive integers")
        object.__setattr__(self, "scope_versions", MappingProxyType(versions))


@dataclass(frozen=True)
class HistoryScopeState:
    """Provider high-watermark and replay-retention state for one scope."""

    scope: str
    version: int
    high_watermark: int
    retained_baseline_sequence: int = 0
    retained_baseline_version: int = 0
    checkpoint_digest: str | None = None


@dataclass(frozen=True)
class HistorySourceCompleteness:
    """Immutable DB-certified completeness baseline for one provider source.

    ``complete_since`` is the first instant at which this database deployment
    asserts that the named provider/configuration began recording every event
    in its contract. It is assigned by PostgreSQL on the exact caller-owned
    session; callers cannot supply or move the timestamp.
    """

    history_id: str
    provider_identity: ProviderIdentity
    complete_since: datetime

    def __post_init__(self) -> None:
        _bounded_identity(self.history_id, "event-history source id")
        if type(self.provider_identity) is not ProviderIdentity:
            raise TypeError("history source requires an exact ProviderIdentity")
        if (
            type(self.complete_since) is not datetime
            or self.complete_since.tzinfo is None
            or self.complete_since.utcoffset() is None
        ):
            raise ValueError("history source completeness timestamp must be timezone-aware")
        object.__setattr__(self, "complete_since", self.complete_since.astimezone(UTC))


@dataclass(frozen=True)
class HistoryAdmissionGuard:
    """Database-enforced complete-mediation binding for one governed action.

    Once installed with a source completeness marker, the PostgreSQL ledger's
    pending and terminal governance rows cannot commit unless this exact
    provider/source recorded the corresponding protected lifecycle boundary.
    New work requires a protected-admission event in the same transaction.  A
    later pending resolution instead requires the immutable original admission
    plus a review-resolution event in the resolution transaction, so resolving
    a pending operation is not miscounted as a second attempt.
    """

    governed_action: str
    protected_admission_event_kind: str
    review_resolution_event_kinds: tuple[str, ...]
    source_id: str
    source_version: str

    def __post_init__(self) -> None:
        for field_name in (
            "governed_action",
            "protected_admission_event_kind",
            "source_id",
            "source_version",
        ):
            _bounded_identity(
                getattr(self, field_name),
                f"history admission guard {field_name.replace('_', ' ')}",
            )
        kinds = self.review_resolution_event_kinds
        if type(kinds) is not tuple or not kinds:
            raise ValueError("history admission guard requires review-resolution kinds")
        for event_kind in kinds:
            _bounded_identity(event_kind, "history admission guard review event kind")
        if kinds != tuple(sorted(set(kinds))):
            raise ValueError(
                "history admission guard review-resolution kinds must be unique and sorted"
            )


@dataclass(frozen=True)
class _HistorySourceBinding:
    history_id: str
    provider_identity: ProviderIdentity


@dataclass(frozen=True)
class HistoryQueryResult:
    """A bounded fixed-view result and its exact temporal snapshot identity."""

    value: Scalar
    scope: str
    scope_version: int
    anchor: datetime
    event_cutoff: int
    scope_high_watermark: int
    candidate_count: int


@dataclass(frozen=True)
class ScopedHistoryEvent:
    """One immutable event positioned in the requested logical scope."""

    event: GovernanceEvent
    scope_sequence: int
    scope_version: int


@dataclass(frozen=True)
class ScopedHistoryPrefix:
    """Complete bounded raw segment used by provider replay validation."""

    scope: str
    after_sequence: int
    through_cutoff: int
    scope_high_watermark: int
    events: tuple[ScopedHistoryEvent, ...]


class PostgresEventHistoryStore:
    """Immutable event store operating on an existing ``PostgresSession``.

    ``allowed_event_kinds`` and ``allowed_fact_types`` are the storage-side
    projection allowlist.  Event-kind contracts remain responsible for stronger
    lifecycle and producer validation; this second check prevents an accidental
    arbitrary JSON/fact query surface at the database boundary.
    """

    def __init__(
        self,
        *,
        allowed_event_kinds: frozenset[str],
        allowed_fact_types: Mapping[tuple[str, str], TypeName] = MappingProxyType({}),
        max_window: Duration,
        retention: Duration,
        max_events_per_query: int = 10_000,
        max_scopes_per_event: int = 64,
        max_latency_ms: int = 1_000,
    ) -> None:
        if type(allowed_event_kinds) is not frozenset or not allowed_event_kinds:
            raise ValueError("event history requires at least one allowed event kind")
        for event_kind in allowed_event_kinds:
            _bounded_identity(event_kind, "event kind")
        _positive_duration(max_window, "maximum history window")
        _positive_duration(retention, "event-history retention")
        if retention.seconds < max_window.seconds:
            raise ValueError("event-history retention must cover the maximum query window")
        if (
            type(max_events_per_query) is not int
            or not 1 <= max_events_per_query <= _MAX_SIGNED_64 - 1
        ):
            raise ValueError("max_events_per_query must be a positive signed 64-bit integer")
        if (
            type(max_scopes_per_event) is not int
            or not 1 <= max_scopes_per_event <= 1_024
        ):
            raise ValueError("max_scopes_per_event must be between 1 and 1024")
        if type(max_latency_ms) is not int or max_latency_ms <= 0:
            raise ValueError("max_latency_ms must be a positive integer")

        fact_types = dict(allowed_fact_types)
        for (event_kind, fact_name), fact_type in fact_types.items():
            if event_kind not in allowed_event_kinds:
                raise ValueError(
                    f"fact {fact_name!r} belongs to unregistered event kind {event_kind!r}"
                )
            _bounded_identity(fact_name, "event fact name", maximum=64)
            if fact_type not in {
                TypeName.BOOL,
                TypeName.INT,
                TypeName.STRING,
                TypeName.DURATION,
            }:
                raise ValueError(f"event fact {fact_name!r} has an unsupported type")

        self._allowed_event_kinds = allowed_event_kinds
        self._allowed_fact_types = MappingProxyType(fact_types)
        self._max_window = max_window
        self._retention = retention
        self._max_events_per_query = max_events_per_query
        self._max_scopes_per_event = max_scopes_per_event
        self._max_latency_ms = max_latency_ms

    async def initialize(self, session: PostgresSession) -> None:
        """Install the idempotent schema inside the caller's write transaction."""

        pg = _as_session(session)
        await pg.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            (_migration_lock_key("masugate:event-history:schema:v1"),),
        )
        for statement in _EVENT_HISTORY_DDL:
            await pg.execute(statement)

    async def initialize_source(
        self,
        session: PostgresSession,
        *,
        history_id: str,
        provider_identity: ProviderIdentity,
        admission_guards: tuple[HistoryAdmissionGuard, ...] = (),
    ) -> HistorySourceCompleteness:
        """Persist this provider/configuration's first complete recording instant.

        PostgreSQL assigns the instant with ``clock_timestamp()`` on the exact
        session supplied by the caller. An exact concurrent/repeated startup
        returns the original immutable row. Reusing either the stable provider
        id or the history id for different implementation/configuration content
        fails closed; V1 configuration rotation therefore requires an explicit
        migration instead of silently claiming continuity. Installing an
        admission guard also refuses activation while an unresolved governed
        pending row lacks history at this source baseline. Operators must drain
        such pre-activation work; V1 does not fabricate a trusted backfill.
        """

        pg = _as_session(session)
        expected = _source_binding(history_id, provider_identity)
        guards = _ordered_admission_guards(admission_guards)
        try:
            async with asyncio.timeout(self._max_latency_ms / 1_000):
                if guards:
                    # The source marker and guard are invisible until commit.
                    # Block recorder-less result writers *before* assigning
                    # complete_since, otherwise one could commit in that
                    # visibility gap and permanently falsify completeness.
                    # SHARE ROW EXCLUSIVE conflicts with INSERT/UPDATE/DELETE's
                    # ROW EXCLUSIVE lock and is held by this transaction.
                    await pg.execute(
                        "LOCK TABLE operations, pending_operations "
                        "IN SHARE ROW EXCLUSIVE MODE"
                    )
                inserted = await (
                    await pg.execute(
                        """
                        INSERT INTO governance_event_history_sources (
                            provider_id,
                            history_id,
                            implementation_version,
                            configuration_version,
                            complete_since
                        )
                        VALUES (%s, %s, %s, %s, clock_timestamp())
                        ON CONFLICT DO NOTHING
                        RETURNING
                            provider_id,
                            history_id,
                            implementation_version,
                            configuration_version,
                            complete_since
                        """,
                        (
                            expected.provider_identity.provider_id,
                            expected.history_id,
                            expected.provider_identity.implementation_version,
                            expected.provider_identity.configuration_version,
                        ),
                    )
                ).fetchone()
                completeness = (
                    _decode_source_completeness(inserted)
                    if inserted is not None
                    else await self._load_source_completeness(
                        pg,
                        expected,
                        lock=True,
                    )
                )
                for guard in guards:
                    await self._initialize_admission_guard(
                        pg,
                        provider_id=expected.provider_identity.provider_id,
                        guard=guard,
                    )
                    await self._validate_pending_admission_coverage(
                        pg,
                        provider_id=expected.provider_identity.provider_id,
                        guard=guard,
                    )
                return completeness
        except TimeoutError as exc:
            raise ResourceError(
                "event-history source initialization exceeded its latency bound"
            ) from exc

    async def source_completeness(
        self,
        session: PostgresSession,
        *,
        history_id: str,
        provider_identity: ProviderIdentity,
    ) -> HistorySourceCompleteness:
        """Load and authenticate the persisted completeness baseline."""

        pg = _as_session(session)
        expected = _source_binding(history_id, provider_identity)
        try:
            async with asyncio.timeout(self._max_latency_ms / 1_000):
                return await self._load_source_completeness(
                    pg,
                    expected,
                    lock=False,
                )
        except TimeoutError as exc:
            raise ResourceError(
                "event-history source completeness read exceeded its latency bound"
            ) from exc

    async def append(
        self,
        session: PostgresSession,
        draft: GovernanceEventDraft,
        scopes: frozenset[str],
    ) -> EventAppendResult:
        """Append ``draft`` once and advance every affected scope atomically.

        Scope rows are advanced in lexical order, which gives concurrent
        multi-scope appends one deterministic row-lock order.  A duplicate
        producer/deduplication identity compares a store digest that binds the
        semantic payload *and* complete scope set.  Only an exact match replays.
        """

        pg = _as_session(session)
        self._validate_draft(draft)
        ordered_scopes = _ordered_scopes(scopes)
        if len(ordered_scopes) > self._max_scopes_per_event:
            raise ResourceError("event exceeds the configured scope-cardinality bound")
        storage_digest = _storage_digest(draft, ordered_scopes)
        provider_event_id = f"event:{uuid4().hex}"

        inserted_row = await (
            await pg.execute(
                """
                INSERT INTO governance_events (
                    provider_event_id,
                    producer_id,
                    deduplication_key,
                    payload_digest,
                    storage_digest,
                    schema_version,
                    event_kind,
                    lifecycle_slot,
                    operation_id,
                    attempt_id,
                    idempotency_key,
                    logical_request_id,
                    principal_id,
                    action,
                    recorded_at,
                    observed_at,
                    outcome,
                    source_id,
                    source_version
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                ON CONFLICT (producer_id, deduplication_key) DO NOTHING
                RETURNING provider_event_id
                """,
                (
                    provider_event_id,
                    draft.producer_id,
                    draft.deduplication_key,
                    draft.payload_digest,
                    storage_digest,
                    draft.schema_version,
                    draft.event_kind,
                    draft.lifecycle_slot.value,
                    draft.operation_id,
                    draft.attempt_id,
                    draft.idempotency_key,
                    draft.logical_request_id,
                    draft.principal_id,
                    draft.action,
                    draft.recorded_at,
                    draft.observed_at,
                    draft.outcome.value,
                    draft.source_id,
                    draft.source_version,
                ),
            )
        ).fetchone()

        if inserted_row is None:
            return await self._load_exact_replay(
                pg,
                draft,
                ordered_scopes,
                storage_digest,
            )

        sequences: dict[str, int] = {}
        versions: dict[str, int] = {}
        for scope in ordered_scopes:
            state_row = await (
                await pg.execute(
                    """
                    INSERT INTO governance_history_scopes AS current (
                        scope,
                        scope_version,
                        last_sequence,
                        retained_baseline_sequence,
                        retained_baseline_version,
                        retained_from,
                        checkpoint_through_sequence,
                        checkpoint_digest
                    )
                    VALUES (%s, 1, 1, 0, 0, NULL, 0, NULL)
                    ON CONFLICT (scope) DO UPDATE SET
                        scope_version = current.scope_version + 1,
                        last_sequence = current.last_sequence + 1
                    RETURNING scope_version, last_sequence
                    """,
                    (scope,),
                )
            ).fetchone()
            if state_row is None:  # pragma: no cover - INSERT RETURNING is total
                raise ResourceError("event-history scope advance returned no state")
            version = int(state_row["scope_version"])
            sequence = int(state_row["last_sequence"])
            await pg.execute(
                """
                INSERT INTO governance_event_scopes (
                    provider_event_id,
                    scope,
                    scope_sequence,
                    scope_version,
                    event_kind,
                    recorded_at
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    provider_event_id,
                    scope,
                    sequence,
                    version,
                    draft.event_kind,
                    draft.recorded_at,
                ),
            )
            sequences[scope] = sequence
            versions[scope] = version

        for fact_name, value in sorted(draft.facts.items()):
            fact_type, bool_value, int_value, string_value = _fact_columns(value)
            await pg.execute(
                """
                INSERT INTO governance_event_facts (
                    provider_event_id,
                    fact_name,
                    fact_type,
                    bool_value,
                    int_value,
                    string_value
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    provider_event_id,
                    fact_name,
                    fact_type.value,
                    bool_value,
                    int_value,
                    string_value,
                ),
            )

        event = draft.with_storage_identity(
            provider_event_id=provider_event_id,
            scope_sequences=sequences,
        )
        return EventAppendResult(event=event, inserted=True, scope_versions=versions)

    async def scope_state(
        self,
        session: PostgresSession,
        scope: str,
    ) -> HistoryScopeState:
        """Read the current version/high-watermark without creating a scope row."""

        pg = _as_session(session)
        canonical_scope(scope)
        try:
            async with asyncio.timeout(self._max_latency_ms / 1_000):
                return await self._scope_state(pg, scope)
        except TimeoutError as exc:
            raise ResourceError(
                "event-history scope-state read exceeded its latency bound"
            ) from exc

    async def exists(
        self,
        session: PostgresSession,
        *,
        scope: str,
        event_kind: str,
        window: Duration,
        anchor: datetime,
        cutoff: int,
    ) -> HistoryQueryResult:
        """Return whether a matching event exists in ``(anchor-window, anchor]``."""

        pg, normalized_anchor = self._validate_query(
            session, scope, event_kind, window, anchor, cutoff
        )
        try:
            async with asyncio.timeout(self._max_latency_ms / 1_000):
                state, version = await self._snapshot_context(pg, scope, cutoff)
                row = await self._fetchone(
                    pg,
                    """
                    SELECT EXISTS (
                        SELECT 1
                        FROM governance_event_scopes
                        WHERE scope = %s
                          AND event_kind = %s
                          AND scope_sequence <= %s
                          AND recorded_at > %s
                          AND recorded_at <= %s
                        LIMIT 1
                    ) AS value
                    """,
                    (
                        scope,
                        event_kind,
                        cutoff,
                        normalized_anchor - timedelta(seconds=window.seconds),
                        normalized_anchor,
                    ),
                )
        except TimeoutError as exc:
            raise ResourceError("event-history existence query exceeded its latency bound") from exc
        exists = bool(row["value"])
        return _query_result(
            exists,
            scope,
            version,
            normalized_anchor,
            cutoff,
            state,
            int(exists),
        )

    async def count(
        self,
        session: PostgresSession,
        *,
        scope: str,
        event_kind: str,
        window: Duration,
        anchor: datetime,
        cutoff: int,
    ) -> HistoryQueryResult:
        """Count matching events with a configured upper bound on examined rows."""

        return await self._aggregate(
            session,
            operation="count",
            scope=scope,
            event_kind=event_kind,
            fact_name=None,
            window=window,
            anchor=anchor,
            cutoff=cutoff,
        )

    async def distinct_count(
        self,
        session: PostgresSession,
        *,
        scope: str,
        event_kind: str,
        fact_name: str,
        window: Duration,
        anchor: datetime,
        cutoff: int,
    ) -> HistoryQueryResult:
        """Count distinct allowlisted string fact values in the bounded window."""

        self._require_fact(event_kind, fact_name, TypeName.STRING)
        return await self._aggregate(
            session,
            operation="distinct-count",
            scope=scope,
            event_kind=event_kind,
            fact_name=fact_name,
            window=window,
            anchor=anchor,
            cutoff=cutoff,
        )

    async def sum(
        self,
        session: PostgresSession,
        *,
        scope: str,
        event_kind: str,
        fact_name: str,
        window: Duration,
        anchor: datetime,
        cutoff: int,
    ) -> HistoryQueryResult:
        """Sum an allowlisted integer fact over the bounded event prefix."""

        self._require_fact(event_kind, fact_name, TypeName.INT)
        return await self._aggregate(
            session,
            operation="sum",
            scope=scope,
            event_kind=event_kind,
            fact_name=fact_name,
            window=window,
            anchor=anchor,
            cutoff=cutoff,
        )

    async def load_scoped_prefix(
        self,
        session: PostgresSession,
        *,
        scope: str,
        through_cutoff: int,
        after_sequence: int = 0,
    ) -> ScopedHistoryPrefix:
        """Load one complete, bounded immutable scope segment for replay.

        The method deliberately has no time or event-kind filter: a validator
        receives every event in the requested provider prefix and decides which
        ones match its retained query specification.  Returning only matching
        rows could not prove an absence, count, distinct count, or sum.
        """

        pg = _as_session(session)
        canonical_scope(scope)
        for value, field_name in (
            (after_sequence, "event-history prefix start"),
            (through_cutoff, "event-history prefix cutoff"),
        ):
            if type(value) is not int or not 0 <= value <= _MAX_SIGNED_64:
                raise ResourceError(f"{field_name} must be a non-negative integer")
        if after_sequence > through_cutoff:
            raise ResourceError("event-history prefix start exceeds its cutoff")

        try:
            async with asyncio.timeout(self._max_latency_ms / 1_000):
                state = await self._scope_state(pg, scope)
                if through_cutoff > state.high_watermark:
                    raise ResourceError(
                        f"event cutoff {through_cutoff} exceeds scope high-watermark "
                        f"{state.high_watermark}"
                    )
                if through_cutoff < state.retained_baseline_sequence:
                    raise ResourceError("event-history prefix cutoff predates retained history")
                if after_sequence < state.retained_baseline_sequence:
                    raise ResourceError("requested event-history prefix is no longer retained")

                rows = await (
                    await pg.execute(
                        """
                        SELECT
                            member.scope_sequence,
                            member.scope_version,
                            event.provider_event_id,
                            event.producer_id,
                            event.deduplication_key,
                            event.payload_digest,
                            event.schema_version,
                            event.event_kind,
                            event.lifecycle_slot,
                            event.operation_id,
                            event.attempt_id,
                            event.idempotency_key,
                            event.logical_request_id,
                            event.principal_id,
                            event.action,
                            event.recorded_at,
                            event.observed_at,
                            event.outcome,
                            event.source_id,
                            event.source_version
                        FROM governance_event_scopes AS member
                        JOIN governance_events AS event
                          ON event.provider_event_id = member.provider_event_id
                        WHERE member.scope = %s
                          AND member.scope_sequence > %s
                          AND member.scope_sequence <= %s
                        ORDER BY member.scope_sequence
                        LIMIT %s
                        """,
                        (
                            scope,
                            after_sequence,
                            through_cutoff,
                            self._max_events_per_query + 1,
                        ),
                    )
                ).fetchall()
                if len(rows) > self._max_events_per_query:
                    raise ResourceError(
                        "event-history prefix exceeded its event-cardinality bound"
                    )
                events = await self._decode_scoped_events(pg, rows)
        except TimeoutError as exc:
            raise ResourceError("event-history prefix read exceeded its latency bound") from exc

        return ScopedHistoryPrefix(
            scope=scope,
            after_sequence=after_sequence,
            through_cutoff=through_cutoff,
            scope_high_watermark=state.high_watermark,
            events=events,
        )

    async def _aggregate(
        self,
        session: PostgresSession,
        *,
        operation: str,
        scope: str,
        event_kind: str,
        fact_name: str | None,
        window: Duration,
        anchor: datetime,
        cutoff: int,
    ) -> HistoryQueryResult:
        pg, normalized_anchor = self._validate_query(
            session, scope, event_kind, window, anchor, cutoff
        )
        lower_bound = normalized_anchor - timedelta(seconds=window.seconds)
        if operation == "distinct-count":
            query = _DISTINCT_COUNT_QUERY
            params: Params = (
                cast(str, fact_name),
                scope,
                event_kind,
                cutoff,
                lower_bound,
                normalized_anchor,
                self._max_events_per_query + 1,
            )
        elif operation == "sum":
            query = _SUM_QUERY
            params = (
                cast(str, fact_name),
                scope,
                event_kind,
                cutoff,
                lower_bound,
                normalized_anchor,
                self._max_events_per_query + 1,
            )
        elif operation == "count":
            query = _COUNT_QUERY
            params = (
                scope,
                event_kind,
                cutoff,
                lower_bound,
                normalized_anchor,
                self._max_events_per_query + 1,
            )
        else:  # pragma: no cover - all callers pass a closed operation set
            raise AssertionError(f"unsupported history aggregate: {operation}")

        try:
            async with asyncio.timeout(self._max_latency_ms / 1_000):
                state, version = await self._snapshot_context(pg, scope, cutoff)
                row = await self._fetchone(pg, query, params)
        except TimeoutError as exc:
            raise ResourceError(
                f"event-history {operation} query exceeded its latency bound"
            ) from exc

        candidate_count = int(row["candidate_count"])
        if candidate_count > self._max_events_per_query:
            raise ResourceError(
                f"event-history {operation} query exceeded its event-cardinality bound"
            )
        return _query_result(
            int(row["value"]),
            scope,
            version,
            normalized_anchor,
            cutoff,
            state,
            candidate_count,
        )

    async def _load_exact_replay(
        self,
        pg: PostgresSession,
        draft: GovernanceEventDraft,
        ordered_scopes: tuple[str, ...],
        storage_digest: str,
    ) -> EventAppendResult:
        row = await self._fetchone(
            pg,
            """
            SELECT provider_event_id, payload_digest, storage_digest
            FROM governance_events
            WHERE producer_id = %s AND deduplication_key = %s
            FOR SHARE
            """,
            (draft.producer_id, draft.deduplication_key),
        )
        if (
            row["payload_digest"] != draft.payload_digest
            or row["storage_digest"] != storage_digest
        ):
            raise ResourceError(
                "event-history deduplication identity was reused with conflicting content"
            )
        provider_event_id = cast(str, row["provider_event_id"])
        memberships = await (
            await pg.execute(
                """
                SELECT scope, scope_sequence, scope_version
                FROM governance_event_scopes
                WHERE provider_event_id = %s
                ORDER BY scope
                """,
                (provider_event_id,),
            )
        ).fetchall()
        persisted_scopes = tuple(cast(str, member["scope"]) for member in memberships)
        if persisted_scopes != ordered_scopes:
            raise ResourceError("event-history replay has conflicting scope membership")
        sequences = {
            cast(str, member["scope"]): int(member["scope_sequence"])
            for member in memberships
        }
        versions = {
            cast(str, member["scope"]): int(member["scope_version"])
            for member in memberships
        }
        return EventAppendResult(
            event=draft.with_storage_identity(
                provider_event_id=provider_event_id,
                scope_sequences=sequences,
            ),
            inserted=False,
            scope_versions=versions,
        )

    async def _load_source_completeness(
        self,
        pg: PostgresSession,
        expected: _HistorySourceBinding,
        *,
        lock: bool,
    ) -> HistorySourceCompleteness:
        lock_clause = " FOR SHARE" if lock else ""
        rows = await (
            await pg.execute(
                """
                SELECT
                    provider_id,
                    history_id,
                    implementation_version,
                    configuration_version,
                    complete_since
                FROM governance_event_history_sources
                WHERE provider_id = %s OR history_id = %s
                ORDER BY provider_id, history_id
                LIMIT 3
                """
                + lock_clause,
                (expected.provider_identity.provider_id, expected.history_id),
            )
        ).fetchall()
        if not rows:
            raise ResourceError("event-history source completeness marker is missing")
        if len(rows) != 1:
            raise ResourceError("event-history source completeness identity is ambiguous")
        actual = _decode_source_completeness(rows[0])
        if actual.history_id != expected.history_id or (
            actual.provider_identity != expected.provider_identity
        ):
            raise ResourceError(
                "event-history source/configuration does not match its completeness marker"
            )
        return actual

    async def _initialize_admission_guard(
        self,
        pg: PostgresSession,
        *,
        provider_id: str,
        guard: HistoryAdmissionGuard,
    ) -> None:
        """Install one immutable action guard or authenticate its exact retry."""

        inserted = await (
            await pg.execute(
                """
                INSERT INTO governance_event_history_admission_guards (
                    governed_action,
                    provider_id,
                    protected_admission_event_kind,
                    review_resolution_event_kinds,
                    source_id,
                    source_version
                )
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT DO NOTHING
                RETURNING
                    governed_action,
                    provider_id,
                    protected_admission_event_kind,
                    review_resolution_event_kinds,
                    source_id,
                    source_version
                """,
                (
                    guard.governed_action,
                    provider_id,
                    guard.protected_admission_event_kind,
                    list(guard.review_resolution_event_kinds),
                    guard.source_id,
                    guard.source_version,
                ),
            )
        ).fetchone()
        actual = inserted
        if actual is None:
            actual = await (
                await pg.execute(
                    """
                    SELECT
                        governed_action,
                        provider_id,
                        protected_admission_event_kind,
                        review_resolution_event_kinds,
                        source_id,
                        source_version
                    FROM governance_event_history_admission_guards
                    WHERE governed_action = %s
                    FOR SHARE
                    """,
                    (guard.governed_action,),
                )
            ).fetchone()
        expected = (
            guard.governed_action,
            provider_id,
            guard.protected_admission_event_kind,
            list(guard.review_resolution_event_kinds),
            guard.source_id,
            guard.source_version,
        )
        if actual is None or tuple(
            actual[name]
            for name in (
                "governed_action",
                "provider_id",
                "protected_admission_event_kind",
                "review_resolution_event_kinds",
                "source_id",
                "source_version",
            )
        ) != expected:
            raise ResourceError(
                "event-history admission guard conflicts with the activated action"
            )

    async def _validate_pending_admission_coverage(
        self,
        pg: PostgresSession,
        *,
        provider_id: str,
        guard: HistoryAdmissionGuard,
    ) -> None:
        """Refuse activation that would strand an unresolved legacy pending row."""

        uncovered = await (
            await pg.execute(
                """
                SELECT pending.pending_id
                FROM pending_operations AS pending
                WHERE pending.state = 'pending'
                  AND pending.record_json ->> 'action' = %s
                  AND NOT EXISTS (
                      SELECT 1
                      FROM governance_events AS event
                      JOIN governance_event_history_sources AS source
                        ON source.provider_id = %s
                      WHERE event.producer_id = %s
                        AND event.source_id = %s
                        AND event.source_version = %s
                        AND event.event_kind = %s
                        AND event.lifecycle_slot = 'protected-admission'
                        AND event.action = %s
                        AND event.operation_id = pending.operation_id
                        AND event.principal_id = pending.principal_id
                        AND event.idempotency_key = pending.idempotency_key
                        AND event.stored_at >= source.complete_since
                  )
                ORDER BY pending.pending_id
                LIMIT 1
                """,
                (
                    guard.governed_action,
                    provider_id,
                    provider_id,
                    guard.source_id,
                    guard.source_version,
                    guard.protected_admission_event_kind,
                    guard.governed_action,
                ),
            )
        ).fetchone()
        if uncovered is not None:
            try:
                await pg.execute("SELECT masugate_reject_history_guard_activation()")
            except DatabaseError as exc:
                # A database exception deliberately leaves this transaction in
                # the failed state. Even a caller that catches ResourceError
                # cannot accidentally commit the source/guard rows installed
                # earlier in this activation transaction.
                raise ResourceError(
                    "event-history admission guard cannot activate while an unresolved "
                    "pending operation lacks protected-admission history"
                ) from exc
            raise AssertionError("history guard rejection function returned")

    async def _decode_scoped_events(
        self,
        pg: PostgresSession,
        rows: list[dict[str, Any]],
    ) -> tuple[ScopedHistoryEvent, ...]:
        if not rows:
            return ()
        event_ids = [cast(str, row["provider_event_id"]) for row in rows]
        membership_limit = len(rows) * self._max_scopes_per_event
        memberships = await (
            await pg.execute(
                """
                SELECT provider_event_id, scope, scope_sequence
                FROM governance_event_scopes
                WHERE provider_event_id = ANY(%s)
                ORDER BY provider_event_id, scope
                LIMIT %s
                """,
                (event_ids, membership_limit + 1),
            )
        ).fetchall()
        if len(memberships) > membership_limit:
            raise ResourceError("persisted event exceeds the scope-cardinality bound")
        scope_sequences: dict[str, dict[str, int]] = {event_id: {} for event_id in event_ids}
        for member in memberships:
            scope_sequences[cast(str, member["provider_event_id"])][
                cast(str, member["scope"])
            ] = int(member["scope_sequence"])

        max_facts_per_event = max(
            1,
            max(
                (
                    sum(1 for kind, _name in self._allowed_fact_types if kind == event_kind)
                    for event_kind in self._allowed_event_kinds
                ),
                default=0,
            ),
        )
        fact_limit = len(rows) * max_facts_per_event
        fact_rows = await (
            await pg.execute(
                """
                SELECT
                    provider_event_id,
                    fact_name,
                    fact_type,
                    bool_value,
                    int_value,
                    string_value
                FROM governance_event_facts
                WHERE provider_event_id = ANY(%s)
                ORDER BY provider_event_id, fact_name
                LIMIT %s
                """,
                (event_ids, fact_limit + 1),
            )
        ).fetchall()
        if len(fact_rows) > fact_limit:
            raise ResourceError("persisted event exceeds the fact-cardinality bound")
        facts: dict[str, dict[str, EventFactValue]] = {event_id: {} for event_id in event_ids}
        for fact_row in fact_rows:
            event_id = cast(str, fact_row["provider_event_id"])
            fact_name = cast(str, fact_row["fact_name"])
            facts[event_id][fact_name] = _decode_fact(fact_row)

        decoded: list[ScopedHistoryEvent] = []
        for row in rows:
            event_id = cast(str, row["provider_event_id"])
            sequences = scope_sequences[event_id]
            if not sequences:
                raise ResourceError("persisted event has no scope membership")
            draft = GovernanceEventDraft(
                deduplication_key=cast(str, row["deduplication_key"]),
                schema_version=int(row["schema_version"]),
                event_kind=cast(str, row["event_kind"]),
                lifecycle_slot=LifecycleSlot(cast(str, row["lifecycle_slot"])),
                operation_id=cast(str, row["operation_id"]),
                attempt_id=cast(str, row["attempt_id"]),
                idempotency_key=cast(str, row["idempotency_key"]),
                logical_request_id=cast(str, row["logical_request_id"]),
                principal_id=cast(str, row["principal_id"]),
                action=cast(str, row["action"]),
                recorded_at=cast(datetime, row["recorded_at"]),
                observed_at=cast(datetime | None, row["observed_at"]),
                outcome=EventOutcome(cast(str, row["outcome"])),
                facts=facts[event_id],
                producer_id=cast(str, row["producer_id"]),
                source_id=cast(str, row["source_id"]),
                source_version=cast(str, row["source_version"]),
            )
            self._validate_draft(draft)
            if draft.payload_digest != row["payload_digest"]:
                raise ResourceError("persisted event payload digest is inconsistent")
            decoded.append(
                ScopedHistoryEvent(
                    event=draft.with_storage_identity(
                        provider_event_id=event_id,
                        scope_sequences=sequences,
                    ),
                    scope_sequence=int(row["scope_sequence"]),
                    scope_version=int(row["scope_version"]),
                )
            )
        return tuple(decoded)

    async def _snapshot_context(
        self,
        pg: PostgresSession,
        scope: str,
        cutoff: int,
    ) -> tuple[HistoryScopeState, int]:
        state = await self._scope_state(pg, scope)
        if cutoff > state.high_watermark:
            raise ResourceError(
                f"event cutoff {cutoff} exceeds scope high-watermark {state.high_watermark}"
            )
        if state.retained_baseline_sequence != 0:
            # A checkpoint digest preserves continuity and detects drift, but it
            # cannot prove a count, sum, absence, or distinct-count result.
            raise ResourceError(
                "raw event prefix is unavailable and no predicate-sufficient checkpoint exists"
            )
        if cutoff == 0:
            return state, 0
        row = await self._fetchone(
            pg,
            """
            SELECT scope_version
            FROM governance_event_scopes
            WHERE scope = %s AND scope_sequence = %s
            """,
            (scope, cutoff),
        )
        return state, int(row["scope_version"])

    async def _scope_state(self, pg: PostgresSession, scope: str) -> HistoryScopeState:
        row = await (
            await pg.execute(
                """
                SELECT
                    scope_version,
                    last_sequence,
                    retained_baseline_sequence,
                    retained_baseline_version,
                    checkpoint_digest
                FROM governance_history_scopes
                WHERE scope = %s
                """,
                (scope,),
            )
        ).fetchone()
        if row is None:
            return HistoryScopeState(scope=scope, version=0, high_watermark=0)
        return HistoryScopeState(
            scope=scope,
            version=int(row["scope_version"]),
            high_watermark=int(row["last_sequence"]),
            retained_baseline_sequence=int(row["retained_baseline_sequence"]),
            retained_baseline_version=int(row["retained_baseline_version"]),
            checkpoint_digest=cast(str | None, row["checkpoint_digest"]),
        )

    def _validate_draft(self, draft: GovernanceEventDraft) -> None:
        if type(draft) is not GovernanceEventDraft:
            raise ResourceError("event-history append requires a GovernanceEventDraft")
        if draft.event_kind not in self._allowed_event_kinds:
            raise ResourceError(f"event kind {draft.event_kind!r} is not allowed by this store")
        if draft.payload_digest != draft.compute_payload_digest():
            raise ResourceError("event payload digest does not match its semantic content")
        for fact_name, value in draft.facts.items():
            expected = self._allowed_fact_types.get((draft.event_kind, fact_name))
            actual = _fact_type(value)
            if expected is None:
                raise ResourceError(
                    f"fact {fact_name!r} is not allowlisted for event kind {draft.event_kind!r}"
                )
            if actual is not expected:
                raise ResourceError(
                    f"fact {fact_name!r} has type {actual.value}, expected {expected.value}"
                )

    def _validate_query(
        self,
        session: PostgresSession,
        scope: str,
        event_kind: str,
        window: Duration,
        anchor: datetime,
        cutoff: int,
    ) -> tuple[PostgresSession, datetime]:
        pg = _as_session(session)
        canonical_scope(scope)
        if event_kind not in self._allowed_event_kinds:
            raise ResourceError(f"event kind {event_kind!r} is not allowed by this store")
        _positive_duration(window, "event-history query window")
        if window.seconds > self._max_window.seconds:
            raise ResourceError("event-history query window exceeds the configured maximum")
        if type(anchor) is not datetime or anchor.tzinfo is None or anchor.utcoffset() is None:
            raise ResourceError("event-history query anchor must be timezone-aware")
        if type(cutoff) is not int or not 0 <= cutoff <= _MAX_SIGNED_64:
            raise ResourceError("event-history event cutoff must be a non-negative integer")
        return pg, anchor.astimezone(UTC)

    def _require_fact(self, event_kind: str, fact_name: str, required: TypeName) -> None:
        if self._allowed_fact_types.get((event_kind, fact_name)) is not required:
            raise ResourceError(
                f"{event_kind!r}.{fact_name} is not an allowlisted {required.value} fact"
            )

    @staticmethod
    async def _fetchone(
        pg: PostgresSession,
        query: QueryNoTemplate,
        params: Params | None = None,
    ) -> dict[str, Any]:
        row = await (await pg.execute(query, params)).fetchone()
        if row is None:
            raise ResourceError("event-history storage invariant is missing")
        return row


def _as_session(session: object) -> PostgresSession:
    if not isinstance(session, PostgresSession):
        raise ResourceError(
            "event history requires the exact governed PostgreSQL resource session"
        )
    return session


def _bounded_identity(value: object, field_name: str, *, maximum: int = 255) -> str:
    if not (
        type(value) is str
        and 0 < len(value) <= maximum
        and value.strip() == value
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    ):
        raise ValueError(f"{field_name} must be a canonical identity")
    return value


def _positive_duration(value: object, field_name: str) -> Duration:
    if type(value) is not Duration or type(value.seconds) is not int or value.seconds <= 0:
        raise ResourceError(f"{field_name} must be a positive Duration")
    if value.seconds > _MAX_SIGNED_64:
        raise ResourceError(f"{field_name} exceeds signed 64-bit storage")
    return value


def _ordered_scopes(scopes: object) -> tuple[str, ...]:
    if type(scopes) is not frozenset or not scopes:
        raise ResourceError("an event must declare at least one history scope")
    for scope in scopes:
        try:
            canonical_scope(scope)
        except (TypeError, ValueError) as exc:
            raise ResourceError("event history received a malformed scope") from exc
    return tuple(sorted(cast(frozenset[str], scopes)))


def _fact_type(value: EventFactValue) -> TypeName:
    if type(value) is bool:
        return TypeName.BOOL
    if type(value) is int:
        return TypeName.INT
    if type(value) is str:
        return TypeName.STRING
    if type(value) is Duration:
        return TypeName.DURATION
    raise ResourceError("event fact has an unsupported type")


def _fact_columns(
    value: EventFactValue,
) -> tuple[TypeName, bool | None, int | None, str | None]:
    fact_type = _fact_type(value)
    if fact_type is TypeName.BOOL:
        return fact_type, cast(bool, value), None, None
    if fact_type is TypeName.INT:
        return fact_type, None, cast(int, value), None
    if fact_type is TypeName.STRING:
        return fact_type, None, None, cast(str, value)
    return fact_type, None, cast(Duration, value).seconds, None


def _decode_fact(row: Mapping[str, Any]) -> EventFactValue:
    fact_type = TypeName(cast(str, row["fact_type"]))
    if fact_type is TypeName.BOOL:
        return cast(bool, row["bool_value"])
    if fact_type is TypeName.INT:
        return int(row["int_value"])
    if fact_type is TypeName.STRING:
        return cast(str, row["string_value"])
    if fact_type is TypeName.DURATION:
        return Duration(int(row["int_value"]))
    raise ResourceError("persisted event fact has an unsupported type")


def _source_binding(
    history_id: object,
    provider_identity: object,
) -> _HistorySourceBinding:
    try:
        bounded_history_id = _bounded_identity(history_id, "event-history source id")
    except ValueError as exc:
        raise ResourceError(str(exc)) from exc
    if type(provider_identity) is not ProviderIdentity:
        raise ResourceError("event-history source requires an exact ProviderIdentity")
    return _HistorySourceBinding(
        history_id=bounded_history_id,
        provider_identity=provider_identity,
    )


def _ordered_admission_guards(
    guards: object,
) -> tuple[HistoryAdmissionGuard, ...]:
    if type(guards) is not tuple or any(
        type(guard) is not HistoryAdmissionGuard for guard in guards
    ):
        raise ResourceError(
            "event-history admission guards must be a tuple of HistoryAdmissionGuard values"
        )
    ordered = tuple(
        sorted(
            cast(tuple[HistoryAdmissionGuard, ...], guards),
            key=lambda item: item.governed_action,
        )
    )
    actions = tuple(guard.governed_action for guard in ordered)
    if len(actions) != len(set(actions)):
        raise ResourceError("event-history admission guards contain a duplicate action")
    return ordered


def _decode_source_completeness(row: Mapping[str, Any]) -> HistorySourceCompleteness:
    try:
        identity = ProviderIdentity(
            provider_id=cast(str, row["provider_id"]),
            implementation_version=cast(str, row["implementation_version"]),
            configuration_version=cast(str, row["configuration_version"]),
        )
        return HistorySourceCompleteness(
            history_id=cast(str, row["history_id"]),
            provider_identity=identity,
            complete_since=cast(datetime, row["complete_since"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ResourceError("event-history source completeness marker is malformed") from exc


def _storage_digest(draft: GovernanceEventDraft, scopes: tuple[str, ...]) -> str:
    encoded = json.dumps(
        {
            "payload_digest": draft.payload_digest,
            "scopes": scopes,
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _migration_lock_key(value: str) -> int:
    digest = hashlib.blake2b(value.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=True)


def _query_result(
    value: Scalar,
    scope: str,
    version: int,
    anchor: datetime,
    cutoff: int,
    state: HistoryScopeState,
    candidate_count: int,
) -> HistoryQueryResult:
    return HistoryQueryResult(
        value=value,
        scope=scope,
        scope_version=version,
        anchor=anchor,
        event_cutoff=cutoff,
        scope_high_watermark=state.high_watermark,
        candidate_count=candidate_count,
    )


_COUNT_QUERY = """
    WITH candidates AS MATERIALIZED (
        SELECT 1 AS fact_value
        FROM governance_event_scopes AS member
        WHERE member.scope = %s
          AND member.event_kind = %s
          AND member.scope_sequence <= %s
          AND member.recorded_at > %s
          AND member.recorded_at <= %s
        ORDER BY member.scope_sequence
        LIMIT %s
    )
    SELECT
        COUNT(*)::bigint AS candidate_count,
        COUNT(*)::bigint AS value
    FROM candidates
"""

_DISTINCT_COUNT_QUERY = """
    WITH candidates AS MATERIALIZED (
        SELECT fact.string_value AS fact_value
        FROM governance_event_scopes AS member
        JOIN governance_event_facts AS fact
          ON fact.provider_event_id = member.provider_event_id
         AND fact.fact_name = %s
         AND fact.fact_type = 'String'
        WHERE member.scope = %s
          AND member.event_kind = %s
          AND member.scope_sequence <= %s
          AND member.recorded_at > %s
          AND member.recorded_at <= %s
        ORDER BY member.scope_sequence
        LIMIT %s
    )
    SELECT
        COUNT(*)::bigint AS candidate_count,
        COUNT(DISTINCT fact_value)::bigint AS value
    FROM candidates
"""

_SUM_QUERY = """
    WITH candidates AS MATERIALIZED (
        SELECT fact.int_value AS fact_value
        FROM governance_event_scopes AS member
        JOIN governance_event_facts AS fact
          ON fact.provider_event_id = member.provider_event_id
         AND fact.fact_name = %s
         AND fact.fact_type = 'Int'
        WHERE member.scope = %s
          AND member.event_kind = %s
          AND member.scope_sequence <= %s
          AND member.recorded_at > %s
          AND member.recorded_at <= %s
        ORDER BY member.scope_sequence
        LIMIT %s
    )
    SELECT
        COUNT(*)::bigint AS candidate_count,
        COALESCE(SUM(fact_value), 0) AS value
    FROM candidates
"""

_EVENT_HISTORY_DDL = (
    """
    CREATE TABLE IF NOT EXISTS governance_event_history_sources (
        provider_id TEXT PRIMARY KEY,
        history_id TEXT NOT NULL UNIQUE,
        implementation_version TEXT NOT NULL,
        configuration_version TEXT NOT NULL,
        complete_since TIMESTAMPTZ NOT NULL,
        stored_at TIMESTAMPTZ NOT NULL DEFAULT transaction_timestamp()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS governance_event_history_admission_guards (
        governed_action TEXT PRIMARY KEY,
        provider_id TEXT NOT NULL
            REFERENCES governance_event_history_sources(provider_id) ON DELETE RESTRICT,
        protected_admission_event_kind TEXT NOT NULL,
        review_resolution_event_kinds TEXT[] NOT NULL
            CHECK (cardinality(review_resolution_event_kinds) > 0),
        source_id TEXT NOT NULL,
        source_version TEXT NOT NULL,
        activated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS governance_events (
        provider_event_id TEXT PRIMARY KEY,
        producer_id TEXT NOT NULL,
        deduplication_key TEXT NOT NULL,
        payload_digest TEXT NOT NULL
            CHECK (payload_digest ~ '^[0-9a-f]{64}$'),
        storage_digest TEXT NOT NULL
            CHECK (storage_digest ~ '^[0-9a-f]{64}$'),
        schema_version BIGINT NOT NULL CHECK (schema_version > 0),
        event_kind TEXT NOT NULL,
        lifecycle_slot TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        attempt_id TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        logical_request_id TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        action TEXT NOT NULL,
        recorded_at TIMESTAMPTZ NOT NULL,
        observed_at TIMESTAMPTZ,
        outcome TEXT NOT NULL,
        source_id TEXT NOT NULL,
        source_version TEXT NOT NULL,
        recording_xact_id TEXT NOT NULL DEFAULT (pg_current_xact_id()::text),
        stored_at TIMESTAMPTZ NOT NULL DEFAULT transaction_timestamp(),
        UNIQUE (producer_id, deduplication_key)
    )
    """,
    """
    ALTER TABLE governance_events
    ADD COLUMN IF NOT EXISTS recording_xact_id TEXT NOT NULL
        DEFAULT ('legacy:' || pg_current_xact_id()::text)
    """,
    """
    ALTER TABLE governance_events
    ALTER COLUMN recording_xact_id SET DEFAULT (pg_current_xact_id()::text)
    """,
    """
    CREATE TABLE IF NOT EXISTS governance_history_scopes (
        scope TEXT PRIMARY KEY,
        scope_version BIGINT NOT NULL CHECK (scope_version >= 0),
        last_sequence BIGINT NOT NULL CHECK (last_sequence >= 0),
        retained_baseline_sequence BIGINT NOT NULL DEFAULT 0
            CHECK (retained_baseline_sequence >= 0),
        retained_baseline_version BIGINT NOT NULL DEFAULT 0
            CHECK (retained_baseline_version >= 0),
        retained_from TIMESTAMPTZ,
        checkpoint_through_sequence BIGINT NOT NULL DEFAULT 0
            CHECK (checkpoint_through_sequence >= 0),
        checkpoint_digest TEXT
            CHECK (checkpoint_digest IS NULL OR checkpoint_digest ~ '^[0-9a-f]{64}$'),
        CHECK (retained_baseline_sequence <= last_sequence),
        CHECK (retained_baseline_version <= scope_version),
        CHECK (checkpoint_through_sequence <= last_sequence)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS governance_event_scopes (
        provider_event_id TEXT NOT NULL
            REFERENCES governance_events(provider_event_id) ON DELETE RESTRICT,
        scope TEXT NOT NULL
            REFERENCES governance_history_scopes(scope) ON DELETE RESTRICT,
        scope_sequence BIGINT NOT NULL CHECK (scope_sequence > 0),
        scope_version BIGINT NOT NULL CHECK (scope_version > 0),
        event_kind TEXT NOT NULL,
        recorded_at TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (provider_event_id, scope),
        UNIQUE (scope, scope_sequence),
        UNIQUE (scope, scope_version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS governance_event_facts (
        provider_event_id TEXT NOT NULL
            REFERENCES governance_events(provider_event_id) ON DELETE RESTRICT,
        fact_name TEXT NOT NULL,
        fact_type TEXT NOT NULL CHECK (fact_type IN ('Bool', 'Int', 'String', 'Duration')),
        bool_value BOOLEAN,
        int_value BIGINT,
        string_value TEXT,
        PRIMARY KEY (provider_event_id, fact_name),
        CHECK (num_nonnulls(bool_value, int_value, string_value) = 1),
        CHECK (
            (fact_type = 'Bool' AND bool_value IS NOT NULL)
            OR (fact_type IN ('Int', 'Duration') AND int_value IS NOT NULL)
            OR (fact_type = 'String' AND string_value IS NOT NULL)
        ),
        CHECK (fact_type <> 'Duration' OR int_value >= 0)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_governance_event_scope_history
    ON governance_event_scopes(scope, event_kind, recorded_at, scope_sequence)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_governance_events_operation
    ON governance_events(operation_id, recorded_at, provider_event_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_governance_events_idempotency
    ON governance_events(producer_id, principal_id, idempotency_key)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_governance_events_logical_request
    ON governance_events(logical_request_id, recorded_at, provider_event_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_governance_events_admission_guard
    ON governance_events(
        recording_xact_id,
        producer_id,
        source_id,
        source_version,
        action,
        operation_id,
        principal_id,
        idempotency_key,
        event_kind
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_governance_event_facts_string
    ON governance_event_facts(fact_name, string_value, provider_event_id)
    WHERE fact_type = 'String'
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_governance_event_facts_integer
    ON governance_event_facts(fact_name, int_value, provider_event_id)
    WHERE fact_type IN ('Int', 'Duration')
    """,
    """
    CREATE OR REPLACE FUNCTION masugate_reject_governance_event_mutation()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $function$
    BEGIN
        RAISE EXCEPTION 'governance event history is immutable'
            USING ERRCODE = '55000';
    END
    $function$
    """,
    """
    CREATE OR REPLACE FUNCTION masugate_stamp_governance_event_xact()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $function$
    BEGIN
        NEW.recording_xact_id := pg_current_xact_id()::text;
        RETURN NEW;
    END
    $function$
    """,
    """
    CREATE OR REPLACE FUNCTION masugate_require_history_admission()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $function$
    DECLARE
        record_action TEXT;
        guard governance_event_history_admission_guards%ROWTYPE;
        current_xact_id TEXT;
        resolves_pending BOOLEAN;
    BEGIN
        record_action := NEW.record_json ->> 'action';
        IF record_action IS NULL THEN
            IF EXISTS (SELECT 1 FROM governance_event_history_admission_guards) THEN
                RAISE EXCEPTION
                    'governance record has no action under an active history guard'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END IF;

        SELECT * INTO guard
        FROM governance_event_history_admission_guards
        WHERE governed_action = record_action;
        IF NOT FOUND THEN
            RETURN NEW;
        END IF;

        current_xact_id := pg_current_xact_id()::text;
        IF TG_TABLE_NAME = 'pending_operations' THEN
            IF NOT EXISTS (
                SELECT 1
                FROM governance_events AS event
                JOIN governance_event_history_sources AS source
                  ON source.provider_id = guard.provider_id
                WHERE event.recording_xact_id = current_xact_id
                  AND event.producer_id = guard.provider_id
                  AND event.source_id = guard.source_id
                  AND event.source_version = guard.source_version
                  AND event.event_kind = guard.protected_admission_event_kind
                  AND event.lifecycle_slot = 'protected-admission'
                  AND event.action = record_action
                  AND event.operation_id = NEW.operation_id
                  AND event.principal_id = NEW.principal_id
                  AND event.idempotency_key = NEW.idempotency_key
                  AND event.stored_at >= source.complete_since
            ) THEN
                RAISE EXCEPTION
                    'pending governance record lacks its same-transaction protected-admission event'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END IF;

        SELECT EXISTS (
            SELECT 1
            FROM pending_operations AS pending
            WHERE pending.operation_id = NEW.operation_id
              AND pending.principal_id = NEW.principal_id
              AND pending.idempotency_key = NEW.idempotency_key
        ) INTO resolves_pending;

        IF resolves_pending THEN
            IF NOT EXISTS (
                SELECT 1
                FROM governance_events AS event
                JOIN governance_event_history_sources AS source
                  ON source.provider_id = guard.provider_id
                WHERE event.producer_id = guard.provider_id
                  AND event.source_id = guard.source_id
                  AND event.source_version = guard.source_version
                  AND event.event_kind = guard.protected_admission_event_kind
                  AND event.lifecycle_slot = 'protected-admission'
                  AND event.action = record_action
                  AND event.operation_id = NEW.operation_id
                  AND event.principal_id = NEW.principal_id
                  AND event.idempotency_key = NEW.idempotency_key
                  AND event.stored_at >= source.complete_since
            ) OR NOT EXISTS (
                SELECT 1
                FROM governance_events AS event
                WHERE event.recording_xact_id = current_xact_id
                  AND event.producer_id = guard.provider_id
                  AND event.source_id = guard.source_id
                  AND event.source_version = guard.source_version
                  AND event.event_kind = ANY(guard.review_resolution_event_kinds)
                  AND event.lifecycle_slot = 'review-resolution'
                  AND event.action = record_action
                  AND event.operation_id = NEW.operation_id
                  AND event.principal_id = NEW.principal_id
                  AND event.idempotency_key = NEW.idempotency_key
            ) THEN
                RAISE EXCEPTION
                    'resolved terminal record lacks admission or current review-resolution event'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END IF;

        IF NOT EXISTS (
            SELECT 1
            FROM governance_events AS event
            JOIN governance_event_history_sources AS source
              ON source.provider_id = guard.provider_id
            WHERE event.recording_xact_id = current_xact_id
              AND event.producer_id = guard.provider_id
              AND event.source_id = guard.source_id
              AND event.source_version = guard.source_version
              AND event.event_kind = guard.protected_admission_event_kind
              AND event.lifecycle_slot = 'protected-admission'
              AND event.action = record_action
              AND event.operation_id = NEW.operation_id
              AND event.principal_id = NEW.principal_id
              AND event.idempotency_key = NEW.idempotency_key
              AND event.stored_at >= source.complete_since
        ) THEN
            RAISE EXCEPTION
                'terminal governance record lacks its same-transaction protected-admission event'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END
    $function$
    """,
    """
    CREATE OR REPLACE FUNCTION masugate_reject_history_guard_activation()
    RETURNS void
    LANGUAGE plpgsql
    AS $function$
    BEGIN
        RAISE EXCEPTION
            'event-history guard activation found uncovered pending work'
            USING ERRCODE = '23514';
    END
    $function$
    """,
    """
    DO $block$
    BEGIN
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'governance_event_history_sources_immutable'
              AND tgrelid = 'governance_event_history_sources'::regclass
              AND NOT tgisinternal
        ) THEN
            CREATE TRIGGER governance_event_history_sources_immutable
            BEFORE UPDATE OR DELETE ON governance_event_history_sources
            FOR EACH ROW EXECUTE FUNCTION masugate_reject_governance_event_mutation();
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'governance_event_history_admission_guards_immutable'
              AND tgrelid = 'governance_event_history_admission_guards'::regclass
              AND NOT tgisinternal
        ) THEN
            CREATE TRIGGER governance_event_history_admission_guards_immutable
            BEFORE UPDATE OR DELETE ON governance_event_history_admission_guards
            FOR EACH ROW EXECUTE FUNCTION masugate_reject_governance_event_mutation();
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'governance_events_immutable'
              AND tgrelid = 'governance_events'::regclass
              AND NOT tgisinternal
        ) THEN
            CREATE TRIGGER governance_events_immutable
            BEFORE UPDATE OR DELETE ON governance_events
            FOR EACH ROW EXECUTE FUNCTION masugate_reject_governance_event_mutation();
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'governance_events_stamp_recording_xact'
              AND tgrelid = 'governance_events'::regclass
              AND NOT tgisinternal
        ) THEN
            CREATE TRIGGER governance_events_stamp_recording_xact
            BEFORE INSERT ON governance_events
            FOR EACH ROW EXECUTE FUNCTION masugate_stamp_governance_event_xact();
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'governance_event_scopes_immutable'
              AND tgrelid = 'governance_event_scopes'::regclass
              AND NOT tgisinternal
        ) THEN
            CREATE TRIGGER governance_event_scopes_immutable
            BEFORE UPDATE OR DELETE ON governance_event_scopes
            FOR EACH ROW EXECUTE FUNCTION masugate_reject_governance_event_mutation();
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'governance_event_facts_immutable'
              AND tgrelid = 'governance_event_facts'::regclass
              AND NOT tgisinternal
        ) THEN
            CREATE TRIGGER governance_event_facts_immutable
            BEFORE UPDATE OR DELETE ON governance_event_facts
            FOR EACH ROW EXECUTE FUNCTION masugate_reject_governance_event_mutation();
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'operations_require_governance_history_admission'
              AND tgrelid = 'operations'::regclass
              AND NOT tgisinternal
        ) THEN
            CREATE CONSTRAINT TRIGGER operations_require_governance_history_admission
            AFTER INSERT ON operations
            DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION masugate_require_history_admission();
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgname = 'pending_operations_require_governance_history_admission'
              AND tgrelid = 'pending_operations'::regclass
              AND NOT tgisinternal
        ) THEN
            CREATE CONSTRAINT TRIGGER pending_operations_require_governance_history_admission
            AFTER INSERT ON pending_operations
            DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION masugate_require_history_admission();
        END IF;
    END
    $block$
    """,
)
