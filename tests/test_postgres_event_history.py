"""Focused conformance tests for the same-session PostgreSQL history store."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import cast

import psycopg
import pytest

from masugate.contracts import ProviderIdentity
from masugate.errors import ResourceError
from masugate.model import Duration, TypeName
from masugate.provider_assembly import LifecycleSlot
from masugate.providers.event_history.model import EventOutcome, GovernanceEventDraft
from masugate.resources.postgres import AsyncPostgresLedger, PostgresSession
from masugate.resources.postgres_event_history import (
    _EVENT_HISTORY_DDL,
    HistoryAdmissionGuard,
    PostgresEventHistoryStore,
)

_ATTEMPT = "history.transfer.attempt"
_REVIEW_ALLOWED = "history.transfer.review-allowed"
_REVIEW_DENIED = "history.transfer.review-denied"
_TEAM_SCOPE = "history:transfer-attempts:team:research"
_PRINCIPAL_SCOPE = "history:transfer-attempts:principal:alice"
_HISTORY_ID = "history-source:7a3d25b4894d7e66"
_PROVIDER_IDENTITY = ProviderIdentity(
    provider_id="masugate.event-history",
    implementation_version="event-history-postgres-v1",
    configuration_version="config-v1",
)
_GUARD_SOURCE_ID = "masugate.coordinator"
_GUARD_SOURCE_VERSION = "guard-source-v1"


def _admission_guard() -> HistoryAdmissionGuard:
    return HistoryAdmissionGuard(
        governed_action="transfer",
        protected_admission_event_kind=_ATTEMPT,
        review_resolution_event_kinds=(_REVIEW_ALLOWED, _REVIEW_DENIED),
        source_id=_GUARD_SOURCE_ID,
        source_version=_GUARD_SOURCE_VERSION,
    )


def _guard_store() -> PostgresEventHistoryStore:
    return PostgresEventHistoryStore(
        allowed_event_kinds=frozenset({_ATTEMPT, _REVIEW_ALLOWED, _REVIEW_DENIED}),
        max_window=Duration(60 * 60),
        retention=Duration(24 * 60 * 60),
        max_latency_ms=1_000,
    )


def _store(*, max_events: int = 10_000) -> PostgresEventHistoryStore:
    return PostgresEventHistoryStore(
        allowed_event_kinds=frozenset({_ATTEMPT}),
        allowed_fact_types={
            (_ATTEMPT, "receiver_id"): TypeName.STRING,
            (_ATTEMPT, "amount_cents"): TypeName.INT,
        },
        max_window=Duration(60 * 60),
        retention=Duration(24 * 60 * 60),
        max_events_per_query=max_events,
        max_latency_ms=1_000,
    )


def _draft(
    key: str,
    recorded_at: datetime,
    *,
    receiver: str = "receiver-a",
    amount: int = 100,
) -> GovernanceEventDraft:
    return GovernanceEventDraft(
        deduplication_key=key,
        schema_version=1,
        event_kind=_ATTEMPT,
        lifecycle_slot=LifecycleSlot.PROTECTED_ADMISSION,
        operation_id=f"operation:{key}",
        attempt_id=f"attempt:{key}",
        idempotency_key=f"idempotency:{key}",
        logical_request_id=f"request:{key}",
        principal_id="alice",
        action="transfer",
        recorded_at=recorded_at,
        observed_at=None,
        outcome=EventOutcome.ADMITTED,
        facts={"receiver_id": receiver, "amount_cents": amount},
        producer_id="masugate.event-history",
        source_id="masugate.coordinator",
        source_version="v1",
    )


def _guard_event(
    key: str,
    *,
    operation_id: str,
    principal_id: str = "alice",
    idempotency_key: str | None = None,
    event_kind: str = _ATTEMPT,
    slot: LifecycleSlot = LifecycleSlot.PROTECTED_ADMISSION,
) -> GovernanceEventDraft:
    return GovernanceEventDraft(
        deduplication_key=key,
        schema_version=1,
        event_kind=event_kind,
        lifecycle_slot=slot,
        operation_id=operation_id,
        attempt_id=f"attempt:{key}",
        idempotency_key=idempotency_key or f"idempotency:{key}",
        logical_request_id=f"request:{key}",
        principal_id=principal_id,
        action="transfer",
        recorded_at=datetime.now(UTC),
        observed_at=None,
        outcome=(
            EventOutcome.ADMITTED
            if slot is LifecycleSlot.PROTECTED_ADMISSION
            else EventOutcome.ALLOWED
        ),
        facts={},
        producer_id=_PROVIDER_IDENTITY.provider_id,
        source_id=_GUARD_SOURCE_ID,
        source_version=_GUARD_SOURCE_VERSION,
    )


async def _insert_terminal_record(
    pg: PostgresSession,
    key: str,
    *,
    action: str = "transfer",
) -> None:
    await pg.execute(
        """
        INSERT INTO operations (
            operation_id,
            principal_id,
            idempotency_key,
            record_digest,
            created_at,
            record_json
        )
        VALUES (%s, 'alice', %s, %s, clock_timestamp(), %s)
        """,
        (
            f"operation:{key}",
            f"idempotency:{key}",
            "d" * 64,
            json.dumps({"action": action}),
        ),
    )


async def _insert_pending_record(pg: PostgresSession, key: str) -> None:
    await pg.execute(
        """
        INSERT INTO pending_operations (
            pending_id,
            operation_id,
            principal_id,
            idempotency_key,
            record_digest,
            state,
            created_at,
            record_json
        )
        VALUES (%s, %s, 'alice', %s, %s, 'pending', clock_timestamp(), %s)
        """,
        (
            f"pending:{key}",
            f"operation:{key}",
            f"idempotency:{key}",
            "d" * 64,
            json.dumps({"action": "transfer"}),
        ),
    )


async def _initialize(
    ledger: AsyncPostgresLedger,
    store: PostgresEventHistoryStore,
) -> None:
    async with ledger.open_session(write=True) as session:
        await store.initialize(cast(PostgresSession, session))


def test_store_configuration_requires_bounded_retention_and_allowlisted_facts() -> None:
    with pytest.raises(ValueError, match="retention must cover"):
        PostgresEventHistoryStore(
            allowed_event_kinds=frozenset({_ATTEMPT}),
            max_window=Duration(60),
            retention=Duration(59),
        )
    with pytest.raises(ValueError, match="unregistered event kind"):
        PostgresEventHistoryStore(
            allowed_event_kinds=frozenset({_ATTEMPT}),
            allowed_fact_types={("unregistered", "receiver_id"): TypeName.STRING},
            max_window=Duration(60),
            retention=Duration(60),
        )


def test_admission_guard_is_canonical_and_schema_enforces_commit_boundary() -> None:
    assert _admission_guard().review_resolution_event_kinds == (
        _REVIEW_ALLOWED,
        _REVIEW_DENIED,
    )
    with pytest.raises(ValueError, match="unique and sorted"):
        HistoryAdmissionGuard(
            governed_action="transfer",
            protected_admission_event_kind=_ATTEMPT,
            review_resolution_event_kinds=(_REVIEW_DENIED, _REVIEW_ALLOWED),
            source_id=_GUARD_SOURCE_ID,
            source_version=_GUARD_SOURCE_VERSION,
        )

    ddl = "\n".join(_EVENT_HISTORY_DDL)
    assert "recording_xact_id TEXT NOT NULL" in ddl
    assert "pg_current_xact_id()::text" in ddl
    assert "governance_events_stamp_recording_xact" in ddl
    assert "CREATE CONSTRAINT TRIGGER" in ddl
    assert ddl.count("DEFERRABLE INITIALLY DEFERRED") == 2
    assert "event.recording_xact_id = current_xact_id" in ddl


@pytest.mark.postgres
async def test_source_completeness_is_db_certified_idempotent_and_restart_safe(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _store()
    await _initialize(pg_ledger, store)

    async with pg_ledger.open_session(write=True) as session:
        pg = cast(PostgresSession, session)
        before_row = await (await pg.execute("SELECT clock_timestamp() AS value")).fetchone()
        assert before_row is not None
        first = await store.initialize_source(
            pg,
            history_id=_HISTORY_ID,
            provider_identity=_PROVIDER_IDENTITY,
        )
        exact_retry = await store.initialize_source(
            pg,
            history_id=_HISTORY_ID,
            provider_identity=_PROVIDER_IDENTITY,
        )
        after_row = await (await pg.execute("SELECT clock_timestamp() AS value")).fetchone()
        assert after_row is not None

    assert first == exact_retry
    assert first.history_id == _HISTORY_ID
    assert first.provider_identity == _PROVIDER_IDENTITY
    assert cast(datetime, before_row["value"]) <= first.complete_since
    assert first.complete_since <= cast(datetime, after_row["value"])

    restarted_store = _store()
    async with pg_ledger.open_session(write=False) as session:
        loaded = await restarted_store.source_completeness(
            cast(PostgresSession, session),
            history_id=_HISTORY_ID,
            provider_identity=_PROVIDER_IDENTITY,
        )
    assert loaded == first


@pytest.mark.postgres
async def test_concurrent_source_initialization_preserves_one_immutable_marker(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _store()
    await _initialize(pg_ledger, store)

    async def initialize_once() -> object:
        async with pg_ledger.open_session(write=True) as session:
            return await store.initialize_source(
                cast(PostgresSession, session),
                history_id=_HISTORY_ID,
                provider_identity=_PROVIDER_IDENTITY,
            )

    first, second = await asyncio.gather(initialize_once(), initialize_once())
    assert first == second

    with pytest.raises(psycopg.DatabaseError, match="immutable"):
        async with pg_ledger.open_session(write=True) as session:
            await cast(PostgresSession, session).execute(
                "UPDATE governance_event_history_sources "
                "SET complete_since = clock_timestamp() WHERE provider_id = %s",
                (_PROVIDER_IDENTITY.provider_id,),
            )


@pytest.mark.postgres
async def test_source_completeness_fails_closed_on_missing_or_changed_binding(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _store()
    await _initialize(pg_ledger, store)

    async with pg_ledger.open_session(write=False) as session:
        with pytest.raises(ResourceError, match="marker is missing"):
            await store.source_completeness(
                cast(PostgresSession, session),
                history_id=_HISTORY_ID,
                provider_identity=_PROVIDER_IDENTITY,
            )

    async with pg_ledger.open_session(write=True) as session:
        await store.initialize_source(
            cast(PostgresSession, session),
            history_id=_HISTORY_ID,
            provider_identity=_PROVIDER_IDENTITY,
        )

    changed_config = ProviderIdentity(
        provider_id=_PROVIDER_IDENTITY.provider_id,
        implementation_version=_PROVIDER_IDENTITY.implementation_version,
        configuration_version="config-v2",
    )
    async with pg_ledger.open_session(write=True) as session:
        with pytest.raises(ResourceError, match="source/configuration"):
            await store.initialize_source(
                cast(PostgresSession, session),
                history_id="history-source:changed-config",
                provider_identity=changed_config,
            )

    changed_provider = ProviderIdentity(
        provider_id="masugate.other-event-history",
        implementation_version=_PROVIDER_IDENTITY.implementation_version,
        configuration_version=_PROVIDER_IDENTITY.configuration_version,
    )
    async with pg_ledger.open_session(write=True) as session:
        with pytest.raises(ResourceError, match="source/configuration"):
            await store.initialize_source(
                cast(PostgresSession, session),
                history_id=_HISTORY_ID,
                provider_identity=changed_provider,
            )


@pytest.mark.postgres
async def test_admission_guard_activation_rejects_uncovered_legacy_pending(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _guard_store()
    await _initialize(pg_ledger, store)

    # Installing the schema alone is inert: a disabled/pre-activation process
    # may still persist the records it always did.
    async with pg_ledger.open_session(write=True) as session:
        await _insert_terminal_record(cast(PostgresSession, session), "legacy-terminal")
        await _insert_pending_record(cast(PostgresSession, session), "legacy-pending")

    with pytest.raises(ResourceError, match="cannot activate.*unresolved pending"):
        async with pg_ledger.open_session(write=True) as session:
            await store.initialize_source(
                cast(PostgresSession, session),
                history_id=_HISTORY_ID,
                provider_identity=_PROVIDER_IDENTITY,
                admission_guards=(_admission_guard(),),
            )

    async with pg_ledger.open_session(write=False) as session:
        pg = cast(PostgresSession, session)
        source_count = await (
            await pg.execute("SELECT count(*) AS value FROM governance_event_history_sources")
        ).fetchone()
        guard_count = await (
            await pg.execute(
                "SELECT count(*) AS value "
                "FROM governance_event_history_admission_guards"
            )
        ).fetchone()
    assert source_count is not None and source_count["value"] == 0
    assert guard_count is not None and guard_count["value"] == 0


@pytest.mark.postgres
async def test_admission_guard_activation_blocks_a_recorderless_commit_race(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    marker_inserted = asyncio.Event()
    allow_guard_insert = asyncio.Event()
    writer_started = asyncio.Event()

    class PausingGuardStore(PostgresEventHistoryStore):
        async def _initialize_admission_guard(
            self,
            pg: PostgresSession,
            *,
            provider_id: str,
            guard: HistoryAdmissionGuard,
        ) -> None:
            # initialize_source has assigned complete_since, but neither it nor
            # the guard is visible yet. The activation table locks must bridge
            # exactly this interval.
            marker_inserted.set()
            await allow_guard_insert.wait()
            await super()._initialize_admission_guard(
                pg,
                provider_id=provider_id,
                guard=guard,
            )

    store = PausingGuardStore(
        allowed_event_kinds=frozenset({_ATTEMPT, _REVIEW_ALLOWED, _REVIEW_DENIED}),
        max_window=Duration(60 * 60),
        retention=Duration(24 * 60 * 60),
        max_latency_ms=2_000,
    )
    await _initialize(pg_ledger, store)

    async def activate() -> None:
        async with pg_ledger.open_session(write=True) as session:
            await store.initialize_source(
                cast(PostgresSession, session),
                history_id=_HISTORY_ID,
                provider_identity=_PROVIDER_IDENTITY,
                admission_guards=(_admission_guard(),),
            )

    async def recorderless_writer() -> None:
        async with pg_ledger.open_session(write=True) as session:
            writer_started.set()
            await _insert_terminal_record(cast(PostgresSession, session), "activation-race")

    activation_task = asyncio.create_task(activate())
    await asyncio.wait_for(marker_inserted.wait(), timeout=1)
    writer_task = asyncio.create_task(recorderless_writer())
    await asyncio.wait_for(writer_started.wait(), timeout=1)
    try:
        completed, _pending = await asyncio.wait({writer_task}, timeout=0.05)
        assert not completed
    finally:
        allow_guard_insert.set()

    await activation_task
    with pytest.raises(psycopg.DatabaseError, match="same-transaction protected-admission"):
        await writer_task


@pytest.mark.postgres
async def test_admission_guard_prevents_post_activation_recording_gaps_and_allows_resolution(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _guard_store()
    await _initialize(pg_ledger, store)
    scope = frozenset({"history:guard-test"})

    # No marker means no enforcement, even though the triggers are installed.
    async with pg_ledger.open_session(write=True) as session:
        await _insert_terminal_record(cast(PostgresSession, session), "before-activation")

    async with pg_ledger.open_session(write=True) as session:
        await store.initialize_source(
            cast(PostgresSession, session),
            history_id=_HISTORY_ID,
            provider_identity=_PROVIDER_IDENTITY,
            admission_guards=(_admission_guard(),),
        )

    # An older event, including an exact store replay, cannot be laundered into
    # same-transaction coverage for a newly inserted terminal row.
    stale = _guard_event("stale", operation_id="operation:stale")
    async with pg_ledger.open_session(write=True) as session:
        first = await store.append(cast(PostgresSession, session), stale, scope)
    async with pg_ledger.open_session(write=True) as session:
        replay = await store.append(cast(PostgresSession, session), stale, scope)
    assert first.inserted
    assert not replay.inserted
    with pytest.raises(psycopg.DatabaseError, match="same-transaction protected-admission"):
        async with pg_ledger.open_session(write=True) as session:
            await _insert_terminal_record(cast(PostgresSession, session), "stale")

    with pytest.raises(psycopg.DatabaseError, match="same-transaction protected-admission"):
        async with pg_ledger.open_session(write=True) as session:
            await _insert_pending_record(cast(PostgresSession, session), "missing-pending")

    # Unrelated actions are not silently brought under the transfer guard.
    async with pg_ledger.open_session(write=True) as session:
        await _insert_terminal_record(
            cast(PostgresSession, session),
            "unrelated-action",
            action="archive",
        )

    immediate = _guard_event("immediate", operation_id="operation:immediate")
    async with pg_ledger.open_session(write=True) as session:
        pg = cast(PostgresSession, session)
        await store.append(pg, immediate, scope)
        await _insert_terminal_record(pg, "immediate")

    pending_admission = _guard_event(
        "pending-ok",
        operation_id="operation:pending-ok",
    )
    async with pg_ledger.open_session(write=True) as session:
        pg = cast(PostgresSession, session)
        await store.append(pg, pending_admission, scope)
        await _insert_pending_record(pg, "pending-ok")

    # Resolution is a new protected boundary, not a second transfer attempt.
    # It needs the original admission plus a review event in this transaction.
    with pytest.raises(psycopg.DatabaseError, match="review-resolution"):
        async with pg_ledger.open_session(write=True) as session:
            pg = cast(PostgresSession, session)
            await pg.execute(
                "UPDATE pending_operations SET state = 'resolved' "
                "WHERE pending_id = 'pending:pending-ok'"
            )
            await _insert_terminal_record(pg, "pending-ok")

    review = _guard_event(
        "review-pending-ok",
        operation_id="operation:pending-ok",
        idempotency_key="idempotency:pending-ok",
        event_kind=_REVIEW_ALLOWED,
        slot=LifecycleSlot.REVIEW_RESOLUTION,
    )
    async with pg_ledger.open_session(write=True) as session:
        pg = cast(PostgresSession, session)
        await pg.execute(
            "UPDATE pending_operations SET state = 'resolved' "
            "WHERE pending_id = 'pending:pending-ok'"
        )
        await store.append(pg, review, scope)
        await _insert_terminal_record(pg, "pending-ok")

    async with pg_ledger.open_session(write=False) as session:
        row = await (
            await cast(PostgresSession, session).execute(
                "SELECT state FROM pending_operations "
                "WHERE pending_id = 'pending:pending-ok'"
            )
        ).fetchone()
    assert row is not None and row["state"] == "resolved"


@pytest.mark.postgres
async def test_append_is_multi_scope_monotonic_idempotent_and_fail_closed(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _store()
    await _initialize(pg_ledger, store)
    recorded_at = datetime(2026, 8, 25, 12, tzinfo=UTC)
    scopes = frozenset({_TEAM_SCOPE, _PRINCIPAL_SCOPE})
    first_draft = _draft("one", recorded_at)

    async with pg_ledger.open_session(write=True) as session:
        first = await store.append(cast(PostgresSession, session), first_draft, scopes)
        replay = await store.append(cast(PostgresSession, session), first_draft, scopes)

    assert first.inserted
    assert not replay.inserted
    assert replay.event.provider_event_id == first.event.provider_event_id
    assert dict(first.event.scope_sequences) == {
        _PRINCIPAL_SCOPE: 1,
        _TEAM_SCOPE: 1,
    }
    assert dict(first.scope_versions) == {
        _PRINCIPAL_SCOPE: 1,
        _TEAM_SCOPE: 1,
    }

    async with pg_ledger.open_session(write=True) as session:
        second = await store.append(
            cast(PostgresSession, session),
            _draft("two", recorded_at + timedelta(seconds=1)),
            frozenset({_TEAM_SCOPE}),
        )
    assert second.event.scope_sequences[_TEAM_SCOPE] == 2
    assert second.scope_versions[_TEAM_SCOPE] == 2

    conflicting = _draft("one", recorded_at, receiver="different-receiver")
    async with pg_ledger.open_session(write=True) as session:
        with pytest.raises(ResourceError, match="conflicting content"):
            await store.append(cast(PostgresSession, session), conflicting, scopes)

    async with pg_ledger.open_session(write=False) as session:
        team = await store.scope_state(cast(PostgresSession, session), _TEAM_SCOPE)
        principal = await store.scope_state(cast(PostgresSession, session), _PRINCIPAL_SCOPE)
    assert (team.version, team.high_watermark) == (2, 2)
    assert (principal.version, principal.high_watermark) == (1, 1)


@pytest.mark.postgres
async def test_fixed_queries_use_explicit_anchor_cutoff_and_open_lower_boundary(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _store()
    await _initialize(pg_ledger, store)
    anchor = datetime(2026, 8, 25, 12, tzinfo=UTC)
    instants = (
        anchor - timedelta(hours=1),
        anchor - timedelta(hours=1) + timedelta(microseconds=1),
        anchor,
        anchor + timedelta(microseconds=1),
    )
    receivers = ("outside-lower", "inside-one", "inside-two", "outside-upper")
    amounts = (1, 10, 20, 100)
    async with pg_ledger.open_session(write=True) as session:
        for index, (instant, receiver, amount) in enumerate(
            zip(instants, receivers, amounts, strict=True),
            start=1,
        ):
            await store.append(
                cast(PostgresSession, session),
                _draft(f"boundary-{index}", instant, receiver=receiver, amount=amount),
                frozenset({_TEAM_SCOPE}),
            )

    async with pg_ledger.open_session(write=False) as session:
        pg = cast(PostgresSession, session)
        count = await store.count(
            pg,
            scope=_TEAM_SCOPE,
            event_kind=_ATTEMPT,
            window=Duration(60 * 60),
            anchor=anchor,
            cutoff=4,
        )
        older_prefix = await store.count(
            pg,
            scope=_TEAM_SCOPE,
            event_kind=_ATTEMPT,
            window=Duration(60 * 60),
            anchor=anchor,
            cutoff=2,
        )
        distinct = await store.distinct_count(
            pg,
            scope=_TEAM_SCOPE,
            event_kind=_ATTEMPT,
            fact_name="receiver_id",
            window=Duration(60 * 60),
            anchor=anchor,
            cutoff=4,
        )
        total = await store.sum(
            pg,
            scope=_TEAM_SCOPE,
            event_kind=_ATTEMPT,
            fact_name="amount_cents",
            window=Duration(60 * 60),
            anchor=anchor,
            cutoff=4,
        )
        exists = await store.exists(
            pg,
            scope=_TEAM_SCOPE,
            event_kind=_ATTEMPT,
            window=Duration(60 * 60),
            anchor=anchor,
            cutoff=4,
        )
        prefix = await store.load_scoped_prefix(
            pg,
            scope=_TEAM_SCOPE,
            after_sequence=1,
            through_cutoff=4,
        )

    assert count.value == 2
    assert count.candidate_count == 2
    assert count.scope_version == 4
    assert count.event_cutoff == 4
    assert count.scope_high_watermark == 4
    assert count.anchor == anchor
    assert older_prefix.value == 1
    assert older_prefix.scope_version == 2
    assert older_prefix.scope_high_watermark == 4
    assert distinct.value == 2
    assert total.value == 30
    assert exists.value is True
    assert prefix.scope_high_watermark == 4
    assert [item.scope_sequence for item in prefix.events] == [2, 3, 4]
    assert [item.event.facts["receiver_id"] for item in prefix.events] == [
        "inside-one",
        "inside-two",
        "outside-upper",
    ]


@pytest.mark.postgres
async def test_query_bounds_and_store_allowlist_fail_closed(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _store(max_events=2)
    await _initialize(pg_ledger, store)
    anchor = datetime(2026, 8, 25, 12, tzinfo=UTC)
    async with pg_ledger.open_session(write=True) as session:
        for index in range(3):
            await store.append(
                cast(PostgresSession, session),
                _draft(f"bounded-{index}", anchor - timedelta(seconds=index)),
                frozenset({_TEAM_SCOPE}),
            )

    async with pg_ledger.open_session(write=False) as session:
        pg = cast(PostgresSession, session)
        with pytest.raises(ResourceError, match="positive Duration"):
            await store.count(
                pg,
                scope=_TEAM_SCOPE,
                event_kind=_ATTEMPT,
                window=Duration(0),
                anchor=anchor,
                cutoff=3,
            )
        with pytest.raises(ResourceError, match="configured maximum"):
            await store.count(
                pg,
                scope=_TEAM_SCOPE,
                event_kind=_ATTEMPT,
                window=Duration(60 * 60 + 1),
                anchor=anchor,
                cutoff=3,
            )
        with pytest.raises(ResourceError, match="high-watermark"):
            await store.count(
                pg,
                scope=_TEAM_SCOPE,
                event_kind=_ATTEMPT,
                window=Duration(60),
                anchor=anchor,
                cutoff=4,
            )
        with pytest.raises(ResourceError, match="cardinality bound"):
            await store.count(
                pg,
                scope=_TEAM_SCOPE,
                event_kind=_ATTEMPT,
                window=Duration(60),
                anchor=anchor,
                cutoff=3,
            )
        with pytest.raises(ResourceError, match="cardinality bound"):
            await store.load_scoped_prefix(
                pg,
                scope=_TEAM_SCOPE,
                through_cutoff=3,
            )
        with pytest.raises(ResourceError, match="high-watermark"):
            await store.load_scoped_prefix(
                pg,
                scope=_TEAM_SCOPE,
                through_cutoff=4,
            )
        with pytest.raises(ResourceError, match="allowlisted String"):
            await store.distinct_count(
                pg,
                scope=_TEAM_SCOPE,
                event_kind=_ATTEMPT,
                fact_name="amount_cents",
                window=Duration(60),
                anchor=anchor,
                cutoff=3,
            )


@pytest.mark.postgres
async def test_append_rolls_back_with_owning_transaction_and_rows_are_immutable(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    store = _store()
    await _initialize(pg_ledger, store)
    event = _draft("rollback", datetime(2026, 8, 25, 12, tzinfo=UTC))
    with pytest.raises(RuntimeError, match="force rollback"):
        async with pg_ledger.open_session(write=True) as session:
            await store.append(
                cast(PostgresSession, session), event, frozenset({_TEAM_SCOPE})
            )
            raise RuntimeError("force rollback")

    async with pg_ledger.open_session(write=False) as session:
        state = await store.scope_state(cast(PostgresSession, session), _TEAM_SCOPE)
    assert (state.version, state.high_watermark) == (0, 0)

    async with pg_ledger.open_session(write=True) as session:
        appended = await store.append(
            cast(PostgresSession, session), event, frozenset({_TEAM_SCOPE})
        )
    assert appended.event.scope_sequences[_TEAM_SCOPE] == 1

    with pytest.raises(psycopg.DatabaseError, match="immutable"):
        async with pg_ledger.open_session(write=True) as session:
            await cast(PostgresSession, session).execute(
                "UPDATE governance_events SET outcome = 'failed' "
                "WHERE provider_event_id = %s",
                (appended.event.provider_event_id,),
            )


@pytest.mark.postgres
async def test_store_rejects_a_detached_or_foreign_session(
    pg_ledger: AsyncPostgresLedger,
) -> None:
    del pg_ledger
    store = _store()
    with pytest.raises(ResourceError, match="exact governed PostgreSQL resource session"):
        await store.append(
            cast(PostgresSession, object()),
            _draft("foreign", datetime(2026, 8, 25, 12, tzinfo=UTC)),
            frozenset({_TEAM_SCOPE}),
        )
    with pytest.raises(ResourceError, match="exact governed PostgreSQL resource session"):
        await store.initialize_source(
            cast(PostgresSession, object()),
            history_id=_HISTORY_ID,
            provider_identity=_PROVIDER_IDENTITY,
        )
    with pytest.raises(ResourceError, match="exact governed PostgreSQL resource session"):
        await store.source_completeness(
            cast(PostgresSession, object()),
            history_id=_HISTORY_ID,
            provider_identity=_PROVIDER_IDENTITY,
        )
