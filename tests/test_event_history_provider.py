"""Focused tests for the concrete PostgreSQL event-history provider bridge."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import cast

import pytest

from masugate.contracts import (
    ContractRegistry,
    EffectContract,
    ProviderIdentity,
    ViewResolution,
)
from masugate.coordinator import AsyncGovernedCoordinator
from masugate.language import PolicyCompiler, parse_policy
from masugate.model import (
    ActionRequest,
    ConsistencyGuarantee,
    DecisionEffect,
    Duration,
    MasuGateMode,
    OperationResult,
    OperationStatus,
    PendingOperation,
    PolicyDecision,
    Principal,
    ResourceFootprint,
    TypeName,
    ViewRead,
    request_binding_digest,
)
from masugate.policy import AsyncPolicyRuntime, PolicySet
from masugate.principals import PrincipalRegistry
from masugate.provider_assembly import CoordinationDomain, LifecycleRecord, LifecycleSlot
from masugate.providers.event_history import (
    BOUND_APPROVAL_EVENT_KIND,
    TRANSFER_ADMISSION_EVENT_KIND,
    EventOutcome,
)
from masugate.providers.event_history.provider import (
    AUTHORIZATION_DECISION_EVENT_KIND,
    EVENT_HISTORY_MODULE_ID,
    PENDING_CREATED_EVENT_KIND,
    RESERVATION_CREATED_EVENT_KIND,
    REVIEW_RESOLUTION_EVENT_KIND,
    TERMINAL_DECISION_EVENT_KIND,
    TRANSACTIONAL_EFFECT_EVENT_KIND,
    EventHistoryProvider,
    EventHistoryProviderConfig,
    EventHistoryProviderError,
    bound_approval_scope,
    transfer_attempt_scope,
    transfer_operation_scope,
)
from masugate.resources.postgres import PostgresSession
from masugate.resources.postgres_event_history import (
    EventAppendResult,
    HistoryAdmissionGuard,
    HistoryQueryResult,
    HistoryScopeState,
    HistorySourceCompleteness,
    PostgresEventHistoryStore,
    ScopedHistoryEvent,
    ScopedHistoryPrefix,
)

_NOW = datetime(2026, 8, 25, 15, 0, tzinfo=UTC)


class _Connection:
    async def execute(self, *_args: object, **_kwargs: object) -> None:
        raise AssertionError("the fake store must not execute SQL")


class _Resource:
    def __init__(self) -> None:
        self.opened_sessions = 0

    @asynccontextmanager
    async def open_session(self, *, write: bool) -> AsyncIterator[PostgresSession]:
        del write
        self.opened_sessions += 1
        yield PostgresSession(cast(object, _Connection()), certified_now=_NOW)


class _CoordinatorResource(_Resource):
    def __init__(self) -> None:
        super().__init__()
        self.results: dict[tuple[str, str], OperationResult] = {}
        self.pending: dict[str, PendingOperation] = {}
        self.pending_results: dict[tuple[str, str], OperationResult] = {}
        self.resolved_pending: dict[str, OperationResult] = {}
        self.recorded_requests: list[ActionRequest] = []
        self.locked_scopes: list[frozenset[str]] = []
        self.evaluation_tick = 0
        self.current_now = _NOW

    @asynccontextmanager
    async def open_session(self, *, write: bool) -> AsyncIterator[PostgresSession]:
        del write
        self.opened_sessions += 1
        yield PostgresSession(cast(object, _Connection()))

    async def acquire_scoped_locks(
        self,
        session: object,
        scopes: frozenset[str],
    ) -> float:
        del session
        self.locked_scopes.append(scopes)
        return 0.0

    async def certify_admission(self, session: object) -> datetime:
        assert isinstance(session, PostgresSession)
        session.certified_now = self.current_now
        session.certified_evaluation_now = None
        return self.current_now

    async def certify_authorization_evaluation(self, session: object) -> datetime:
        assert isinstance(session, PostgresSession)
        self.evaluation_tick += 1
        admission = session.certified_now or self.current_now
        certified = admission + timedelta(seconds=self.evaluation_tick)
        session.certified_evaluation_now = certified
        return certified

    async def load_result(
        self,
        session: object,
        request: ActionRequest,
    ) -> OperationResult | None:
        del session
        return self.results.get((request.principal.id, request.idempotency_key))

    async def record_result(
        self,
        session: object,
        request: ActionRequest,
        result: OperationResult,
        mode: object,
    ) -> None:
        del session, mode
        self.recorded_requests.append(request)
        self.results[(request.principal.id, request.idempotency_key)] = result

    async def load_pending_operation(
        self,
        session: object,
        pending_id: str,
    ) -> PendingOperation | None:
        del session
        return self.pending.get(pending_id)

    async def load_pending_result(
        self,
        session: object,
        request: ActionRequest,
    ) -> OperationResult | None:
        del session
        return self.pending_results.get((request.principal.id, request.idempotency_key))

    async def load_resolved_pending_result(
        self,
        session: object,
        pending_id: str,
    ) -> OperationResult | None:
        del session
        return self.resolved_pending.get(pending_id)

    async def record_pending_operation(
        self,
        session: object,
        request: ActionRequest,
        result: OperationResult,
        mode: MasuGateMode,
    ) -> None:
        del session
        assert result.pending_id is not None
        self.pending[result.pending_id] = PendingOperation(
            pending_id=result.pending_id,
            request=request,
            decision=result.decision,
            mode=mode,
            reservation_id=result.reservation_id,
            resolution_plan=result.resolution_plan,
            reservation_safety_certificate_digest=(result.reservation_safety_certificate_digest),
            reservation_entitlement_digest=result.reservation_entitlement_digest,
            authorization_evaluations=result.authorization_evaluations,
        )
        self.pending_results[(request.principal.id, request.idempotency_key)] = result

    async def resolve_pending_operation(
        self,
        session: object,
        pending_id: str,
        result: OperationResult,
        evidence: dict[str, object],
    ) -> None:
        del session, evidence
        pending = self.pending.pop(pending_id)
        self.pending_results.pop(
            (pending.request.principal.id, pending.request.idempotency_key),
            None,
        )
        self.resolved_pending[pending_id] = result


class _MemoryStore(PostgresEventHistoryStore):
    """Narrow test double preserving the concrete store API and result types."""

    def __init__(self) -> None:
        self.drafts = []
        self.initialized_with: PostgresSession | None = None
        self.initialized_guards: tuple[HistoryAdmissionGuard, ...] = ()
        self._events: dict[str, list[ScopedHistoryEvent]] = defaultdict(list)
        self.drop_first_on_replay = False
        self.trace: list[str] = []
        self.complete_since = _NOW - timedelta(days=1)

    async def initialize(self, session: PostgresSession) -> None:
        self.initialized_with = session

    async def initialize_source(
        self,
        session: PostgresSession,
        *,
        history_id: str,
        provider_identity: ProviderIdentity,
        admission_guards: tuple[HistoryAdmissionGuard, ...] = (),
    ) -> HistorySourceCompleteness:
        del session
        assert type(provider_identity) is ProviderIdentity
        assert all(type(guard) is HistoryAdmissionGuard for guard in admission_guards)
        self.initialized_guards = admission_guards
        return HistorySourceCompleteness(
            history_id,
            provider_identity,
            self.complete_since,
        )

    async def source_completeness(
        self,
        session: PostgresSession,
        *,
        history_id: str,
        provider_identity: ProviderIdentity,
    ) -> HistorySourceCompleteness:
        return await self.initialize_source(
            session,
            history_id=history_id,
            provider_identity=provider_identity,
        )

    async def append(
        self,
        session: PostgresSession,
        draft: object,
        scopes: frozenset[str],
    ) -> EventAppendResult:
        del session
        from masugate.providers.event_history import GovernanceEventDraft

        assert type(draft) is GovernanceEventDraft
        self.drafts.append(draft)
        self.trace.append(f"append:{draft.event_kind}")
        event_number = len(self.drafts)
        sequences = {scope: len(self._events[scope]) + 1 for scope in sorted(scopes)}
        event = draft.with_storage_identity(
            provider_event_id=f"event-{event_number}",
            scope_sequences=sequences,
        )
        versions: dict[str, int] = {}
        for scope, sequence in sequences.items():
            versions[scope] = sequence
            self._events[scope].append(
                ScopedHistoryEvent(event, scope_sequence=sequence, scope_version=sequence)
            )
        return EventAppendResult(event, True, versions)

    async def scope_state(
        self,
        session: PostgresSession,
        scope: str,
    ) -> HistoryScopeState:
        del session
        high = len(self._events[scope])
        return HistoryScopeState(scope, version=high, high_watermark=high)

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
        del session
        self.trace.append("resolve:count")
        events = self._matching(scope, event_kind, window, anchor, cutoff)
        return self._result(len(events), scope, anchor, cutoff, len(events))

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
        del session
        events = self._matching(scope, event_kind, window, anchor, cutoff)
        value = len({item.event.facts[fact_name] for item in events})
        return self._result(value, scope, anchor, cutoff, len(events))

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
        del session
        events = self._matching(scope, event_kind, window, anchor, cutoff)
        return self._result(bool(events), scope, anchor, cutoff, len(events))

    async def load_scoped_prefix(
        self,
        session: PostgresSession,
        *,
        scope: str,
        through_cutoff: int,
        after_sequence: int = 0,
    ) -> ScopedHistoryPrefix:
        del session
        self.trace.append("resolve:prefix")
        events = tuple(
            item
            for item in self._events[scope]
            if after_sequence < item.scope_sequence <= through_cutoff
        )
        if self.drop_first_on_replay:
            events = events[1:]
        return ScopedHistoryPrefix(
            scope,
            after_sequence,
            through_cutoff,
            len(self._events[scope]),
            events,
        )

    def _matching(
        self,
        scope: str,
        event_kind: str,
        window: Duration,
        anchor: datetime,
        cutoff: int,
    ) -> tuple[ScopedHistoryEvent, ...]:
        lower = anchor.timestamp() - window.seconds
        return tuple(
            item
            for item in self._events[scope]
            if item.scope_sequence <= cutoff
            and item.event.event_kind == event_kind
            and lower < item.event.recorded_at.timestamp() <= anchor.timestamp()
        )

    def _result(
        self,
        value: bool | int,
        scope: str,
        anchor: datetime,
        cutoff: int,
        candidate_count: int,
    ) -> HistoryQueryResult:
        return HistoryQueryResult(
            value,
            scope,
            cutoff,
            anchor,
            cutoff,
            len(self._events[scope]),
            candidate_count,
        )


def _provider(
    resource: _Resource | None = None,
    *,
    max_events_scanned: int = 100,
) -> tuple[EventHistoryProvider, _MemoryStore, CoordinationDomain]:
    resource = _Resource() if resource is None else resource
    domain = CoordinationDomain("domain.v1", "config.v1", "scope.v1", resource)
    store = _MemoryStore()
    provider = EventHistoryProvider(
        domain,
        config=EventHistoryProviderConfig(
            maximum_window=Duration(3_600),
            retention=Duration(10_800),
            replay_horizon=Duration(7_200),
            max_events_scanned=max_events_scanned,
            maximum_result=max_events_scanned,
            max_latency_ms=100,
        ),
        store=store,
    )
    return provider, store, domain


def _session() -> PostgresSession:
    return PostgresSession(
        cast(object, _Connection()),
        certified_now=_NOW,
        certified_evaluation_now=_NOW,
    )


def _request(
    suffix: str = "1",
    *,
    receiver_id: str = "bob",
    amount_cents: int = 10,
) -> ActionRequest:
    return ActionRequest(
        operation_id=f"operation-{suffix}",
        principal=Principal("alice", {"team": "research"}),
        action="transfer",
        arguments={"receiver_id": receiver_id, "amount_cents": amount_cents},
        idempotency_key=f"idempotency-{suffix}",
        timestamp=_NOW,
    )


def _history_policy_coordinator(
    resource: _CoordinatorResource,
    provider: EventHistoryProvider,
    policy_source: str,
    *,
    view_names: frozenset[str],
) -> AsyncGovernedCoordinator:
    """Compile one executable example against the real fixed view contracts."""

    registry = ContractRegistry()
    views_by_name = {view.name: view for view in provider.views}
    for view_name in sorted(view_names):
        registry.register_view(views_by_name[view_name])
    registry.register_effect(
        EffectContract(
            action="transfer",
            argument_types={
                "receiver_id": TypeName.STRING,
                "amount_cents": TypeName.INT,
            },
            owner="test-ledger",
            required_guarantee=ConsistencyGuarantee.POLICY_STATE_SERIALIZABLE,
            footprint_resolver=lambda request: ResourceFootprint(
                writes=frozenset({f"effect:{request.principal.id}"})
            ),
            executor=lambda session, request: {
                "amount_cents": request.arguments["amount_cents"],
                "receiver_id": request.arguments["receiver_id"],
            },
        )
    )
    policies = PolicySet()
    policies.add(
        PolicyCompiler(registry, {"team": TypeName.STRING}).compile(
            parse_policy(policy_source)
        )
    )
    return AsyncGovernedCoordinator(
        registry,
        AsyncPolicyRuntime(registry, policies),
        resource,
        PrincipalRegistry({"alice": {"team": "research"}}),
        lifecycle_recorders=(provider.lifecycle_recorder,),
    )


def _record(
    provider: EventHistoryProvider,
    slot: LifecycleSlot,
    transition: str,
    *,
    decision: PolicyDecision | None = None,
    result: OperationResult | None = None,
    payload: dict[str, bool | str] | None = None,
) -> LifecycleRecord:
    request = _request()
    return LifecycleRecord(
        transition_id=f"lifecycle:{transition}",
        slot=slot,
        request=request,
        occurred_at=_NOW,
        write_scopes=provider.lifecycle_scopes(request),
        decision=decision,
        result=result,
        payload={} if payload is None else payload,
    )


def _decision(effect: DecisionEffect) -> PolicyDecision:
    return PolicyDecision(effect, "policy", "rule", "test decision")


async def _attempt_view_read(
    provider: EventHistoryProvider,
    session: PostgresSession,
) -> ViewRead:
    await provider.record_lifecycle(
        session,
        _record(provider, LifecycleSlot.PROTECTED_ADMISSION, "view-read-admission"),
    )
    view = next(
        contract for contract in provider.views if contract.name == "history.transfer_attempt_count"
    )
    arguments = ("research", Duration(60))
    scope = view.scope_resolver(arguments)
    resolution = await view.resolver(session, arguments, scope)
    assert type(resolution) is ViewResolution
    return ViewRead(
        function=view.name,
        arguments=arguments,
        value=resolution.value,
        scope=scope,
        version=resolution.version,
        latency_ms=1.0,
        evidence=resolution.evidence,
    )


def test_provider_binds_fixed_contracts_to_the_exact_coordination_domain() -> None:
    provider, store, domain = _provider()

    module = provider.provider_module()

    assert module.module_id == EVENT_HISTORY_MODULE_ID
    assert module.domain is domain
    assert module.domain.resource is domain.resource
    assert module.lifecycle_recorders == (provider.lifecycle_recorder,)
    assert provider.lifecycle_recorder.resource is domain.resource
    assert len(provider.views) == 3
    assert {view.name for view in provider.views} == {
        "history.transfer_attempt_count",
        "history.recent_bound_approval",
        "history.distinct_transfer_receivers",
    }
    assert store is provider.store
    assert provider.provider_module(frozenset()).views == ()
    one_view = provider.provider_module(frozenset({"history.transfer_attempt_count"}))
    assert tuple(view.name for view in one_view.views) == ("history.transfer_attempt_count",)
    with pytest.raises(EventHistoryProviderError, match="unknown views"):
        provider.provider_module(frozenset({"history.arbitrary_query"}))


async def test_initialize_uses_the_supplied_session_without_opening_a_transaction() -> None:
    provider, store, _domain = _provider()
    session = _session()

    await provider.initialize(session)

    assert store.initialized_with is session
    assert len(store.initialized_guards) == 1
    guard = store.initialized_guards[0]
    assert guard.governed_action == "transfer"
    assert guard.protected_admission_event_kind == TRANSFER_ADMISSION_EVENT_KIND
    assert guard.review_resolution_event_kinds == tuple(
        sorted({BOUND_APPROVAL_EVENT_KIND, REVIEW_RESOLUTION_EVENT_KIND})
    )
    with pytest.raises(EventHistoryProviderError, match="exact governed PostgreSQL"):
        await provider.initialize(cast(PostgresSession, object()))

    resource = cast(_Resource, provider.provider_module().domain.resource)
    await provider.initialize_resource()
    assert resource.opened_sessions == 1
    assert store.initialized_with is not session


async def test_protected_admission_is_visible_to_both_attempt_views_before_evaluation() -> None:
    provider, store, _domain = _provider()
    session = _session()
    admission = _record(provider, LifecycleSlot.PROTECTED_ADMISSION, "admission")

    await provider.record_lifecycle(session, admission)

    assert len(store.drafts) == 1
    draft = store.drafts[0]
    assert draft.event_kind == TRANSFER_ADMISSION_EVENT_KIND
    assert draft.outcome is EventOutcome.ADMITTED
    assert dict(draft.facts) == {"receiver_id": "bob", "team": "research"}
    attempt_scope = transfer_attempt_scope("research")
    count_view = next(
        view for view in provider.views if view.name == "history.transfer_attempt_count"
    )
    distinct_view = next(
        view for view in provider.views if view.name == "history.distinct_transfer_receivers"
    )
    assert count_view.scope_resolver(("research", Duration(60))) == attempt_scope
    assert distinct_view.scope_resolver(("research", Duration(60))) == attempt_scope

    count = await count_view.resolver(session, ("research", Duration(60)), attempt_scope)
    distinct = await distinct_view.resolver(session, ("research", Duration(60)), attempt_scope)

    assert type(count) is ViewResolution and count.value == 1 and count.version == 1
    assert type(distinct) is ViewResolution and distinct.value == 1
    assert count.evidence["event_cutoff"] == 1


async def test_lifecycle_mapping_is_fixed_minimal_and_approval_is_explicit() -> None:
    provider, store, _domain = _provider()
    session = _session()
    allow = _decision(DecisionEffect.ALLOW)
    escalate = _decision(DecisionEffect.ESCALATE)
    pending = OperationResult(
        "operation-1",
        escalate,
        False,
        status=OperationStatus.PENDING,
        pending_id="pending-1",
    )
    committed = OperationResult("operation-1", allow, True, status=OperationStatus.COMMITTED)
    records = (
        _record(provider, LifecycleSlot.PROTECTED_ADMISSION, "admission"),
        _record(
            provider,
            LifecycleSlot.AUTHORIZATION_DECISION,
            "authorization",
            decision=allow,
        ),
        _record(
            provider,
            LifecycleSlot.RESERVATION_CREATED,
            "reservation",
            payload={"reservation_id": "reservation-1"},
        ),
        _record(
            provider,
            LifecycleSlot.PENDING_CREATED,
            "pending",
            decision=escalate,
            result=pending,
        ),
        _record(
            provider,
            LifecycleSlot.TRANSACTIONAL_EFFECT,
            "effect",
            decision=allow,
            payload={"untrusted-effect-detail": "must-not-be-recorded"},
        ),
        _record(
            provider,
            LifecycleSlot.REVIEW_RESOLUTION,
            "approved-review",
            payload={"approved": True, "pending_id": "pending-1"},
        ),
        _record(
            provider,
            LifecycleSlot.REVIEW_RESOLUTION,
            "rejected-review",
            payload={"approved": False, "pending_id": "pending-1"},
        ),
        _record(
            provider,
            LifecycleSlot.TERMINAL_DECISION,
            "terminal",
            decision=allow,
            result=committed,
        ),
    )
    for record in records:
        await provider.record_lifecycle(session, record)

    assert [draft.event_kind for draft in store.drafts] == [
        TRANSFER_ADMISSION_EVENT_KIND,
        AUTHORIZATION_DECISION_EVENT_KIND,
        RESERVATION_CREATED_EVENT_KIND,
        PENDING_CREATED_EVENT_KIND,
        TRANSACTIONAL_EFFECT_EVENT_KIND,
        BOUND_APPROVAL_EVENT_KIND,
        REVIEW_RESOLUTION_EVENT_KIND,
        TERMINAL_DECISION_EVENT_KIND,
    ]
    approved = store.drafts[5]
    rejected = store.drafts[6]
    assert approved.outcome is EventOutcome.ALLOWED
    assert dict(approved.facts) == {
        "principal_id": "alice",
        "request_digest": request_binding_digest(_request()),
    }
    assert rejected.outcome is EventOutcome.DENIED
    assert dict(rejected.facts) == {"pending_id": "pending-1"}
    assert dict(store.drafts[1].facts) == {}
    assert dict(store.drafts[4].facts) == {}
    assert dict(store.drafts[7].facts) == {}
    bound_contract = next(
        contract
        for contract in provider.event_contracts
        if contract.name == BOUND_APPROVAL_EVENT_KIND
    )
    assert bound_contract.allowed_outcomes == frozenset({EventOutcome.ALLOWED})


def test_scope_layout_is_unambiguous_and_event_writes_stay_predeclared() -> None:
    provider, _store, _domain = _provider()
    request = _request()
    digest = request_binding_digest(request)
    scopes = provider.lifecycle_scopes(request)

    assert scopes == frozenset(
        {
            transfer_attempt_scope("research"),
            bound_approval_scope("alice", digest),
            transfer_operation_scope("operation-1"),
        }
    )
    assert bound_approval_scope("ab", "0" * 64) != bound_approval_scope("a", "b" * 64)
    assert transfer_attempt_scope("research") != transfer_attempt_scope("research-2")


async def test_replay_uses_complete_scoped_prefix_and_rejects_omission_or_tampering() -> None:
    provider, store, _domain = _provider()
    session = _session()
    await provider.record_lifecycle(
        session, _record(provider, LifecycleSlot.PROTECTED_ADMISSION, "admission")
    )
    await provider.record_lifecycle(
        session, _record(provider, LifecycleSlot.PROTECTED_ADMISSION, "admission-2")
    )
    view = next(
        contract for contract in provider.views if contract.name == "history.transfer_attempt_count"
    )
    arguments = ("research", Duration(60))
    scope = view.scope_resolver(arguments)
    resolution = await view.resolver(session, arguments, scope)
    assert type(resolution) is ViewResolution
    evidence = provider.evidence_from_payload(resolution.evidence)

    assert await provider.validate_replay(session, resolution.evidence)
    with pytest.raises(EventHistoryProviderError, match="does not replay"):
        await provider.validate_replay(session, replace(evidence, value=3))

    store.drop_first_on_replay = True
    with pytest.raises(Exception, match="complete scoped prefix"):
        await provider.validate_replay(session, evidence)


async def test_validate_view_reads_binds_and_replays_every_generic_read() -> None:
    provider, _store, _domain = _provider()
    session = _session()
    read = await _attempt_view_read(provider, session)

    assert await provider.validate_view_reads(session, (read,))
    assert await provider.validate_view_reads(session, iter((read,)))
    assert await provider.validate_view_reads(session, ())


async def test_validate_view_reads_rejects_valid_looking_temporal_mutations() -> None:
    provider, _store, _domain = _provider()
    session = _session()
    read = await _attempt_view_read(provider, session)

    anchor_payload = deepcopy(dict(read.evidence))
    anchor_payload["evaluation_anchor"] = (_NOW - timedelta(minutes=2)).isoformat()
    with pytest.raises(EventHistoryProviderError, match="does not replay"):
        await provider.validate_view_reads(session, (replace(read, evidence=anchor_payload),))

    cutoff_payload = deepcopy(dict(read.evidence))
    cutoff_payload["event_cutoff"] = 0
    cutoff_reference = cast(dict[str, object], cutoff_payload["replay_reference"])
    cutoff_reference["complete_through_sequence"] = 0
    with pytest.raises(EventHistoryProviderError, match="scope version"):
        await provider.validate_view_reads(session, (replace(read, evidence=cutoff_payload),))

    value_payload = deepcopy(dict(read.evidence))
    value_payload["value"] = 2
    with pytest.raises(EventHistoryProviderError, match="value changed"):
        await provider.validate_view_reads(session, (replace(read, evidence=value_payload),))
    with pytest.raises(EventHistoryProviderError, match="value changed"):
        await provider.validate_view_reads(session, (replace(read, value=True),))
    with pytest.raises(EventHistoryProviderError, match="version changed"):
        await provider.validate_view_reads(session, (replace(read, version=True),))

    argument_payload = deepcopy(dict(read.evidence))
    argument_payload["arguments"] = ["another-team", {"duration_seconds": 60}]
    with pytest.raises(EventHistoryProviderError, match="arguments changed"):
        await provider.validate_view_reads(
            session,
            (replace(read, evidence=argument_payload),),
        )


async def test_validate_view_reads_rejects_foreign_missing_and_conflicting_duplicates() -> None:
    provider, _store, _domain = _provider()
    session = _session()
    read = await _attempt_view_read(provider, session)

    with pytest.raises(EventHistoryProviderError, match="not owned"):
        await provider.validate_view_reads(
            session,
            (replace(read, function="ledger.balance"),),
        )
    with pytest.raises(EventHistoryProviderError, match="no provider replay evidence"):
        await provider.validate_view_reads(session, (replace(read, evidence={}),))

    foreign_payload = deepcopy(dict(read.evidence))
    foreign_identity = cast(dict[str, object], foreign_payload["provider_identity"])
    foreign_identity["provider_id"] = "another.event-history"
    with pytest.raises(EventHistoryProviderError, match="provider identity"):
        await provider.validate_view_reads(session, (replace(read, evidence=foreign_payload),))

    later_anchor_payload = deepcopy(dict(read.evidence))
    later_anchor_payload["evaluation_anchor"] = (_NOW + timedelta(seconds=1)).isoformat()
    mutated_duplicate = replace(read, evidence=later_anchor_payload)
    # Both reads independently replay to 1. Their conflicting anchors cannot
    # both describe the same duplicate query observation.
    assert await provider.validate_view_reads(session, (mutated_duplicate,))
    with pytest.raises(EventHistoryProviderError, match="duplicate history query"):
        await provider.validate_view_reads(session, (read, mutated_duplicate))

    class _ViewReadSubclass(ViewRead):
        pass

    subclass = _ViewReadSubclass(
        read.function,
        read.arguments,
        read.value,
        read.scope,
        read.version,
        read.latency_ms,
        read.evidence,
    )
    with pytest.raises(EventHistoryProviderError, match="exact ViewRead"):
        await provider.validate_view_reads(session, (subclass,))


async def test_view_resolution_requires_a_db_certified_complete_window() -> None:
    provider, store, _domain = _provider()
    store.complete_since = _NOW - timedelta(seconds=59)
    session = _session()
    await provider.record_lifecycle(
        session,
        _record(provider, LifecycleSlot.PROTECTED_ADMISSION, "incomplete-window"),
    )
    view = next(
        contract for contract in provider.views if contract.name == "history.transfer_attempt_count"
    )
    arguments = ("research", Duration(60))

    with pytest.raises(EventHistoryProviderError, match="complete recording baseline"):
        await view.resolver(session, arguments, view.scope_resolver(arguments))


@pytest.mark.parametrize(
    ("case", "changes", "query_team"),
    (
        ("foreign-producer", {"producer_id": "foreign.event-history"}, "research"),
        ("foreign-source", {"source_id": "foreign.lifecycle-recorder"}, "research"),
        ("wrong-outcome", {"outcome": EventOutcome.DENIED}, "research"),
        ("wrong-schema", {"schema_version": 2}, "research"),
        (
            "wrong-lifecycle",
            {"lifecycle_slot": LifecycleSlot.AUTHORIZATION_DECISION},
            "research",
        ),
        ("mis-scoped-membership", {}, "another-team"),
    ),
)
async def test_live_views_authenticate_every_event_contract_and_scope(
    case: str,
    changes: dict[str, object],
    query_team: str,
) -> None:
    provider, store, _domain = _provider()
    session = _session()
    await provider.record_lifecycle(
        session,
        _record(provider, LifecycleSlot.PROTECTED_ADMISSION, f"valid-{case}"),
    )
    bad = replace(
        store.drafts[0],
        deduplication_key=f"lifecycle:adversarial-{case}",
        attempt_id=f"lifecycle:adversarial-{case}",
        **changes,
    )
    await store.append(
        session,
        bad,
        frozenset({transfer_attempt_scope(query_team)}),
    )
    view = next(
        contract for contract in provider.views if contract.name == "history.transfer_attempt_count"
    )
    arguments = (query_team, Duration(60))

    with pytest.raises(EventHistoryProviderError, match="event contract"):
        await view.resolver(session, arguments, view.scope_resolver(arguments))


async def test_replay_authenticates_events_before_accepting_a_valid_looking_value() -> None:
    provider, store, _domain = _provider()
    session = _session()
    read = await _attempt_view_read(provider, session)
    bad = replace(
        store.drafts[0],
        deduplication_key="lifecycle:foreign-replay",
        attempt_id="lifecycle:foreign-replay",
        source_id="foreign.lifecycle-recorder",
    )
    await store.append(
        session,
        bad,
        frozenset({transfer_attempt_scope("research")}),
    )
    evidence = deepcopy(dict(read.evidence))
    evidence["event_cutoff"] = 2
    evidence["scope_version"] = 2
    evidence["value"] = 2
    replay_reference = cast(dict[str, object], evidence["replay_reference"])
    replay_reference["complete_through_sequence"] = 2

    with pytest.raises(EventHistoryProviderError, match="authenticated event contract"):
        await provider.validate_replay(session, evidence)


async def test_live_view_rejects_a_skipped_scope_version_before_checkpoint_support() -> None:
    provider, store, _domain = _provider()
    session = _session()
    await provider.record_lifecycle(
        session,
        _record(provider, LifecycleSlot.PROTECTED_ADMISSION, "skipped-version"),
    )
    scope = transfer_attempt_scope("research")
    store._events[scope][0] = replace(store._events[scope][0], scope_version=2)
    view = next(
        contract for contract in provider.views if contract.name == "history.transfer_attempt_count"
    )
    arguments = ("research", Duration(60))

    with pytest.raises(EventHistoryProviderError, match="version must equal its sequence"):
        await view.resolver(session, arguments, view.scope_resolver(arguments))


async def test_view_resolution_never_emits_an_unreplayable_lifetime_cutoff() -> None:
    provider, store, _domain = _provider(max_events_scanned=3)
    session = _session()
    view = next(
        contract for contract in provider.views if contract.name == "history.transfer_attempt_count"
    )
    arguments = ("research", Duration(60))
    scope = view.scope_resolver(arguments)

    for index in range(3):
        await provider.record_lifecycle(
            session,
            _record(
                provider,
                LifecycleSlot.PROTECTED_ADMISSION,
                f"bounded-admission-{index}",
            ),
        )

    at_bound = await view.resolver(session, arguments, scope)
    assert type(at_bound) is ViewResolution
    assert at_bound.value == 3
    assert at_bound.evidence["event_cutoff"] == 3
    completed_queries = store.trace.count("resolve:prefix")

    await provider.record_lifecycle(
        session,
        _record(
            provider,
            LifecycleSlot.PROTECTED_ADMISSION,
            "bounded-admission-overflow",
        ),
    )
    with pytest.raises(EventHistoryProviderError, match="replay cardinality bound"):
        await view.resolver(session, arguments, scope)
    assert store.trace.count("resolve:prefix") == completed_queries


async def test_coordinator_records_current_attempt_before_policy_and_replays_nothing() -> None:
    resource = _CoordinatorResource()
    provider, store, _domain = _provider(resource)
    registry = ContractRegistry()
    registry.register_view(
        next(view for view in provider.views if view.name == "history.transfer_attempt_count")
    )
    registry.register_effect(
        EffectContract(
            action="transfer",
            argument_types={
                "receiver_id": TypeName.STRING,
                "amount_cents": TypeName.INT,
            },
            owner="test-ledger",
            required_guarantee=ConsistencyGuarantee.POLICY_STATE_SERIALIZABLE,
            footprint_resolver=lambda request: ResourceFootprint(
                writes=frozenset({f"effect:{request.principal.id}"})
            ),
            executor=lambda session, request: {"unexpected": True},
        )
    )
    policies = PolicySet()
    policies.add(
        PolicyCompiler(registry, {"team": TypeName.STRING}).compile(
            parse_policy(
                """
                policy current_attempt_guard on transfer {
                  deny current_attempt when
                    history.transfer_attempt_count(principal.team, 1m) >= 1;
                  allow otherwise;
                }
                """
            )
        )
    )
    coordinator = AsyncGovernedCoordinator(
        registry,
        AsyncPolicyRuntime(registry, policies),
        resource,
        PrincipalRegistry({"alice": {"team": "research"}}),
        lifecycle_recorders=(provider.lifecycle_recorder,),
    )

    result = await coordinator.execute(_request())

    assert result.decision.effect is DecisionEffect.DENY
    assert result.decision.rule_id == "current_attempt"
    assert result.decision.reads[0].value == 1
    assert [draft.event_kind for draft in store.drafts] == [
        TRANSFER_ADMISSION_EVENT_KIND,
        AUTHORIZATION_DECISION_EVENT_KIND,
        TERMINAL_DECISION_EVENT_KIND,
    ]
    assert store.trace.index(f"append:{TRANSFER_ADMISSION_EVENT_KIND}") < store.trace.index(
        "resolve:prefix"
    )
    assert store.drafts[0].recorded_at == _NOW
    assert store.drafts[1].recorded_at == _NOW + timedelta(seconds=1)
    assert store.drafts[2].recorded_at == _NOW + timedelta(seconds=2)
    assert provider.lifecycle_scopes(_request()) <= resource.locked_scopes[0]

    replay = await coordinator.execute(_request())

    assert replay.replayed is True
    assert len(store.drafts) == 3


async def test_policy_example_caps_recent_protected_attempts_including_denials() -> None:
    resource = _CoordinatorResource()
    provider, store, _domain = _provider(resource)
    coordinator = _history_policy_coordinator(
        resource,
        provider,
        """
        policy recent_attempt_cap on transfer {
          deny too_many_recent_attempts when
            history.transfer_attempt_count(principal.team, 10m) > 2;
          allow otherwise;
        }
        """,
        view_names=frozenset({"history.transfer_attempt_count"}),
    )

    requests = tuple(_request(str(index)) for index in range(1, 5))
    results = tuple([await coordinator.execute(request) for request in requests])

    assert [result.status for result in results] == [
        OperationStatus.COMMITTED,
        OperationStatus.COMMITTED,
        OperationStatus.DENIED,
        OperationStatus.DENIED,
    ]
    assert [result.decision.reads[0].value for result in results] == [1, 2, 3, 4]
    assert results[2].decision.rule_id == "too_many_recent_attempts"
    assert results[3].decision.rule_id == "too_many_recent_attempts"
    assert sum(
        draft.event_kind == TRANSFER_ADMISSION_EVENT_KIND for draft in store.drafts
    ) == 4

    before_replay = len(store.drafts)
    replay = await coordinator.execute(requests[2])
    assert replay.replayed is True
    assert len(store.drafts) == before_replay


async def test_policy_example_caps_distinct_receivers_in_one_hour() -> None:
    resource = _CoordinatorResource()
    provider, _store, _domain = _provider(resource)
    coordinator = _history_policy_coordinator(
        resource,
        provider,
        """
        policy receiver_diversity_cap on transfer {
          deny too_many_receivers when
            history.distinct_transfer_receivers(principal.team, 1h) > 2;
          allow otherwise;
        }
        """,
        view_names=frozenset({"history.distinct_transfer_receivers"}),
    )

    requests = (
        _request("receiver-1", receiver_id="vendor-a"),
        _request("receiver-2", receiver_id="vendor-a"),
        _request("receiver-3", receiver_id="vendor-b"),
        _request("receiver-4", receiver_id="vendor-c"),
    )
    results = tuple([await coordinator.execute(request) for request in requests])

    assert [result.decision.reads[0].value for result in results] == [1, 1, 2, 3]
    assert [result.status for result in results] == [
        OperationStatus.COMMITTED,
        OperationStatus.COMMITTED,
        OperationStatus.COMMITTED,
        OperationStatus.DENIED,
    ]
    assert results[-1].decision.rule_id == "too_many_receivers"


@pytest.mark.parametrize(
    ("elapsed_seconds", "expected_count", "expected_status"),
    (
        (59, 2, OperationStatus.DENIED),
        (60, 1, OperationStatus.COMMITTED),
    ),
)
async def test_policy_example_uses_open_lower_window_boundary(
    elapsed_seconds: int,
    expected_count: int,
    expected_status: OperationStatus,
) -> None:
    resource = _CoordinatorResource()
    provider, _store, _domain = _provider(resource)
    coordinator = _history_policy_coordinator(
        resource,
        provider,
        """
        policy one_minute_attempt_cap on transfer {
          deny too_many_attempts when
            history.transfer_attempt_count(principal.team, 1m) >= 2;
          allow otherwise;
        }
        """,
        view_names=frozenset({"history.transfer_attempt_count"}),
    )

    first = await coordinator.execute(_request("window-first"))
    assert first.status is OperationStatus.COMMITTED
    assert first.decision.reads[0].value == 1

    resource.current_now = _NOW + timedelta(seconds=elapsed_seconds)
    second = await coordinator.execute(_request("window-second"))

    assert second.decision.reads[0].value == expected_count
    assert second.status is expected_status


async def test_policy_example_requires_recent_approval_for_the_exact_request() -> None:
    resource = _CoordinatorResource()
    provider, store, _domain = _provider(resource)
    coordinator = _history_policy_coordinator(
        resource,
        provider,
        """
        policy request_bound_approval on transfer {
          escalate needs_exact_approval when
            history.recent_bound_approval(
              principal.id,
              request.digest,
              30m
            ) == false;
          allow otherwise;
        }
        """,
        view_names=frozenset({"history.recent_bound_approval"}),
    )
    request_a = _request("approval-a", receiver_id="vendor-a")

    pending_a = await coordinator.execute(request_a)
    assert pending_a.status is OperationStatus.PENDING
    assert pending_a.decision.reads[0].value is False
    assert pending_a.pending_id is not None

    resolved_a = await coordinator.resolve_pending(
        pending_a.pending_id,
        approved=True,
        evidence={"reviewer": "operator"},
    )
    assert resolved_a.status is OperationStatus.COMMITTED
    assert resolved_a.decision.reads[0].value is True
    approval = next(
        draft for draft in store.drafts if draft.event_kind == BOUND_APPROVAL_EVENT_KIND
    )
    assert approval.facts["request_digest"] == request_binding_digest(request_a)

    request_b = _request("approval-b", receiver_id="vendor-a")
    pending_b = await coordinator.execute(request_b)
    assert pending_b.status is OperationStatus.PENDING
    assert pending_b.decision.reads[0].value is False
    assert pending_b.pending_id != pending_a.pending_id

    before_replay = len(store.drafts)
    replay_a = await coordinator.execute(request_a)
    assert replay_a.replayed is True
    assert replay_a.status is OperationStatus.COMMITTED
    assert len(store.drafts) == before_replay


async def test_principal_drift_denial_keeps_review_and_terminal_on_original_request() -> None:
    resource = _CoordinatorResource()
    provider, store, _domain = _provider(resource)
    registry = ContractRegistry()
    registry.register_effect(
        EffectContract(
            action="transfer",
            argument_types={
                "receiver_id": TypeName.STRING,
                "amount_cents": TypeName.INT,
            },
            owner="test-ledger",
            required_guarantee=ConsistencyGuarantee.POLICY_STATE_SERIALIZABLE,
            footprint_resolver=lambda request: ResourceFootprint(
                writes=frozenset({f"effect:{request.principal.id}"})
            ),
            executor=lambda session, request: {"unexpected": True},
        )
    )
    policies = PolicySet()
    policies.add(
        PolicyCompiler(registry, {"team": TypeName.STRING}).compile(
            parse_policy(
                """
                policy human_review on transfer {
                  escalate positive_amount when args.amount_cents > 0;
                  allow otherwise;
                }
                """
            )
        )
    )
    principals = PrincipalRegistry({"alice": {"team": "research"}})
    coordinator = AsyncGovernedCoordinator(
        registry,
        AsyncPolicyRuntime(registry, policies),
        resource,
        principals,
        lifecycle_recorders=(provider.lifecycle_recorder,),
    )

    pending = await coordinator.execute(_request())
    assert pending.status is OperationStatus.PENDING
    assert pending.pending_id is not None
    reviewed_request = resource.pending[pending.pending_id].request
    reviewed_digest = request_binding_digest(reviewed_request)
    principals._principals["alice"] = {"team": "other"}

    resolved = await coordinator.resolve_pending(pending.pending_id, approved=True)

    assert resolved.status is OperationStatus.DENIED
    assert resolved.decision.rule_id == "principal_changed.stale_approval"
    assert resource.recorded_requests[-1].principal.attributes == {"team": "research"}
    review, terminal = store.drafts[-2:]
    assert review.event_kind == BOUND_APPROVAL_EVENT_KIND
    assert terminal.event_kind == TERMINAL_DECISION_EVENT_KIND
    assert review.logical_request_id == reviewed_digest
    assert terminal.logical_request_id == reviewed_digest
    assert review.facts["request_digest"] == reviewed_digest


async def test_writer_rejects_uncertified_time_and_late_scope_derivation() -> None:
    provider, _store, _domain = _provider()
    admission = _record(provider, LifecycleSlot.PROTECTED_ADMISSION, "admission")
    wrong_time = PostgresSession(
        cast(object, _Connection()),
        certified_now=_NOW.replace(minute=1),
    )
    with pytest.raises(EventHistoryProviderError, match="timestamp"):
        await provider.record_lifecycle(wrong_time, admission)

    missing_scope = replace(admission, write_scopes=frozenset({"history:wrong"}))
    with pytest.raises(EventHistoryProviderError, match="undeclared write scope"):
        await provider.record_lifecycle(_session(), missing_scope)


async def test_later_hooks_require_the_immediately_certified_evaluation_time() -> None:
    provider, store, _domain = _provider()
    later = _NOW.replace(minute=1)
    session = PostgresSession(
        cast(object, _Connection()),
        certified_now=_NOW,
        certified_evaluation_now=later,
    )
    authorization = replace(
        _record(
            provider,
            LifecycleSlot.AUTHORIZATION_DECISION,
            "authorization-later",
            decision=_decision(DecisionEffect.ALLOW),
        ),
        occurred_at=later,
    )

    await provider.record_lifecycle(session, authorization)

    assert store.drafts[-1].recorded_at == later
    arbitrary = replace(authorization, transition_id="lifecycle:arbitrary", occurred_at=_NOW)
    with pytest.raises(EventHistoryProviderError, match="certified boundary"):
        await provider.record_lifecycle(session, arbitrary)

    review_at_evaluation_time = replace(
        _record(
            provider,
            LifecycleSlot.REVIEW_RESOLUTION,
            "review-wrong-clock",
            payload={"approved": True, "pending_id": "pending-1"},
        ),
        occurred_at=later,
    )
    with pytest.raises(EventHistoryProviderError, match="certified boundary"):
        await provider.record_lifecycle(session, review_at_evaluation_time)
