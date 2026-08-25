"""Lifecycle-recorder assembly and coordinator atomicity tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import pytest

from masugate.catalog.model import (
    BundleMode,
    EffectRequirement,
    PolicyBundle,
    PolicyCatalog,
    PolicyLayer,
    RequirementResolution,
    ResolutionKind,
)
from masugate.contracts import (
    ContractRegistry,
    EffectContract,
    ProviderIdentity,
    ResourceSession,
)
from masugate.coordinator import AsyncGovernedCoordinator
from masugate.errors import ContractError, RetryableResourceError
from masugate.language import PolicyCompiler, parse_policy
from masugate.model import (
    ActionRequest,
    ConsistencyGuarantee,
    DecisionEffect,
    MasuGateMode,
    OperationResult,
    Principal,
    ResourceFootprint,
    TypeName,
)
from masugate.policy import AsyncPolicyRuntime, PolicySet
from masugate.principals import PrincipalRegistry
from masugate.provider_assembly import (
    CoordinationDomain,
    EffectBinding,
    EffectExecutionPosition,
    GovernanceLifecycleRecorder,
    LifecycleRecord,
    LifecycleSlot,
    ProviderModule,
    assemble_provider_domain,
)

_NOW = datetime(2026, 8, 25, 12, 0, tzinfo=UTC)
_IDENTITY = ProviderIdentity(
    provider_id="history-provider",
    implementation_version="history.v1",
    configuration_version="history.test.v1",
)


@dataclass
class _Session:
    number: int
    events: list[LifecycleRecord] = field(default_factory=list)
    result: tuple[ActionRequest, OperationResult] | None = None


class _AtomicResource:
    def __init__(self) -> None:
        self.committed_events: list[tuple[int, LifecycleRecord]] = []
        self.results: dict[tuple[str, str], OperationResult] = {}
        self.trace: list[tuple[str, object]] = []
        self.result_session_numbers: list[int] = []
        self.locked_scopes: list[frozenset[str]] = []
        self._next_session = 0

    @asynccontextmanager
    async def open_session(self, *, write: bool) -> AsyncIterator[ResourceSession]:
        self._next_session += 1
        session = _Session(self._next_session)
        try:
            yield session
        except Exception:
            self.trace.append(("rollback", session.number))
            raise
        else:
            if write:
                self.committed_events.extend(
                    (session.number, event) for event in session.events
                )
                if session.result is not None:
                    request, result = session.result
                    self.results[(request.principal.id, request.idempotency_key)] = result

    async def acquire_scoped_locks(
        self,
        session: ResourceSession,
        scopes: frozenset[str],
    ) -> float:
        session = cast(_Session, session)
        self.trace.append(("locks", (session.number, scopes)))
        self.locked_scopes.append(scopes)
        return 0.0

    async def certify_admission(self, session: ResourceSession) -> datetime:
        session = cast(_Session, session)
        self.trace.append(("certify", session.number))
        return _NOW

    async def load_result(
        self,
        session: ResourceSession,
        request: ActionRequest,
    ) -> OperationResult | None:
        session = cast(_Session, session)
        self.trace.append(("load", session.number))
        return self.results.get((request.principal.id, request.idempotency_key))

    async def record_result(
        self,
        session: ResourceSession,
        request: ActionRequest,
        result: OperationResult,
        mode: MasuGateMode,
    ) -> None:
        del mode
        session = cast(_Session, session)
        self.trace.append(("result", session.number))
        self.result_session_numbers.append(session.number)
        session.result = (request, result)


class _RecorderWriter:
    def __init__(self, resource: _AtomicResource, *, fail_authorization_once: bool = False) -> None:
        self.resource = resource
        self.fail_authorization_once = fail_authorization_once
        self.session_numbers: list[int] = []

    async def __call__(self, session: ResourceSession, record: LifecycleRecord) -> None:
        session = cast(_Session, session)
        self.session_numbers.append(session.number)
        self.resource.trace.append((f"event:{record.slot.value}", session.number))
        session.events.append(record)
        if (
            self.fail_authorization_once
            and record.slot is LifecycleSlot.AUTHORIZATION_DECISION
        ):
            self.fail_authorization_once = False
            raise RetryableResourceError("retry the complete protected transaction")


def _effect(identity: ProviderIdentity | None = None) -> EffectContract:
    return EffectContract(
        action="transfer",
        argument_types={"amount_cents": TypeName.INT},
        owner="history-provider",
        required_guarantee=ConsistencyGuarantee.POLICY_STATE_SERIALIZABLE,
        footprint_resolver=lambda request: ResourceFootprint(
            writes=frozenset({f"effect:{request.principal.id}"})
        ),
        executor=lambda session, request: {"amount_cents": request.arguments["amount_cents"]},
        provider_identity=identity,
    )


def _recorder(
    resource: _AtomicResource,
    domain: CoordinationDomain,
    writer: _RecorderWriter,
) -> GovernanceLifecycleRecorder:
    return GovernanceLifecycleRecorder(
        recorder_id="history.lifecycle.v1",
        owner="history-provider",
        provider_identity=_IDENTITY,
        coordination_domain=domain,
        scope_derivation_id="scope.v1",
        resource=resource,
        actions=frozenset({"transfer"}),
        scope_resolver=lambda request: frozenset(
            {f"history:team:{request.principal.attributes['team']}"}
        ),
        writer=writer,
    )


def _catalog() -> PolicyCatalog:
    effect = EffectRequirement(
        action="transfer",
        argument_types={"amount_cents": TypeName.INT},
        owner="history-provider",
        required_guarantee=ConsistencyGuarantee.POLICY_STATE_SERIALIZABLE,
        consumable_arg=None,
        resolution=RequirementResolution(
            kind=ResolutionKind.PROVIDER,
            capability="history-provider",
        ),
    )
    bundle = PolicyBundle(
        schema_version=1,
        bundle_id="history-test",
        version="1",
        layer=PolicyLayer.OWNER,
        mode=BundleMode.CONFIGURABLE,
        principal_attributes={"team": TypeName.STRING},
        effects=(effect,),
        views=(),
        certified_inputs=(),
        policies=(),
        digest="0" * 64,
        root=Path("."),
    )
    return PolicyCatalog(bundles=(bundle,))


def test_assembly_admits_only_exact_domain_bound_lifecycle_recorders() -> None:
    resource = _AtomicResource()
    domain = CoordinationDomain("domain.v1", "config.v1", "scope.v1", resource)
    writer = _RecorderWriter(resource)
    recorder = _recorder(resource, domain, writer)
    module = ProviderModule(
        module_id="history-provider",
        identity=_IDENTITY,
        domain=domain,
        scope_derivation_id="scope.v1",
        effects=(EffectBinding(_effect(_IDENTITY), EffectExecutionPosition.TRANSACTIONAL),),
        lifecycle_recorders=(recorder,),
    )

    assembly = assemble_provider_domain(_catalog(), (module,))

    assert assembly.lifecycle_recorders_for("transfer") == (recorder,)
    assert assembly.action("transfer").lifecycle_recorder_ids == (recorder.recorder_id,)

    lookalike_domain = CoordinationDomain("domain.v1", "config.v1", "scope.v1", resource)
    foreign_recorder = replace(recorder, coordination_domain=lookalike_domain)
    with pytest.raises(ContractError, match="exact coordination domain"):
        ProviderModule(
            module_id="history-provider",
            identity=_IDENTITY,
            domain=domain,
            scope_derivation_id="scope.v1",
            lifecycle_recorders=(foreign_recorder,),
        )


def _coordinator(
    resource: _AtomicResource,
    recorder: GovernanceLifecycleRecorder,
) -> AsyncGovernedCoordinator:
    registry = ContractRegistry()
    registry.register_effect(_effect())
    policies = PolicySet()
    policy = parse_policy(
        """
        policy deny_positive on transfer {
          deny positive when args.amount_cents > 0;
          allow otherwise;
        }
        """
    )
    policies.add(PolicyCompiler(registry, {"team": TypeName.STRING}).compile(policy))
    return AsyncGovernedCoordinator(
        registry,
        AsyncPolicyRuntime(registry, policies),
        resource,
        PrincipalRegistry({"alice": {"team": "research"}}),
        lifecycle_recorders=(recorder,),
    )


def _request() -> ActionRequest:
    return ActionRequest(
        operation_id="operation-1",
        idempotency_key="idempotency-1",
        principal=Principal(id="alice", attributes={"team": "caller-asserted"}),
        action="transfer",
        arguments={"amount_cents": 1},
    )


async def test_denied_attempt_commits_history_and_exact_replay_appends_nothing() -> None:
    resource = _AtomicResource()
    domain = CoordinationDomain("domain.v1", "config.v1", "scope.v1", resource)
    writer = _RecorderWriter(resource)
    coordinator = _coordinator(resource, _recorder(resource, domain, writer))

    result = await coordinator.execute(_request())

    assert result.decision.effect is DecisionEffect.DENY
    assert [event.slot for _, event in resource.committed_events] == [
        LifecycleSlot.PROTECTED_ADMISSION,
        LifecycleSlot.AUTHORIZATION_DECISION,
        LifecycleSlot.TERMINAL_DECISION,
    ]
    committed_session = resource.committed_events[0][0]
    assert {session for session, _ in resource.committed_events} == {committed_session}
    assert resource.result_session_numbers == [committed_session]
    assert all(
        event.write_scopes == frozenset({"history:team:research"})
        for _, event in resource.committed_events
    )
    assert "history:team:research" in resource.locked_scopes[0]
    first_load = next(index for index, item in enumerate(resource.trace) if item[0] == "load")
    first_attempt = next(
        index
        for index, item in enumerate(resource.trace)
        if item[0] == "event:protected-admission"
    )
    assert first_load < first_attempt

    replay = await coordinator.execute(_request())

    assert replay.replayed is True
    assert len(resource.committed_events) == 3
    assert writer.session_numbers == [committed_session] * 3


async def test_retry_rolls_back_first_attempt_and_commits_exactly_one_attempt() -> None:
    resource = _AtomicResource()
    domain = CoordinationDomain("domain.v1", "config.v1", "scope.v1", resource)
    writer = _RecorderWriter(resource, fail_authorization_once=True)
    coordinator = _coordinator(resource, _recorder(resource, domain, writer))

    result = await coordinator.execute(_request())

    assert result.decision.effect is DecisionEffect.DENY
    assert [event.slot for _, event in resource.committed_events].count(
        LifecycleSlot.PROTECTED_ADMISSION
    ) == 1
    assert [event.slot for _, event in resource.committed_events] == [
        LifecycleSlot.PROTECTED_ADMISSION,
        LifecycleSlot.AUTHORIZATION_DECISION,
        LifecycleSlot.TERMINAL_DECISION,
    ]
    assert any(kind == "rollback" for kind, _ in resource.trace)
    assert len({session for session, _ in resource.committed_events}) == 1
    assert result.metrics.retry_attempts == 1
