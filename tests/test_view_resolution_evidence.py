from __future__ import annotations

from datetime import UTC, datetime

import pytest

from masugate.contracts import (
    ContractRegistry,
    EffectContract,
    GovernanceViewContract,
    ViewResolution,
)
from masugate.language import PolicyCompiler, parse_policy
from masugate.model import (
    ActionRequest,
    ConsistencyGuarantee,
    DecisionEffect,
    Duration,
    PolicyDecision,
    Principal,
    ResourceFootprint,
    Scalar,
    TypeName,
    ViewRead,
)
from masugate.policy import AsyncPolicyRuntime, PolicyRuntime, PolicySet, _combine
from masugate.providers.operational_limits import (
    _decision_from_payload as operational_decision_from_payload,
)
from masugate.providers.operational_limits import (
    _decision_payload as operational_decision_payload,
)
from masugate.providers.spend import _decision_from_payload as spend_decision_from_payload
from masugate.providers.spend import _decision_payload as spend_decision_payload
from masugate.resources.postgres import _decode_decision, _encode_decision

POLICY = """
policy history_guard on transfer {
  deny too_many when
    history.transfer_attempt_count(principal.team, 10m) >= 5;
  allow otherwise;
}
"""


def _runtime(*, asynchronous: bool) -> PolicyRuntime | AsyncPolicyRuntime:
    registry = ContractRegistry()

    async def async_resolver(
        session: object,
        arguments: tuple[Scalar | Duration, ...],
        scope: str,
    ) -> ViewResolution:
        del session, arguments, scope
        return _resolution()

    def sync_resolver(
        session: object,
        arguments: tuple[Scalar | Duration, ...],
        scope: str,
    ) -> ViewResolution:
        del session, arguments, scope
        return _resolution()

    registry.register_view(
        GovernanceViewContract(
            name="history.transfer_attempt_count",
            argument_types=(TypeName.STRING, TypeName.DURATION),
            return_type=TypeName.INT,
            owner="event-history",
            consistency="scoped-policy-state",
            max_latency_ms=1_000,
            bounded=True,
            scope_resolver=lambda arguments: f"history:attempts:{arguments[0]}",
            resolver=async_resolver if asynchronous else sync_resolver,
        )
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
            footprint_resolver=lambda request: ResourceFootprint(),
            executor=lambda session, request: {},
        )
    )
    policies = PolicySet()
    policies.add(
        PolicyCompiler(registry, {"team": TypeName.STRING}).compile(parse_policy(POLICY))
    )
    runtime_type = AsyncPolicyRuntime if asynchronous else PolicyRuntime
    return runtime_type(registry, policies)


def _resolution() -> ViewResolution:
    return ViewResolution(
        value=5,
        version=7,
        evidence={
            "provider_id": "event-history",
            "query_spec": "transfer-attempt-count-v1",
            "evaluation_anchor": "2026-08-25T16:00:00+00:00",
            "event_cutoff": 42,
        },
    )


def _request() -> ActionRequest:
    return ActionRequest(
        operation_id="operation-1",
        principal=Principal("alice", {"team": "research"}),
        action="transfer",
        arguments={"receiver_id": "vendor", "amount_cents": 5000},
        idempotency_key="request-1",
        timestamp=datetime.now(UTC),
    )


def test_sync_policy_runtime_retains_provider_view_evidence() -> None:
    decision = _runtime(asynchronous=False).evaluate(_request(), object())

    assert decision.rule_id == "too_many"
    assert decision.reads[0].value == 5
    assert decision.reads[0].version == 7
    assert dict(decision.reads[0].evidence) == dict(_resolution().evidence)


@pytest.mark.asyncio
async def test_async_policy_runtime_retains_provider_view_evidence() -> None:
    runtime = _runtime(asynchronous=True)
    assert isinstance(runtime, AsyncPolicyRuntime)

    decision = await runtime.aevaluate(_request(), object())

    assert decision.rule_id == "too_many"
    assert decision.reads[0].evidence["event_cutoff"] == 42


def test_view_resolution_detaches_evidence_from_caller() -> None:
    evidence = {"nested": {"cutoffs": [1, 2]}}
    resolution = ViewResolution(value=True, version=1, evidence=evidence)

    nested = evidence["nested"]
    assert isinstance(nested, dict)
    cutoffs = nested["cutoffs"]
    assert isinstance(cutoffs, list)
    cutoffs.append(3)

    assert resolution.evidence == {"nested": {"cutoffs": [1, 2]}}


@pytest.mark.parametrize("version", [-1, True, 1.0])
def test_view_resolution_rejects_invalid_versions(version: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        ViewResolution(value=1, version=version)  # type: ignore[arg-type]


def test_all_durable_decision_codecs_round_trip_optional_view_evidence() -> None:
    decision = _runtime(asynchronous=False).evaluate(_request(), object())

    postgres = _decode_decision(_encode_decision(decision))
    spend = spend_decision_from_payload(spend_decision_payload(decision))
    operational = operational_decision_from_payload(operational_decision_payload(decision))

    for decoded in (postgres, spend, operational):
        assert decoded.reads[0].evidence == decision.reads[0].evidence
        assert decoded.reads[0].arguments == decision.reads[0].arguments
        assert type(decoded.reads[0].arguments[1]) is Duration

    postgres_payload = _encode_decision(decision)
    encoded_reads = postgres_payload["reads"]
    assert isinstance(encoded_reads, list)
    encoded_read = encoded_reads[0]
    assert isinstance(encoded_read, dict)
    assert encoded_read["arguments"] == ["research", {"duration_seconds": 600}]


def test_legacy_view_read_encoding_does_not_add_empty_evidence() -> None:
    read = ViewRead(
        function="legacy.value",
        arguments=(),
        value=1,
        scope="legacy:scope",
        version=1,
        latency_ms=0.1,
    )

    encoded = _encode_decision(
        _runtime(asynchronous=False).evaluate(_request(), object())
    )
    encoded_reads = encoded["reads"]
    assert isinstance(encoded_reads, list)
    encoded_read = encoded_reads[0]
    assert isinstance(encoded_read, dict)
    assert "evidence" in encoded_read

    legacy = _encode_decision(
        PolicyDecision(
            effect=DecisionEffect.ALLOW,
            policy_id="legacy",
            rule_id="otherwise",
            reason="default",
            reads=(read,),
        )
    )
    legacy_reads = legacy["reads"]
    assert isinstance(legacy_reads, list)
    legacy_read = legacy_reads[0]
    assert isinstance(legacy_read, dict)
    assert "evidence" not in legacy_read


def test_combiner_keeps_distinct_temporal_queries_on_one_scope_version() -> None:
    common = {
        "function": "history.transfer_attempt_count",
        "value": 2,
        "scope": "history:attempts:research",
        "version": 9,
        "latency_ms": 0.1,
    }
    five_minutes = ViewRead(
        arguments=("research", Duration(300)),
        evidence={"evaluation_anchor": "2026-08-25T16:00:00+00:00", "event_cutoff": 9},
        **common,
    )
    one_hour = ViewRead(
        arguments=("research", Duration(3_600)),
        evidence={"evaluation_anchor": "2026-08-25T16:00:00+00:00", "event_cutoff": 9},
        **common,
    )
    newer_anchor = ViewRead(
        arguments=("research", Duration(300)),
        evidence={"evaluation_anchor": "2026-08-25T16:01:00+00:00", "event_cutoff": 9},
        **common,
    )
    exact_duplicate = ViewRead(
        arguments=five_minutes.arguments,
        evidence=five_minutes.evidence,
        **{**common, "latency_ms": 99.0},
    )

    combined = _combine(
        [
            PolicyDecision(
                effect=DecisionEffect.ALLOW,
                policy_id="first",
                rule_id="otherwise",
                reason="default",
                reads=(five_minutes, one_hour),
            ),
            PolicyDecision(
                effect=DecisionEffect.ALLOW,
                policy_id="second",
                rule_id="otherwise",
                reason="default",
                reads=(newer_anchor, exact_duplicate),
            ),
        ]
    )

    assert combined.reads == (five_minutes, one_hour, newer_anchor)
