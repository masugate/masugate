"""Pure contract tests for the bounded event-history provider surface."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest

from masugate.contracts import ProviderIdentity
from masugate.model import Duration, TypeName
from masugate.provider_assembly import LifecycleSlot
from masugate.providers.event_history import (
    TRANSFER_ADMISSION_EVENT_KIND,
    CurrentEventSemantics,
    DeduplicationModel,
    EventHistoryContractError,
    EventKindContract,
    EventOutcome,
    EventSourceIdentity,
    EventTimeBasis,
    EventTimestampMeaning,
    FactArgumentBinding,
    GovernanceEvent,
    GovernanceEventDraft,
    HistoryEvaluationError,
    HistoryOperation,
    HistoryQuery,
    HistoryReplayReference,
    HistoryViewEvidence,
    HistoryViewSpec,
    IncompleteEvidenceBehavior,
    LateEventBehavior,
    distinct_transfer_receivers_spec,
    evaluate_history_query,
    transfer_attempt_count_spec,
    validate_exact_replay,
)

ANCHOR = datetime(2026, 8, 25, 16, 0, tzinfo=UTC)
SCOPE = "history:transfer-attempts:team:blue"
SOURCE = EventSourceIdentity("masugate.lifecycle", "coordinator", "v1")


def _draft(
    *,
    suffix: str = "1",
    recorded_at: datetime = ANCHOR,
    facts: dict[str, bool | int | str | Duration] | None = None,
    event_kind: str = TRANSFER_ADMISSION_EVENT_KIND,
    lifecycle_slot: LifecycleSlot = LifecycleSlot.PROTECTED_ADMISSION,
    observed_at: datetime | None = None,
    outcome: EventOutcome = EventOutcome.ADMITTED,
    source: EventSourceIdentity = SOURCE,
) -> GovernanceEventDraft:
    return GovernanceEventDraft(
        deduplication_key=f"admission:op-{suffix}",
        schema_version=1,
        event_kind=event_kind,
        lifecycle_slot=lifecycle_slot,
        operation_id=f"op-{suffix}",
        attempt_id=f"attempt-{suffix}",
        idempotency_key=f"idem-{suffix}",
        logical_request_id=f"request-{suffix}",
        principal_id="principal-alice",
        action="transfer.create",
        recorded_at=recorded_at,
        observed_at=observed_at,
        outcome=outcome,
        facts=facts or {"receiver_id": "receiver-a", "team": "blue"},
        producer_id=source.producer_id,
        source_id=source.source_id,
        source_version=source.source_version,
    )


def _event(
    *,
    suffix: str,
    sequence: int,
    recorded_at: datetime,
    receiver_id: str = "receiver-a",
    amount: int | None = None,
    event_kind: str = TRANSFER_ADMISSION_EVENT_KIND,
) -> GovernanceEvent:
    facts: dict[str, bool | int | str | Duration] = {
        "receiver_id": receiver_id,
        "team": "blue",
    }
    if amount is not None:
        facts["amount"] = amount
    return _draft(
        suffix=suffix,
        recorded_at=recorded_at,
        facts=facts,
        event_kind=event_kind,
    ).with_storage_identity(
        provider_event_id=f"event-{suffix}",
        scope_sequences={SCOPE: sequence},
    )


def _attempt_spec(*, maximum_result: int = 20) -> HistoryViewSpec:
    return transfer_attempt_count_spec(
        maximum_window=Duration(3600),
        retention=Duration(7200),
        replay_horizon=Duration(7200),
        max_events_scanned=20,
        maximum_result=maximum_result,
        max_latency_ms=50,
    )


def _attempt_contract() -> EventKindContract:
    return EventKindContract(
        name=TRANSFER_ADMISSION_EVENT_KIND,
        contract_version="v1",
        schema_version=1,
        lifecycle_slot=LifecycleSlot.PROTECTED_ADMISSION,
        timestamp_meaning=EventTimestampMeaning.PROTECTED_ADMISSION,
        timestamp_source_id="coordinated-admission-clock-v1",
        allowed_sources=frozenset({SOURCE}),
        fact_types={"receiver_id": TypeName.STRING, "team": TypeName.STRING},
        optional_facts=frozenset(),
        allowed_outcomes=frozenset({EventOutcome.ADMITTED}),
        deduplication_model=DeduplicationModel.LIFECYCLE_TRANSITION_V1,
        scope_derivation_id="transfer-team-history-v1",
        scope_resolver=lambda event: (f"history:transfer-attempts:team:{event.facts['team']}",),
        maximum_window=Duration(3600),
        retention=Duration(7200),
    )


def test_event_draft_has_canonical_digest_and_detached_typed_facts() -> None:
    facts: dict[str, bool | int | str | Duration] = {
        "team": "blue",
        "receiver_id": "receiver-a",
    }
    first = _draft(facts=facts)
    same_in_other_offset = _draft(
        recorded_at=ANCHOR.astimezone(timezone(timedelta(hours=-4))),
        facts={"receiver_id": "receiver-a", "team": "blue"},
    )

    facts["team"] = "mutated"
    assert first.facts["team"] == "blue"
    assert first.payload_digest == same_in_other_offset.payload_digest
    assert first.compute_payload_digest() == first.payload_digest
    with pytest.raises(TypeError):
        first.facts["team"] = "forbidden"  # type: ignore[index]


def test_storage_identity_is_immutable_sorted_and_requires_positive_sequences() -> None:
    event = _draft().with_storage_identity(
        provider_event_id="event-1",
        scope_sequences={"history:a": 2, "history:b": 1},
    )

    assert tuple(event.scope_sequences) == ("history:a", "history:b")
    assert event.sequence_for("history:a") == 2
    with pytest.raises(TypeError):
        event.scope_sequences["history:a"] = 3  # type: ignore[index]
    with pytest.raises(ValueError, match="canonical scope order"):
        _draft().with_storage_identity(
            provider_event_id="event-1",
            scope_sequences={"history:b": 1, "history:a": 2},
        )
    with pytest.raises(ValueError, match="positive signed"):
        _draft().with_storage_identity(
            provider_event_id="event-1",
            scope_sequences={SCOPE: 0},
        )


def test_event_kind_contract_enforces_source_schema_facts_time_and_scopes() -> None:
    contract = _attempt_contract()
    event = _event(suffix="1", sequence=1, recorded_at=ANCHOR)

    assert contract.required_facts == frozenset({"receiver_id", "team"})
    assert contract.validate_draft(event) == (SCOPE,)
    assert contract.validate_event(event) == (SCOPE,)

    with pytest.raises(EventHistoryContractError, match="does not match String"):
        contract.validate_draft(_draft(facts={"receiver_id": "receiver-a", "team": True}))
    with pytest.raises(EventHistoryContractError, match="not allowlisted"):
        contract.validate_draft(
            _draft(source=EventSourceIdentity("other-producer", "coordinator", "v1"))
        )
    with pytest.raises(EventHistoryContractError, match="undeclared facts"):
        contract.validate_draft(
            _draft(facts={"receiver_id": "receiver-a", "team": "blue", "raw_payload": "x"})
        )
    with pytest.raises(EventHistoryContractError, match="recorded-time event"):
        contract.validate_draft(_draft(observed_at=ANCHOR - timedelta(seconds=1)))


def test_external_observation_contract_requires_honest_authoritative_time() -> None:
    contract = EventKindContract(
        name="history.connector.observation.v1",
        contract_version="v1",
        schema_version=1,
        lifecycle_slot=LifecycleSlot.CONNECTOR_OBSERVATION,
        timestamp_meaning=EventTimestampMeaning.EXTERNAL_OBSERVED,
        timestamp_source_id="connector-evidence-v1",
        allowed_sources=frozenset({SOURCE}),
        fact_types={"team": TypeName.STRING},
        optional_facts=frozenset(),
        allowed_outcomes=frozenset(
            {EventOutcome.CONFIRMED, EventOutcome.FAILED, EventOutcome.UNKNOWN}
        ),
        deduplication_model=DeduplicationModel.PROTECTED_EVIDENCE_PROJECTION_V1,
        scope_derivation_id="connector-team-history-v1",
        scope_resolver=lambda event: (f"history:connector:team:{event.facts['team']}",),
        maximum_window=Duration(60),
        retention=Duration(120),
    )

    with pytest.raises(EventHistoryContractError, match="requires authoritative"):
        contract.validate_draft(
            _draft(
                event_kind=contract.name,
                lifecycle_slot=LifecycleSlot.CONNECTOR_OBSERVATION,
                outcome=EventOutcome.UNKNOWN,
                facts={"team": "blue"},
            )
        )
    with pytest.raises(EventHistoryContractError, match="cannot follow"):
        contract.validate_draft(
            _draft(
                event_kind=contract.name,
                lifecycle_slot=LifecycleSlot.CONNECTOR_OBSERVATION,
                observed_at=ANCHOR + timedelta(seconds=1),
                outcome=EventOutcome.UNKNOWN,
                facts={"team": "blue"},
            )
        )


def test_contract_rejects_retention_shorter_than_maximum_window() -> None:
    with pytest.raises(EventHistoryContractError, match="retention must cover"):
        EventKindContract(
            name=TRANSFER_ADMISSION_EVENT_KIND,
            contract_version="v1",
            schema_version=1,
            lifecycle_slot=LifecycleSlot.PROTECTED_ADMISSION,
            timestamp_meaning=EventTimestampMeaning.PROTECTED_ADMISSION,
            timestamp_source_id="clock-v1",
            allowed_sources=frozenset({SOURCE}),
            fact_types={"team": TypeName.STRING},
            optional_facts=frozenset(),
            allowed_outcomes=frozenset({EventOutcome.ADMITTED}),
            deduplication_model=DeduplicationModel.LIFECYCLE_TRANSITION_V1,
            scope_derivation_id="scope-v1",
            scope_resolver=lambda event: (SCOPE,),
            maximum_window=Duration(61),
            retention=Duration(60),
        )


def test_deduplication_accepts_exact_retry_and_rejects_conflicting_content() -> None:
    existing = _event(suffix="1", sequence=1, recorded_at=ANCHOR)
    assert validate_exact_replay(existing, _draft()) is existing

    with pytest.raises(EventHistoryContractError, match="different event content"):
        validate_exact_replay(
            existing,
            _draft(facts={"receiver_id": "receiver-b", "team": "blue"}),
        )
    with pytest.raises(EventHistoryContractError, match="do not share"):
        validate_exact_replay(existing, _draft(suffix="2"))


@pytest.mark.parametrize("seconds", [0, -1, 3601])
def test_history_query_rejects_zero_negative_and_over_maximum_windows(seconds: int) -> None:
    with pytest.raises(HistoryEvaluationError, match="window"):
        HistoryQuery(
            spec=_attempt_spec(),
            arguments=("blue", Duration(seconds)),
            evaluation_anchor=ANCHOR,
            scope=SCOPE,
            event_cutoff=0,
        )


def test_window_boundaries_and_current_protected_attempt_are_explicit() -> None:
    query = HistoryQuery(
        spec=_attempt_spec(),
        arguments=("blue", Duration(3600)),
        evaluation_anchor=ANCHOR,
        scope=SCOPE,
        event_cutoff=4,
    )
    events = (
        _event(suffix="lower", sequence=1, recorded_at=ANCHOR - timedelta(hours=1)),
        _event(
            suffix="inside",
            sequence=2,
            recorded_at=ANCHOR - timedelta(hours=1) + timedelta(microseconds=1),
        ),
        _event(suffix="current", sequence=3, recorded_at=ANCHOR),
        _event(suffix="future", sequence=4, recorded_at=ANCHOR + timedelta(microseconds=1)),
    )

    assert query.spec.current_event_semantics is (
        CurrentEventSemantics.INCLUDE_AFTER_PROTECTED_ADMISSION
    )
    assert evaluate_history_query(query, events) == 2


def test_distinct_receiver_view_uses_same_bounded_prefix() -> None:
    spec = distinct_transfer_receivers_spec(
        maximum_window=Duration(3600),
        retention=Duration(7200),
        replay_horizon=Duration(7200),
        max_events_scanned=10,
        maximum_result=3,
        max_latency_ms=50,
    )
    query = HistoryQuery(spec, ("blue", Duration(3600)), ANCHOR, SCOPE, 3)
    events = (
        _event(suffix="1", sequence=1, recorded_at=ANCHOR, receiver_id="receiver-a"),
        _event(suffix="2", sequence=2, recorded_at=ANCHOR, receiver_id="receiver-a"),
        _event(suffix="3", sequence=3, recorded_at=ANCHOR, receiver_id="receiver-b"),
    )

    assert evaluate_history_query(query, events) == 2


def test_sum_primitive_is_fixed_typed_and_result_bounded() -> None:
    spec = HistoryViewSpec(
        name="history.committed_transfer_sum",
        query_version="v1",
        argument_types=(TypeName.STRING, TypeName.DURATION),
        return_type=TypeName.INT,
        operation=HistoryOperation.SUM,
        event_kinds=(TRANSFER_ADMISSION_EVENT_KIND,),
        included_outcomes=frozenset({EventOutcome.ADMITTED}),
        fact_argument_bindings=(FactArgumentBinding("team", 0),),
        value_fact="amount",
        window_argument_index=1,
        scope_argument_indices=(0,),
        time_basis=EventTimeBasis.RECORDED_AT,
        current_event_semantics=CurrentEventSemantics.COMMITTED_EFFECT_ONLY,
        late_event_behavior=LateEventBehavior.PROVIDER_RECORDED_ORDER,
        incomplete_evidence_behavior=IncompleteEvidenceBehavior.FAIL_CLOSED,
        maximum_window=Duration(3600),
        retention=Duration(7200),
        replay_horizon=Duration(7200),
        max_events_scanned=10,
        maximum_absolute_result=100,
        max_latency_ms=50,
    )
    query = HistoryQuery(spec, ("blue", Duration(60)), ANCHOR, SCOPE, 2)
    events = (
        _event(suffix="1", sequence=1, recorded_at=ANCHOR, amount=40),
        _event(suffix="2", sequence=2, recorded_at=ANCHOR, amount=50),
    )

    assert evaluate_history_query(query, events) == 90
    with pytest.raises(HistoryEvaluationError, match="result exceeds"):
        evaluate_history_query(
            HistoryQuery(
                replace(spec, maximum_absolute_result=80),
                ("blue", Duration(60)),
                ANCHOR,
                SCOPE,
                2,
            ),
            events,
        )


def test_evaluator_rejects_duplicate_order_and_cutoff_evidence() -> None:
    query = HistoryQuery(_attempt_spec(), ("blue", Duration(60)), ANCHOR, SCOPE, 1)
    event = _event(suffix="1", sequence=1, recorded_at=ANCHOR)

    with pytest.raises(HistoryEvaluationError, match="repeats a provider event"):
        evaluate_history_query(query, (event, event))
    with pytest.raises(HistoryEvaluationError, match="beyond the declared cutoff"):
        evaluate_history_query(
            query,
            (_event(suffix="2", sequence=2, recorded_at=ANCHOR),),
        )
    with pytest.raises(HistoryEvaluationError, match="complete scoped prefix"):
        evaluate_history_query(
            HistoryQuery(_attempt_spec(), ("blue", Duration(60)), ANCHOR, SCOPE, 2),
            (_event(suffix="2", sequence=2, recorded_at=ANCHOR),),
        )
    with pytest.raises(HistoryEvaluationError, match="replay work bound"):
        evaluate_history_query(
            HistoryQuery(
                replace(_attempt_spec(), max_events_scanned=1),
                ("blue", Duration(60)),
                ANCHOR,
                SCOPE,
                2,
            ),
            (),
        )


def test_temporal_evidence_serializes_complete_query_anchor_cutoff_and_replay_source() -> None:
    spec = _attempt_spec()
    reference = HistoryReplayReference(
        history_id="postgres-history-v1",
        scope=SCOPE,
        retained_from=ANCHOR - timedelta(hours=2),
        replayable_until=ANCHOR + timedelta(hours=2),
        complete_through_sequence=7,
        prefix_digest="a" * 64,
    )
    evidence = HistoryViewEvidence(
        provider_identity=ProviderIdentity("event-history", "implementation-v1", "config-v1"),
        query_spec=spec,
        arguments=("blue", Duration(3600)),
        value=4,
        scope=SCOPE,
        scope_version=9,
        evaluation_anchor=ANCHOR,
        event_cutoff=7,
        replay_reference=reference,
    )

    payload = evidence.to_payload()
    assert payload["query_spec_digest"] == spec.digest
    assert payload["evaluation_anchor"] == ANCHOR.isoformat()
    assert payload["event_cutoff"] == 7
    query_payload = payload["query_spec"]
    assert isinstance(query_payload, dict)
    assert query_payload["operation"] == "count"
    json.dumps(payload)

    with pytest.raises(ValueError, match="omits part"):
        HistoryViewEvidence(
            provider_identity=evidence.provider_identity,
            query_spec=spec,
            arguments=evidence.arguments,
            value=4,
            scope=SCOPE,
            scope_version=9,
            evaluation_anchor=ANCHOR,
            event_cutoff=7,
            replay_reference=HistoryReplayReference(
                history_id="postgres-history-v1",
                scope=SCOPE,
                retained_from=ANCHOR - timedelta(minutes=30),
                replayable_until=ANCHOR + timedelta(hours=2),
                complete_through_sequence=7,
            ),
        )


def test_spec_binds_to_ordinary_bounded_governance_view_contract() -> None:
    spec = _attempt_spec()
    identity = ProviderIdentity("event-history", "implementation-v1", "config-v1")
    contract = spec.governance_contract(
        owner="event-history",
        consistency="policy-state-serializable",
        scope_resolver=lambda arguments: f"history:team:{arguments[0]}",
        resolver=lambda session, arguments, scope: (0, 0),
        provider_identity=identity,
    )

    assert contract.name == "history.transfer_attempt_count"
    assert contract.bounded is True
    assert contract.max_latency_ms == 50
    assert contract.provider_identity == identity
    assert contract.semantic_digest == spec.digest
