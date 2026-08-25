"""Focused event-history to PSS projection tests."""

from __future__ import annotations

from datetime import UTC, datetime
from types import MappingProxyType

import pytest

from masugate.model import Duration, JsonValue, ViewRead
from masugate.provider_assembly import LifecycleSlot
from masugate.providers.event_history import (
    EventOutcome,
    GovernanceEvent,
    GovernanceEventDraft,
    governance_event_to_pss_operation,
    temporal_view_reads_to_scope_accesses,
)
from masugate.pss import History, ScopeAccess, check_pss

_RECORDED_AT = datetime(2026, 8, 25, 16, 0, tzinfo=UTC)


def _draft() -> GovernanceEventDraft:
    return GovernanceEventDraft(
        deduplication_key="admission:op-1",
        schema_version=1,
        event_kind="transfer.admitted",
        lifecycle_slot=LifecycleSlot.PROTECTED_ADMISSION,
        operation_id="op-1",
        attempt_id="attempt-1",
        idempotency_key="idem-1",
        logical_request_id="request-1",
        principal_id="principal-alice",
        action="transfer.create",
        recorded_at=_RECORDED_AT,
        observed_at=None,
        outcome=EventOutcome.ADMITTED,
        facts={"team": "blue"},
        producer_id="masugate.lifecycle",
        source_id="coordinator",
        source_version="v1",
    )


def _event(
    *,
    provider_event_id: str = "event-1",
    scope_sequences: dict[str, int] | None = None,
) -> GovernanceEvent:
    return _draft().with_storage_identity(
        provider_event_id=provider_event_id,
        scope_sequences=scope_sequences
        or {
            "history:team:blue": 7,
            "history:user:alice": 2,
        },
    )


def _read(
    scope: str,
    version: int,
    *,
    value: int = 4,
    evidence: dict[str, JsonValue] | None = None,
) -> ViewRead:
    return ViewRead(
        function="history.transfer_attempt_count",
        arguments=("blue", Duration(3_600)),
        value=value,
        scope=scope,
        version=version,
        latency_ms=0.1,
        evidence=evidence
        or {
            "scope": scope,
            "scope_version": version,
            "event_cutoff": version,
        },
    )


def test_persisted_event_exports_one_atomic_committed_transition() -> None:
    operation = governance_event_to_pss_operation(
        _event(),
        begin_ns=10,
        commit_ns=20,
    )

    assert operation.op_id == "event-history:event-1"
    assert operation.begin_ns == 10
    assert operation.commit_ns == 20
    assert operation.committed
    assert operation.decision == "allow"
    assert operation.transition_kind == "coordination-history-event"
    assert operation.causal_operation_id == "op-1"
    assert operation.effect_reads == (
        ScopeAccess("history:team:blue", 6),
        ScopeAccess("history:user:alice", 1),
    )
    assert operation.effect_writes == (
        ScopeAccess("history:team:blue", 7),
        ScopeAccess("history:user:alice", 2),
    )


def test_event_transition_identity_is_deterministic_and_provider_event_specific() -> None:
    first = governance_event_to_pss_operation(_event(), begin_ns=10, commit_ns=20)
    replay = governance_event_to_pss_operation(_event(), begin_ns=10, commit_ns=20)
    other = governance_event_to_pss_operation(
        _event(provider_event_id="event-2"),
        begin_ns=10,
        commit_ns=20,
    )

    assert first.op_id == replay.op_id
    assert first.op_id != other.op_id


def test_event_export_uses_explicit_retained_baselines_and_exposes_sequence_gaps() -> None:
    retained = governance_event_to_pss_operation(
        _event(scope_sequences={"history:team:blue": 7}),
        begin_ns=10,
        commit_ns=20,
    )
    retained_verdict = check_pss(
        History(
            operations=(retained,),
            initial_versions=(ScopeAccess("history:team:blue", 6),),
        )
    )

    first = governance_event_to_pss_operation(
        _event(provider_event_id="event-first", scope_sequences={"history:team:blue": 1}),
        begin_ns=0,
        commit_ns=5,
    )
    missing_second = governance_event_to_pss_operation(
        _event(provider_event_id="event-third", scope_sequences={"history:team:blue": 3}),
        begin_ns=6,
        commit_ns=10,
    )
    gap_verdict = check_pss(History((first, missing_second)))

    assert retained_verdict.pss, retained_verdict.reason
    assert not gap_verdict.pss
    assert "non-contiguous write versions" in gap_verdict.reason


@pytest.mark.parametrize(
    ("begin_ns", "commit_ns"),
    [(-1, 0), (True, 1), (1, False), (2, 1)],
)
def test_event_export_rejects_invalid_intervals(begin_ns: object, commit_ns: object) -> None:
    with pytest.raises(ValueError, match="event-history PSS"):
        governance_event_to_pss_operation(
            _event(),
            begin_ns=begin_ns,  # type: ignore[arg-type]
            commit_ns=commit_ns,  # type: ignore[arg-type]
        )


def test_event_export_requires_a_persisted_event_and_valid_sequences() -> None:
    with pytest.raises(TypeError, match="persisted GovernanceEvent"):
        governance_event_to_pss_operation(
            _draft(),  # type: ignore[arg-type]
            begin_ns=10,
            commit_ns=20,
        )

    missing = _event()
    object.__setattr__(missing, "scope_sequences", MappingProxyType({}))
    with pytest.raises(ValueError, match="no scope sequences"):
        governance_event_to_pss_operation(missing, begin_ns=10, commit_ns=20)

    invalid = _event()
    object.__setattr__(
        invalid,
        "scope_sequences",
        MappingProxyType({"history:team:blue": 0}),
    )
    with pytest.raises(ValueError, match="invalid or missing scope sequence"):
        governance_event_to_pss_operation(invalid, begin_ns=10, commit_ns=20)

    invalid_identity = _event()
    object.__setattr__(invalid_identity, "provider_event_id", "")
    with pytest.raises(ValueError, match="invalid PSS identity"):
        governance_event_to_pss_operation(invalid_identity, begin_ns=10, commit_ns=20)


def test_temporal_reads_export_only_sorted_deduplicated_scope_versions() -> None:
    accesses = temporal_view_reads_to_scope_accesses(
        (
            _read("history:user:alice", 2, value=99),
            _read("history:team:blue", 7, value=4),
            _read("history:team:blue", 7, value=5),
        )
    )

    assert accesses == (
        ScopeAccess("history:team:blue", 7, value=None),
        ScopeAccess("history:user:alice", 2, value=None),
    )
    assert all(access.value is None for access in accesses)


def test_temporal_reads_fail_closed_on_missing_or_mismatched_evidence() -> None:
    missing = _read("history:team:blue", 7)
    object.__setattr__(missing, "evidence", MappingProxyType({}))
    mismatched = _read(
        "history:team:blue",
        7,
        evidence={"scope": "history:team:red", "scope_version": 7},
    )

    with pytest.raises(ValueError, match="missing provider replay evidence"):
        temporal_view_reads_to_scope_accesses((missing,))
    with pytest.raises(ValueError, match="does not bind the read scope"):
        temporal_view_reads_to_scope_accesses((mismatched,))


def test_temporal_reads_reject_conflicting_scope_versions_and_wrong_types() -> None:
    with pytest.raises(ValueError, match="conflicting versions"):
        temporal_view_reads_to_scope_accesses(
            (
                _read("history:team:blue", 6),
                _read("history:team:blue", 7),
            )
        )
    with pytest.raises(TypeError, match="exact ViewRead"):
        temporal_view_reads_to_scope_accesses((object(),))  # type: ignore[arg-type]
