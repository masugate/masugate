"""Focused tests for eventual protected-execution history projection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from masugate.contracts import ProviderIdentity
from masugate.protected_execution.model import (
    PolicyBinding,
    ProtectedExecutionBinding,
    ProtectedExecutionEvent,
    ProtectedExecutionStatus,
)
from masugate.providers.event_history.contracts import (
    EventHistoryContractError,
    validate_exact_replay,
)
from masugate.providers.event_history.model import EventOutcome
from masugate.providers.event_history.protected_execution import (
    PROTECTED_HANDOFF_EVENT_KIND,
    PROTECTED_OBSERVATION_EVENT_KIND,
    PROTECTED_RECONCILIATION_EVENT_KIND,
    PROTECTED_SETTLEMENT_EVENT_KIND,
    PROTECTED_UNCERTAINTY_EVENT_KIND,
    ProtectedExecutionHistoryProjector,
    ProtectedExecutionProjectionError,
    protected_execution_history_scopes,
)

RECORDED_AT = datetime(2026, 8, 25, 16, 0, tzinfo=UTC)
OBSERVED_AT = RECORDED_AT - timedelta(seconds=2)


def _binding() -> ProtectedExecutionBinding:
    return ProtectedExecutionBinding(
        principal_id="principal-alice",
        action="transfer.create",
        arguments={"amount": 100, "receiver_id": "receiver-bob"},
        idempotency_key="transfer-request-1",
        policies=(
            PolicyBinding(
                policy_id="transfer-guard",
                policy_version="1",
                policy_digest="a" * 64,
                bundle_id="transfer-bundle",
                bundle_version="1",
                bundle_digest="b" * 64,
            ),
        ),
        provider_identity=ProviderIdentity(
            provider_id="transfer-provider",
            implementation_version="1",
            configuration_version="1",
        ),
        coordination_domain_id="transfer-domain",
        scopes=("transfer:team:blue",),
        tool_call_id="tool-call-1",
        connector_id="transfer-connector",
        entitlement_id="entitlement-1",
    )


def _projector() -> ProtectedExecutionHistoryProjector:
    return ProtectedExecutionHistoryProjector(
        producer_id="masugate.event-history",
        source_id="protected-execution-log",
        source_version="v1",
    )


def _event(
    binding: ProtectedExecutionBinding,
    *,
    sequence: int,
    event_type: str,
    from_status: ProtectedExecutionStatus | None,
    to_status: ProtectedExecutionStatus,
    evidence: dict[str, bool | int | str | None] | None = None,
) -> ProtectedExecutionEvent:
    return ProtectedExecutionEvent(
        sequence=sequence,
        execution_id=binding.execution_id,
        event_type=event_type,
        from_status=from_status,
        to_status=to_status,
        worker_id="worker-1",
        fence_token=1,
        recorded_at=RECORDED_AT,
        evidence=evidence or {},
    )


def test_dispatch_handoff_is_unknown_and_never_claims_remote_or_client_receipt() -> None:
    binding = _binding()
    projector = _projector()
    draft = projector.project(
        binding,
        _event(
            binding,
            sequence=3,
            event_type="dispatch-started",
            from_status=ProtectedExecutionStatus.EXECUTING,
            to_status=ProtectedExecutionStatus.EXECUTING,
        ),
    )

    assert draft is not None
    assert draft.event_kind == PROTECTED_HANDOFF_EVENT_KIND
    assert draft.outcome is EventOutcome.UNKNOWN
    assert draft.observed_at is None
    assert draft.facts["dispatch_started"] is True
    assert "external_operation_id" not in draft.facts
    assert "client_receipt" not in draft.facts
    assert projector.scopes_for(draft) == protected_execution_history_scopes(binding)


@pytest.mark.parametrize(
    ("reported", "expected"),
    (("succeeded", EventOutcome.CONFIRMED), ("failed", EventOutcome.FAILED)),
)
def test_connector_success_and_failure_require_external_observation_evidence(
    reported: str,
    expected: EventOutcome,
) -> None:
    binding = _binding()
    projector = _projector()
    draft = projector.project(
        binding,
        _event(
            binding,
            sequence=4,
            event_type="connector-receipt-recorded",
            from_status=ProtectedExecutionStatus.EXECUTING,
            to_status=ProtectedExecutionStatus.EXECUTING,
            evidence={
                "connector_evidence_id": f"evidence-{reported}",
                "connector_observed_at": OBSERVED_AT.isoformat(),
                "external_operation_id": "remote-operation-1",
                "outcome": reported,
            },
        ),
    )

    assert draft is not None
    assert draft.event_kind == PROTECTED_OBSERVATION_EVENT_KIND
    assert draft.outcome is expected
    assert draft.observed_at == OBSERVED_AT
    assert draft.facts["connector_outcome"] == reported
    projector.contract_for(draft.event_kind).validate_draft(draft)


def test_timeout_projects_recorded_uncertainty_not_failure() -> None:
    binding = _binding()
    draft = _projector().project(
        binding,
        _event(
            binding,
            sequence=5,
            event_type="outcome-quarantined",
            from_status=ProtectedExecutionStatus.EXECUTING,
            to_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
            evidence={
                "external_operation_id": None,
                "reason": "connector-timeout",
            },
        ),
    )

    assert draft is not None
    assert draft.event_kind == PROTECTED_UNCERTAINTY_EVENT_KIND
    assert draft.outcome is EventOutcome.UNKNOWN
    assert draft.observed_at is None
    assert draft.facts["uncertainty_reason"] == "connector-timeout"


def test_unresolved_reconciliation_remains_unknown() -> None:
    binding = _binding()
    projector = _projector()
    attempt = projector.project(
        binding,
        _event(
            binding,
            sequence=7,
            event_type="reconciliation-attempted",
            from_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
            to_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
            evidence={"status_query": "unsupported"},
        ),
    )
    unresolved = projector.project(
        binding,
        _event(
            binding,
            sequence=8,
            event_type="outcome-remains-quarantined",
            from_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
            to_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
            evidence={"reason": "connector-status-query-unsupported"},
        ),
    )

    assert attempt is not None and unresolved is not None
    assert attempt.event_kind == PROTECTED_RECONCILIATION_EVENT_KIND
    assert unresolved.event_kind == PROTECTED_RECONCILIATION_EVENT_KIND
    assert attempt.outcome is EventOutcome.UNKNOWN
    assert unresolved.outcome is EventOutcome.UNKNOWN
    assert unresolved.facts["uncertainty_reason"] == "connector-status-query-unsupported"


@pytest.mark.parametrize(
    ("terminal", "entitlement_state", "expected"),
    (
        (ProtectedExecutionStatus.SUCCEEDED, "consumed", EventOutcome.CONFIRMED),
        (ProtectedExecutionStatus.FAILED, "released", EventOutcome.FAILED),
    ),
)
def test_settlement_uses_terminal_status_and_bound_connector_evidence(
    terminal: ProtectedExecutionStatus,
    entitlement_state: str,
    expected: EventOutcome,
) -> None:
    binding = _binding()
    draft = _projector().project(
        binding,
        _event(
            binding,
            sequence=9,
            event_type="terminal-position-recorded",
            from_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
            to_status=terminal,
            evidence={
                "connector_evidence_id": "connector-evidence-9",
                "entitlement_id": binding.entitlement_id,
                "entitlement_state": entitlement_state,
            },
        ),
    )

    assert draft is not None
    assert draft.event_kind == PROTECTED_SETTLEMENT_EVENT_KIND
    assert draft.outcome is expected
    assert draft.facts["connector_evidence_id"] == "connector-evidence-9"


def test_projection_retry_has_stable_dedupe_and_conflicting_source_fails_closed() -> None:
    binding = _binding()
    projector = _projector()
    source = _event(
        binding,
        sequence=4,
        event_type="connector-receipt-recorded",
        from_status=ProtectedExecutionStatus.EXECUTING,
        to_status=ProtectedExecutionStatus.EXECUTING,
        evidence={
            "connector_evidence_id": "evidence-4",
            "connector_observed_at": OBSERVED_AT.isoformat(),
            "external_operation_id": "remote-operation-1",
            "outcome": "succeeded",
        },
    )
    first = projector.project(binding, source)
    retry = projector.project(binding, source)

    assert first is not None and retry is not None
    assert retry.deduplication_key == first.deduplication_key
    assert retry.payload_digest == first.payload_digest

    scopes = projector.scopes_for(first)
    persisted = first.with_storage_identity(
        provider_event_id="projected-event-1",
        scope_sequences={scope: 1 for scope in scopes},
    )
    changed = projector.project(
        binding,
        _event(
            binding,
            sequence=4,
            event_type="connector-receipt-recorded",
            from_status=ProtectedExecutionStatus.EXECUTING,
            to_status=ProtectedExecutionStatus.EXECUTING,
            evidence={
                "connector_evidence_id": "evidence-4",
                "connector_observed_at": OBSERVED_AT.isoformat(),
                "external_operation_id": "remote-operation-1",
                "outcome": "failed",
            },
        ),
    )
    assert changed is not None
    assert changed.deduplication_key == first.deduplication_key
    assert changed.payload_digest != first.payload_digest
    with pytest.raises(EventHistoryContractError, match="reused with different event content"):
        validate_exact_replay(persisted, changed)


def test_known_internal_event_can_advance_watermark_but_unknown_type_fails_closed() -> None:
    binding = _binding()
    projector = _projector()
    ignored = _event(
        binding,
        sequence=1,
        event_type="intent-persisted",
        from_status=None,
        to_status=ProtectedExecutionStatus.INTENT,
    )
    unsupported = _event(
        binding,
        sequence=10,
        event_type="future-remote-completion",
        from_status=ProtectedExecutionStatus.EXECUTING,
        to_status=ProtectedExecutionStatus.SUCCEEDED,
    )

    assert projector.project(binding, ignored) is None
    with pytest.raises(ProtectedExecutionProjectionError, match="unsupported protected source"):
        projector.project(binding, unsupported)


def test_malformed_observation_and_inconsistent_settlement_fail_closed() -> None:
    binding = _binding()
    projector = _projector()
    future_observation = _event(
        binding,
        sequence=4,
        event_type="connector-receipt-recorded",
        from_status=ProtectedExecutionStatus.EXECUTING,
        to_status=ProtectedExecutionStatus.EXECUTING,
        evidence={
            "connector_evidence_id": "evidence-future",
            "connector_observed_at": (RECORDED_AT + timedelta(seconds=1)).isoformat(),
            "external_operation_id": "remote-operation-1",
            "outcome": "succeeded",
        },
    )
    inconsistent_settlement = _event(
        binding,
        sequence=9,
        event_type="terminal-position-recorded",
        from_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
        to_status=ProtectedExecutionStatus.SUCCEEDED,
        evidence={
            "connector_evidence_id": "evidence-9",
            "entitlement_id": binding.entitlement_id,
            "entitlement_state": "released",
        },
    )

    with pytest.raises(ProtectedExecutionProjectionError, match="cannot follow"):
        projector.project(binding, future_observation)
    with pytest.raises(ProtectedExecutionProjectionError, match="inconsistent entitlement"):
        projector.project(binding, inconsistent_settlement)


def test_reconciliation_cannot_report_outcome_without_connector_evidence_identity() -> None:
    binding = _binding()
    malformed = _event(
        binding,
        sequence=7,
        event_type="reconciliation-attempted",
        from_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
        to_status=ProtectedExecutionStatus.OUTCOME_UNKNOWN,
        evidence={"outcome": "succeeded"},
    )

    with pytest.raises(ProtectedExecutionProjectionError, match="requires connector evidence"):
        _projector().project(binding, malformed)
