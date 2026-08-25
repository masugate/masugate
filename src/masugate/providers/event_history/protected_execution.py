"""Pure projection of protected-execution evidence into governance history.

Protected execution and governance history may be backed by different durable
stores.  This module therefore makes no cross-store atomicity claim.  It is an
eventual, at-least-once projection boundary: a caller reads immutable
``ProtectedExecutionEvent`` records after its durable watermark, projects each
record, appends the returned draft through the ordinary event-history store,
and advances the watermark only after that append succeeds.  A crash before
the watermark update replays the same stable deduplication key.

The projector is deliberately evidence-conservative.  ``dispatch-started``
proves only connector handoff and always projects ``unknown``.  It never proves
remote success, and no protected-execution event is interpreted as client
receipt.  Confirmed or failed remote observations require retained connector
evidence; timeout and unresolved reconciliation remain ``unknown``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Literal, cast, overload

from masugate.model import Duration, JsonValue, TypeName
from masugate.protected_execution.model import (
    ConnectorOutcome,
    EntitlementState,
    ProtectedExecutionBinding,
    ProtectedExecutionEvent,
    ProtectedExecutionStatus,
)
from masugate.provider_assembly import LifecycleSlot

from .contracts import EventHistoryContractError, EventKindContract, EventSourceIdentity
from .model import (
    DeduplicationModel,
    EventFactValue,
    EventOutcome,
    EventTimestampMeaning,
    GovernanceEventDraft,
    aware_datetime,
    canonical_identity,
    positive_signed_64,
)

PROTECTED_HANDOFF_EVENT_KIND = "history.connector.handoff.v1"
PROTECTED_OBSERVATION_EVENT_KIND = "history.connector.observation.v1"
PROTECTED_UNCERTAINTY_EVENT_KIND = "history.connector.uncertainty.v1"
PROTECTED_RECONCILIATION_EVENT_KIND = "history.connector.reconciliation.v1"
PROTECTED_SETTLEMENT_EVENT_KIND = "history.connector.settlement.v1"

_CONTRACT_VERSION = "protected-execution-projection-v1"
_SCHEMA_VERSION = 1
_SCOPE_DERIVATION_ID = "protected-execution-history-scopes-v1"
_DEFAULT_MAXIMUM_WINDOW = Duration(24 * 60 * 60)
_DEFAULT_RETENTION = Duration(30 * 24 * 60 * 60)

_COMMON_FACT_TYPES: Mapping[str, TypeName] = MappingProxyType(
    {
        "binding_digest": TypeName.STRING,
        "connector_id": TypeName.STRING,
        "coordination_domain_id": TypeName.STRING,
        "from_status": TypeName.STRING,
        "protected_event_sequence": TypeName.INT,
        "protected_event_type": TypeName.STRING,
        "protected_execution_id": TypeName.STRING,
        "to_status": TypeName.STRING,
    }
)

_IGNORED_SOURCE_EVENT_TYPES = frozenset(
    {
        "cancellation-lease-claimed",
        "dispatch-lease-claimed",
        "expired-predispatch-recovery-claimed",
        "expired-receipt-recovery-claimed",
        "intent-persisted",
        "post-dispatch-cancel-requested",
        "pre-dispatch-admission-failed",
        "pre-dispatch-cancelled",
        "reconciliation-lease-claimed",
    }
)


class ProtectedExecutionProjectionError(EventHistoryContractError):
    """A protected source event cannot be projected without inventing meaning."""


@dataclass(frozen=True)
class _ProjectionSemantics:
    event_kind: str
    lifecycle_slot: LifecycleSlot
    outcome: EventOutcome
    observed_at: datetime | None
    facts: Mapping[str, EventFactValue]


def _scope_token(*parts: str) -> str:
    """Hash length-delimited identities so scope concatenation cannot collide."""

    digest = hashlib.sha256()
    for part in parts:
        encoded = part.encode("utf-8")
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
    return digest.hexdigest()


def _history_scopes(
    *,
    coordination_domain_id: str,
    connector_id: str,
    principal_id: str,
    execution_id: str,
) -> tuple[str, ...]:
    domain = canonical_identity(coordination_domain_id, "coordination_domain_id")
    connector = canonical_identity(connector_id, "connector_id")
    principal = canonical_identity(principal_id, "principal_id")
    execution = canonical_identity(execution_id, "execution_id")
    scopes = {
        "history:protected-execution:connector:"
        + _scope_token(_SCOPE_DERIVATION_ID, domain, connector),
        "history:protected-execution:execution:"
        + _scope_token(_SCOPE_DERIVATION_ID, domain, execution),
        "history:protected-execution:principal:"
        + _scope_token(_SCOPE_DERIVATION_ID, domain, principal),
    }
    return tuple(sorted(scopes))


def protected_execution_history_scopes(
    binding: ProtectedExecutionBinding,
) -> tuple[str, ...]:
    """Return the projector's deterministic connector/execution/principal scopes."""

    if type(binding) is not ProtectedExecutionBinding:
        raise TypeError("protected history scopes require a ProtectedExecutionBinding")
    return _history_scopes(
        coordination_domain_id=binding.coordination_domain_id,
        connector_id=binding.connector_id,
        principal_id=binding.principal_id,
        execution_id=binding.execution_id,
    )


def _scopes_from_draft(draft: GovernanceEventDraft) -> tuple[str, ...]:
    facts = draft.facts
    return _history_scopes(
        coordination_domain_id=cast(str, facts["coordination_domain_id"]),
        connector_id=cast(str, facts["connector_id"]),
        principal_id=draft.principal_id,
        execution_id=cast(str, facts["protected_execution_id"]),
    )


def _fact_types(**extra: TypeName) -> Mapping[str, TypeName]:
    return {**_COMMON_FACT_TYPES, **extra}


def _contract(
    *,
    name: str,
    slot: LifecycleSlot,
    timestamp_meaning: EventTimestampMeaning,
    timestamp_source_id: str,
    source: EventSourceIdentity,
    fact_types: Mapping[str, TypeName],
    optional_facts: frozenset[str],
    outcomes: frozenset[EventOutcome],
    maximum_window: Duration,
    retention: Duration,
) -> EventKindContract:
    return EventKindContract(
        name=name,
        contract_version=_CONTRACT_VERSION,
        schema_version=_SCHEMA_VERSION,
        lifecycle_slot=slot,
        timestamp_meaning=timestamp_meaning,
        timestamp_source_id=timestamp_source_id,
        allowed_sources=frozenset({source}),
        fact_types=fact_types,
        optional_facts=optional_facts | frozenset({"from_status"}),
        allowed_outcomes=outcomes,
        deduplication_model=DeduplicationModel.PROTECTED_EVIDENCE_PROJECTION_V1,
        scope_derivation_id=_SCOPE_DERIVATION_ID,
        scope_resolver=_scopes_from_draft,
        maximum_window=maximum_window,
        retention=retention,
    )


@dataclass(frozen=True)
class ProtectedExecutionHistoryProjector:
    """Validate and project immutable protected-execution source events.

    ``project`` returns ``None`` only for the fixed set of understood internal
    bookkeeping events.  An unknown source event type fails closed so a future
    source-schema change cannot be skipped while an outbox watermark advances.

    The caller remains responsible for durable outbox/watermark orchestration.
    Append every non-``None`` draft through the same event-history append path
    used by lifecycle events, using ``scopes_for`` for its write scopes.  Only
    after that idempotent append succeeds may the caller advance its source
    watermark.  If the source and history stores are different resources, this
    is eventual projection rather than an atomic cross-store transaction.
    """

    producer_id: str
    source_id: str
    source_version: str
    maximum_window: Duration = _DEFAULT_MAXIMUM_WINDOW
    retention: Duration = _DEFAULT_RETENTION
    _contracts: Mapping[str, EventKindContract] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        source = EventSourceIdentity(
            producer_id=self.producer_id,
            source_id=self.source_id,
            source_version=self.source_version,
        )
        common_optional = frozenset({"from_status"})
        contracts = {
            PROTECTED_HANDOFF_EVENT_KIND: _contract(
                name=PROTECTED_HANDOFF_EVENT_KIND,
                slot=LifecycleSlot.CONNECTOR_HANDOFF,
                timestamp_meaning=EventTimestampMeaning.CONNECTOR_RECORDED,
                timestamp_source_id="protected-execution-store-clock-v1",
                source=source,
                fact_types=_fact_types(dispatch_started=TypeName.BOOL),
                optional_facts=common_optional,
                outcomes=frozenset({EventOutcome.UNKNOWN}),
                maximum_window=self.maximum_window,
                retention=self.retention,
            ),
            PROTECTED_OBSERVATION_EVENT_KIND: _contract(
                name=PROTECTED_OBSERVATION_EVENT_KIND,
                slot=LifecycleSlot.CONNECTOR_OBSERVATION,
                timestamp_meaning=EventTimestampMeaning.EXTERNAL_OBSERVED,
                timestamp_source_id="protected-connector-evidence-clock-v1",
                source=source,
                fact_types=_fact_types(
                    connector_evidence_id=TypeName.STRING,
                    connector_outcome=TypeName.STRING,
                    external_operation_id=TypeName.STRING,
                ),
                optional_facts=common_optional | frozenset({"external_operation_id"}),
                outcomes=frozenset(
                    {EventOutcome.CONFIRMED, EventOutcome.FAILED, EventOutcome.UNKNOWN}
                ),
                maximum_window=self.maximum_window,
                retention=self.retention,
            ),
            PROTECTED_UNCERTAINTY_EVENT_KIND: _contract(
                name=PROTECTED_UNCERTAINTY_EVENT_KIND,
                slot=LifecycleSlot.CONNECTOR_OBSERVATION,
                timestamp_meaning=EventTimestampMeaning.CONNECTOR_RECORDED,
                timestamp_source_id="protected-execution-store-clock-v1",
                source=source,
                fact_types=_fact_types(
                    external_operation_id=TypeName.STRING,
                    uncertainty_reason=TypeName.STRING,
                ),
                optional_facts=common_optional | frozenset({"external_operation_id"}),
                outcomes=frozenset({EventOutcome.UNKNOWN}),
                maximum_window=self.maximum_window,
                retention=self.retention,
            ),
            PROTECTED_RECONCILIATION_EVENT_KIND: _contract(
                name=PROTECTED_RECONCILIATION_EVENT_KIND,
                slot=LifecycleSlot.CONNECTOR_RECONCILIATION,
                timestamp_meaning=EventTimestampMeaning.CONNECTOR_RECORDED,
                timestamp_source_id="protected-execution-store-clock-v1",
                source=source,
                fact_types=_fact_types(
                    connector_evidence_id=TypeName.STRING,
                    connector_outcome=TypeName.STRING,
                    external_operation_id=TypeName.STRING,
                    uncertainty_reason=TypeName.STRING,
                ),
                optional_facts=common_optional
                | frozenset(
                    {
                        "connector_evidence_id",
                        "connector_outcome",
                        "external_operation_id",
                        "uncertainty_reason",
                    }
                ),
                outcomes=frozenset(
                    {EventOutcome.CONFIRMED, EventOutcome.FAILED, EventOutcome.UNKNOWN}
                ),
                maximum_window=self.maximum_window,
                retention=self.retention,
            ),
            PROTECTED_SETTLEMENT_EVENT_KIND: _contract(
                name=PROTECTED_SETTLEMENT_EVENT_KIND,
                slot=LifecycleSlot.CONNECTOR_SETTLEMENT,
                timestamp_meaning=EventTimestampMeaning.CONNECTOR_RECORDED,
                timestamp_source_id="protected-execution-store-clock-v1",
                source=source,
                fact_types=_fact_types(
                    connector_evidence_id=TypeName.STRING,
                    entitlement_id=TypeName.STRING,
                    entitlement_state=TypeName.STRING,
                ),
                optional_facts=common_optional,
                outcomes=frozenset({EventOutcome.CONFIRMED, EventOutcome.FAILED}),
                maximum_window=self.maximum_window,
                retention=self.retention,
            ),
        }
        object.__setattr__(self, "_contracts", MappingProxyType(contracts))

    @property
    def contracts(self) -> tuple[EventKindContract, ...]:
        """Return all fixed contracts in stable event-kind order."""

        return tuple(self._contracts[name] for name in sorted(self._contracts))

    def contract_for(self, event_kind: str) -> EventKindContract:
        """Return the fixed contract for a projected event kind."""

        try:
            return self._contracts[event_kind]
        except KeyError as exc:
            raise ProtectedExecutionProjectionError(
                f"unsupported protected history event kind {event_kind!r}"
            ) from exc

    def scopes_for(self, draft: GovernanceEventDraft) -> tuple[str, ...]:
        """Revalidate a projected draft and return its authoritative write scopes."""

        if not isinstance(draft, GovernanceEventDraft):
            raise ProtectedExecutionProjectionError(
                "protected history scope resolution requires a GovernanceEventDraft"
            )
        return self.contract_for(draft.event_kind).validate_draft(draft)

    def project(
        self,
        binding: ProtectedExecutionBinding,
        source_event: ProtectedExecutionEvent,
    ) -> GovernanceEventDraft | None:
        """Project one immutable source event, or skip known internal bookkeeping.

        Returning the draft performs contract validation but no I/O.  In
        particular, it neither appends history nor advances a source watermark.
        """

        if type(binding) is not ProtectedExecutionBinding:
            raise ProtectedExecutionProjectionError(
                "projection requires an exact ProtectedExecutionBinding"
            )
        if type(source_event) is not ProtectedExecutionEvent:
            raise ProtectedExecutionProjectionError(
                "projection requires an exact ProtectedExecutionEvent"
            )
        if source_event.execution_id != binding.execution_id:
            raise ProtectedExecutionProjectionError(
                "protected event does not match the immutable execution binding"
            )
        positive_signed_64(source_event.sequence, "protected source event sequence")
        _validate_source_statuses(source_event)

        semantics = _classify_source_event(source_event)
        if semantics is None:
            return None

        facts: dict[str, EventFactValue] = {
            "binding_digest": binding.digest,
            "connector_id": binding.connector_id,
            "coordination_domain_id": binding.coordination_domain_id,
            "protected_event_sequence": source_event.sequence,
            "protected_event_type": source_event.event_type,
            "protected_execution_id": source_event.execution_id,
            "to_status": source_event.to_status.value,
            **semantics.facts,
        }
        if source_event.from_status is not None:
            facts["from_status"] = source_event.from_status.value

        draft = GovernanceEventDraft(
            deduplication_key=_deduplication_key(
                producer_id=self.producer_id,
                source_id=self.source_id,
                execution_id=source_event.execution_id,
                source_sequence=source_event.sequence,
            ),
            schema_version=_SCHEMA_VERSION,
            event_kind=semantics.event_kind,
            lifecycle_slot=semantics.lifecycle_slot,
            operation_id=binding.tool_call_id,
            attempt_id=binding.execution_id,
            idempotency_key=binding.idempotency_key,
            logical_request_id=binding.idempotency_key,
            principal_id=binding.principal_id,
            action=binding.action,
            recorded_at=source_event.recorded_at,
            observed_at=semantics.observed_at,
            outcome=semantics.outcome,
            facts=facts,
            producer_id=self.producer_id,
            source_id=self.source_id,
            source_version=self.source_version,
        )
        contract = self.contract_for(draft.event_kind)
        scopes = contract.validate_draft(draft)
        expected_scopes = protected_execution_history_scopes(binding)
        if scopes != expected_scopes:  # pragma: no cover - defensive contract pairing
            raise ProtectedExecutionProjectionError(
                "projected protected history scopes do not match the source binding"
            )
        return draft


def _validate_source_statuses(source_event: ProtectedExecutionEvent) -> None:
    if source_event.from_status is not None and type(
        source_event.from_status
    ) is not ProtectedExecutionStatus:
        raise ProtectedExecutionProjectionError("source from_status is malformed")
    if type(source_event.to_status) is not ProtectedExecutionStatus:
        raise ProtectedExecutionProjectionError("source to_status is malformed")


def _require_transition(
    source_event: ProtectedExecutionEvent,
    *,
    from_statuses: frozenset[ProtectedExecutionStatus],
    to_statuses: frozenset[ProtectedExecutionStatus],
) -> None:
    if source_event.from_status not in from_statuses or source_event.to_status not in to_statuses:
        raise ProtectedExecutionProjectionError(
            f"protected event {source_event.event_type!r} has an impossible status transition"
        )


def _classify_source_event(
    source_event: ProtectedExecutionEvent,
) -> _ProjectionSemantics | None:
    if source_event.event_type in _IGNORED_SOURCE_EVENT_TYPES:
        return None
    if source_event.event_type == "dispatch-started":
        _require_transition(
            source_event,
            from_statuses=frozenset({ProtectedExecutionStatus.EXECUTING}),
            to_statuses=frozenset({ProtectedExecutionStatus.EXECUTING}),
        )
        return _ProjectionSemantics(
            event_kind=PROTECTED_HANDOFF_EVENT_KIND,
            lifecycle_slot=LifecycleSlot.CONNECTOR_HANDOFF,
            outcome=EventOutcome.UNKNOWN,
            observed_at=None,
            facts={"dispatch_started": True},
        )
    if source_event.event_type == "connector-receipt-recorded":
        _require_transition(
            source_event,
            from_statuses=frozenset(
                {
                    ProtectedExecutionStatus.EXECUTING,
                    ProtectedExecutionStatus.OUTCOME_UNKNOWN,
                }
            ),
            to_statuses=frozenset(
                {
                    ProtectedExecutionStatus.EXECUTING,
                    ProtectedExecutionStatus.OUTCOME_UNKNOWN,
                }
            ),
        )
        if source_event.from_status is not source_event.to_status:
            raise ProtectedExecutionProjectionError(
                "connector receipt cannot itself settle protected execution"
            )
        connector_outcome = _connector_outcome(source_event.evidence, required=True)
        observed_at = _observed_at(source_event.evidence, source_event.recorded_at)
        evidence_id = _required_identity(source_event.evidence, "connector_evidence_id")
        external_operation_id = _optional_identity(
            source_event.evidence, "external_operation_id"
        )
        if connector_outcome is not ConnectorOutcome.UNKNOWN and external_operation_id is None:
            raise ProtectedExecutionProjectionError(
                "terminal connector observation needs an external operation id"
            )
        facts: dict[str, EventFactValue] = {
            "connector_evidence_id": evidence_id,
            "connector_outcome": connector_outcome.value,
        }
        if external_operation_id is not None:
            facts["external_operation_id"] = external_operation_id
        return _ProjectionSemantics(
            event_kind=PROTECTED_OBSERVATION_EVENT_KIND,
            lifecycle_slot=LifecycleSlot.CONNECTOR_OBSERVATION,
            outcome=_event_outcome(connector_outcome),
            observed_at=observed_at,
            facts=facts,
        )
    if source_event.event_type in {
        "expired-dispatch-quarantined",
        "outcome-quarantined",
    }:
        _require_transition(
            source_event,
            from_statuses=frozenset({ProtectedExecutionStatus.EXECUTING}),
            to_statuses=frozenset({ProtectedExecutionStatus.OUTCOME_UNKNOWN}),
        )
        reason = (
            "expired-dispatch"
            if source_event.event_type == "expired-dispatch-quarantined"
            else _required_text(source_event.evidence, "reason")
        )
        facts = {"uncertainty_reason": reason}
        external_operation_id = _optional_identity(
            source_event.evidence, "external_operation_id"
        )
        if external_operation_id is not None:
            facts["external_operation_id"] = external_operation_id
        return _ProjectionSemantics(
            event_kind=PROTECTED_UNCERTAINTY_EVENT_KIND,
            lifecycle_slot=LifecycleSlot.CONNECTOR_OBSERVATION,
            outcome=EventOutcome.UNKNOWN,
            observed_at=None,
            facts=facts,
        )
    if source_event.event_type == "reconciliation-attempted":
        statuses = frozenset(
            {
                ProtectedExecutionStatus.EXECUTING,
                ProtectedExecutionStatus.OUTCOME_UNKNOWN,
            }
        )
        _require_transition(
            source_event,
            from_statuses=statuses,
            to_statuses=statuses,
        )
        if source_event.from_status is not source_event.to_status:
            raise ProtectedExecutionProjectionError(
                "reconciliation attempt cannot itself change protected status"
            )
        reconciliation_outcome = _connector_outcome(source_event.evidence, required=False)
        facts = _reconciliation_facts(source_event.evidence, reconciliation_outcome)
        return _ProjectionSemantics(
            event_kind=PROTECTED_RECONCILIATION_EVENT_KIND,
            lifecycle_slot=LifecycleSlot.CONNECTOR_RECONCILIATION,
            outcome=(
                EventOutcome.UNKNOWN
                if reconciliation_outcome is None
                else _event_outcome(reconciliation_outcome)
            ),
            observed_at=None,
            facts=facts,
        )
    if source_event.event_type == "outcome-remains-quarantined":
        _require_transition(
            source_event,
            from_statuses=frozenset(
                {
                    ProtectedExecutionStatus.EXECUTING,
                    ProtectedExecutionStatus.OUTCOME_UNKNOWN,
                }
            ),
            to_statuses=frozenset({ProtectedExecutionStatus.OUTCOME_UNKNOWN}),
        )
        facts = {"uncertainty_reason": _required_text(source_event.evidence, "reason")}
        external_operation_id = _optional_identity(
            source_event.evidence, "external_operation_id"
        )
        if external_operation_id is not None:
            facts["external_operation_id"] = external_operation_id
        return _ProjectionSemantics(
            event_kind=PROTECTED_RECONCILIATION_EVENT_KIND,
            lifecycle_slot=LifecycleSlot.CONNECTOR_RECONCILIATION,
            outcome=EventOutcome.UNKNOWN,
            observed_at=None,
            facts=facts,
        )
    if source_event.event_type == "terminal-position-recorded":
        _require_transition(
            source_event,
            from_statuses=frozenset(
                {
                    ProtectedExecutionStatus.EXECUTING,
                    ProtectedExecutionStatus.OUTCOME_UNKNOWN,
                }
            ),
            to_statuses=frozenset(
                {ProtectedExecutionStatus.SUCCEEDED, ProtectedExecutionStatus.FAILED}
            ),
        )
        entitlement_state = _required_entitlement_state(source_event.evidence)
        expected_entitlement = (
            EntitlementState.CONSUMED
            if source_event.to_status is ProtectedExecutionStatus.SUCCEEDED
            else EntitlementState.RELEASED
        )
        if entitlement_state is not expected_entitlement:
            raise ProtectedExecutionProjectionError(
                "terminal connector settlement has an inconsistent entitlement state"
            )
        return _ProjectionSemantics(
            event_kind=PROTECTED_SETTLEMENT_EVENT_KIND,
            lifecycle_slot=LifecycleSlot.CONNECTOR_SETTLEMENT,
            outcome=(
                EventOutcome.CONFIRMED
                if source_event.to_status is ProtectedExecutionStatus.SUCCEEDED
                else EventOutcome.FAILED
            ),
            observed_at=None,
            facts={
                "connector_evidence_id": _required_identity(
                    source_event.evidence, "connector_evidence_id"
                ),
                "entitlement_id": _required_identity(
                    source_event.evidence, "entitlement_id"
                ),
                "entitlement_state": entitlement_state.value,
            },
        )
    raise ProtectedExecutionProjectionError(
        f"unsupported protected source event type {source_event.event_type!r}"
    )


def _deduplication_key(
    *,
    producer_id: str,
    source_id: str,
    execution_id: str,
    source_sequence: int,
) -> str:
    digest = hashlib.sha256()
    for value in (producer_id, source_id, execution_id, str(source_sequence)):
        encoded = value.encode("utf-8")
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
    return f"protected-projection-v1:{digest.hexdigest()}"


def _required_identity(evidence: Mapping[str, JsonValue], name: str) -> str:
    value = evidence.get(name)
    try:
        return canonical_identity(value, f"protected event evidence {name}")
    except ValueError as exc:
        raise ProtectedExecutionProjectionError(str(exc)) from exc


def _optional_identity(evidence: Mapping[str, JsonValue], name: str) -> str | None:
    value = evidence.get(name)
    if value is None:
        return None
    try:
        return canonical_identity(value, f"protected event evidence {name}")
    except ValueError as exc:
        raise ProtectedExecutionProjectionError(str(exc)) from exc


def _required_text(evidence: Mapping[str, JsonValue], name: str) -> str:
    value = evidence.get(name)
    if (
        type(value) is not str
        or not value
        or len(value) > 1024
        or any(ord(character) < 0x20 for character in value)
    ):
        raise ProtectedExecutionProjectionError(
            f"protected event evidence {name} must be bounded provider text"
        )
    return value


def _observed_at(
    evidence: Mapping[str, JsonValue],
    recorded_at: datetime,
) -> datetime:
    raw = evidence.get("connector_observed_at")
    if type(raw) is not str:
        raise ProtectedExecutionProjectionError(
            "connector observation requires connector_observed_at"
        )
    try:
        observed_at = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        aware_datetime(observed_at, "connector observed_at")
    except (TypeError, ValueError) as exc:
        raise ProtectedExecutionProjectionError(
            "connector_observed_at must be an aware ISO-8601 timestamp"
        ) from exc
    if observed_at > recorded_at:
        raise ProtectedExecutionProjectionError(
            "connector_observed_at cannot follow the protected event record time"
        )
    return observed_at


@overload
def _connector_outcome(
    evidence: Mapping[str, JsonValue],
    *,
    required: Literal[True],
) -> ConnectorOutcome: ...


@overload
def _connector_outcome(
    evidence: Mapping[str, JsonValue],
    *,
    required: Literal[False],
) -> ConnectorOutcome | None: ...


def _connector_outcome(
    evidence: Mapping[str, JsonValue],
    *,
    required: bool,
) -> ConnectorOutcome | None:
    value = evidence.get("outcome")
    if value is None and not required:
        return None
    if type(value) is not str:
        raise ProtectedExecutionProjectionError(
            "connector evidence outcome must be succeeded, failed, or unknown"
        )
    try:
        return ConnectorOutcome(value)
    except ValueError as exc:
        raise ProtectedExecutionProjectionError(
            "connector evidence outcome must be succeeded, failed, or unknown"
        ) from exc


def _event_outcome(outcome: ConnectorOutcome) -> EventOutcome:
    if outcome is ConnectorOutcome.SUCCEEDED:
        return EventOutcome.CONFIRMED
    if outcome is ConnectorOutcome.FAILED:
        return EventOutcome.FAILED
    return EventOutcome.UNKNOWN


def _reconciliation_facts(
    evidence: Mapping[str, JsonValue],
    connector_outcome: ConnectorOutcome | None,
) -> dict[str, EventFactValue]:
    facts: dict[str, EventFactValue] = {}
    evidence_id = _optional_identity(evidence, "connector_evidence_id")
    external_operation_id = _optional_identity(evidence, "external_operation_id")
    reason = evidence.get("reason")
    if connector_outcome is not None and evidence_id is None:
        raise ProtectedExecutionProjectionError(
            "reported reconciliation outcome requires connector evidence identity"
        )
    if evidence_id is not None:
        facts["connector_evidence_id"] = evidence_id
    if connector_outcome is not None:
        facts["connector_outcome"] = connector_outcome.value
    if external_operation_id is not None:
        facts["external_operation_id"] = external_operation_id
    if reason is not None:
        facts["uncertainty_reason"] = _required_text(evidence, "reason")
    return facts


def _required_entitlement_state(
    evidence: Mapping[str, JsonValue],
) -> EntitlementState:
    value = evidence.get("entitlement_state")
    if type(value) is not str:
        raise ProtectedExecutionProjectionError(
            "connector settlement requires an entitlement state"
        )
    try:
        return EntitlementState(value)
    except ValueError as exc:
        raise ProtectedExecutionProjectionError(
            "connector settlement has an invalid entitlement state"
        ) from exc


__all__ = [
    "PROTECTED_HANDOFF_EVENT_KIND",
    "PROTECTED_OBSERVATION_EVENT_KIND",
    "PROTECTED_RECONCILIATION_EVENT_KIND",
    "PROTECTED_SETTLEMENT_EVENT_KIND",
    "PROTECTED_UNCERTAINTY_EVENT_KIND",
    "ProtectedExecutionHistoryProjector",
    "ProtectedExecutionProjectionError",
    "protected_execution_history_scopes",
]
