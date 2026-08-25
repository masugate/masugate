"""Immutable, provider-authenticated event-history records.

The append boundary deliberately has two representations.  A
``GovernanceEventDraft`` contains the semantic lifecycle transition and its
deduplication digest.  The coordinated store turns it into a
``GovernanceEvent`` by assigning an immutable provider event id and one
monotonic sequence for every affected scope.  Keeping those generated fields
out of the payload digest lets an exact append retry compare semantic content
before it allocates any new sequence numbers.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import cast

from masugate.model import Duration, JsonValue, Scalar
from masugate.provider_assembly import LifecycleSlot as LifecycleSlot

type EventFactValue = Scalar | Duration

_FACT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$", re.ASCII)
_SHA256 = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_MAX_SIGNED_64 = 2**63 - 1


class EventOutcome(StrEnum):
    """Explicit provider outcome; ``unknown`` is never collapsed into failure."""

    ADMITTED = "admitted"
    ALLOWED = "allowed"
    DENIED = "denied"
    ESCALATED = "escalated"
    PENDING = "pending"
    RESERVED = "reserved"
    COMMITTED = "committed"
    CONFIRMED = "confirmed"
    FAILED = "failed"
    UNKNOWN = "unknown"
    RELEASED = "released"
    QUARANTINED = "quarantined"


class EventTimestampMeaning(StrEnum):
    """Which provider-owned instant controls the event's temporal meaning."""

    PROTECTED_ADMISSION = "protected-admission-time"
    DECISION_RECORDED = "decision-recorded-time"
    RESERVATION_RECORDED = "reservation-recorded-time"
    TRANSACTION_RECORDED = "transaction-recorded-time"
    REVIEW_RECORDED = "review-recorded-time"
    CONNECTOR_RECORDED = "connector-recorded-time"
    EXTERNAL_OBSERVED = "external-observed-time"

    @property
    def requires_observed_at(self) -> bool:
        return self is EventTimestampMeaning.EXTERNAL_OBSERVED


class DeduplicationModel(StrEnum):
    """Named retry identity models supported by the fixed provider surface."""

    LIFECYCLE_TRANSITION_V1 = "lifecycle-transition-v1"
    PROTECTED_EVIDENCE_PROJECTION_V1 = "protected-evidence-projection-v1"
    FRONT_DOOR_ATTEMPT_V1 = "front-door-attempt-v1"


def canonical_identity(value: object, field_name: str, *, maximum: int = 255) -> str:
    """Validate an unambiguous printable identity retained in durable evidence."""

    if not (
        type(value) is str
        and 0 < len(value) <= maximum
        and value.strip() == value
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    ):
        raise ValueError(f"{field_name} must be a canonical identity")
    return value


def canonical_scope(value: object, field_name: str = "history scope") -> str:
    """Validate a bounded provider-owned logical scope."""

    return canonical_identity(value, field_name, maximum=1024)


def canonical_fact_name(value: object, field_name: str = "event fact name") -> str:
    if type(value) is not str or _FACT_NAME.fullmatch(value) is None:
        raise ValueError(f"{field_name} must be a canonical identifier")
    return value


def aware_datetime(value: object, field_name: str) -> datetime:
    if type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value


def sha256_digest(value: object, field_name: str) -> str:
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{field_name} must be a lowercase SHA-256 digest")
    return value


def positive_signed_64(value: object, field_name: str) -> int:
    if type(value) is not int or not 1 <= value <= _MAX_SIGNED_64:
        raise ValueError(f"{field_name} must be a positive signed 64-bit integer")
    return value


def nonnegative_signed_64(value: object, field_name: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_SIGNED_64:
        raise ValueError(f"{field_name} must be a non-negative signed 64-bit integer")
    return value


def _fact_json(value: EventFactValue) -> JsonValue:
    if type(value) is bool:
        return value
    if type(value) is int:
        if not -(2**63) <= value <= _MAX_SIGNED_64:
            raise ValueError("event integer fact must fit a signed 64-bit integer")
        return value
    if type(value) is str:
        if not value or len(value) > 1024 or any(ord(character) < 0x20 for character in value):
            raise ValueError("event string fact must be non-empty, bounded, and control-free")
        return value
    if type(value) is Duration:
        nonnegative_signed_64(value.seconds, "event duration fact")
        return {"duration_seconds": value.seconds}
    raise TypeError("event facts support only Bool, Int, String, and Duration")


def _canonical_time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json(value: JsonValue) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class GovernanceEventDraft:
    """Semantic event proposed to the resource-owned append transaction."""

    deduplication_key: str
    schema_version: int
    event_kind: str
    lifecycle_slot: LifecycleSlot
    operation_id: str
    attempt_id: str
    idempotency_key: str
    logical_request_id: str
    principal_id: str
    action: str
    recorded_at: datetime
    observed_at: datetime | None
    outcome: EventOutcome
    facts: Mapping[str, EventFactValue]
    producer_id: str
    source_id: str
    source_version: str
    payload_digest: str = field(init=False)

    def __post_init__(self) -> None:
        for field_name in (
            "deduplication_key",
            "event_kind",
            "operation_id",
            "attempt_id",
            "idempotency_key",
            "logical_request_id",
            "principal_id",
            "action",
            "producer_id",
            "source_id",
            "source_version",
        ):
            canonical_identity(getattr(self, field_name), field_name)
        positive_signed_64(self.schema_version, "event schema_version")
        if type(self.lifecycle_slot) is not LifecycleSlot:
            raise TypeError("event lifecycle_slot must be a LifecycleSlot")
        if type(self.outcome) is not EventOutcome:
            raise TypeError("event outcome must be an EventOutcome")
        aware_datetime(self.recorded_at, "event recorded_at")
        if self.observed_at is not None:
            aware_datetime(self.observed_at, "event observed_at")

        facts = dict(self.facts)
        for fact_name, value in facts.items():
            canonical_fact_name(fact_name)
            _fact_json(value)
        object.__setattr__(self, "facts", MappingProxyType(facts))
        object.__setattr__(self, "payload_digest", self.compute_payload_digest())

    def canonical_payload(self) -> dict[str, JsonValue]:
        """Return exactly the semantic content compared on a dedupe conflict.

        The deduplication key is the lookup identity, so it is not repeated in
        the compared payload.  Store-assigned event ids and scope sequences are
        also intentionally absent.
        """

        payload: dict[str, JsonValue] = {
            "action": self.action,
            "attempt_id": self.attempt_id,
            "event_kind": self.event_kind,
            "facts": {
                name: _fact_json(value) for name, value in sorted(self.facts.items())
            },
            "idempotency_key": self.idempotency_key,
            "lifecycle_slot": self.lifecycle_slot.value,
            "logical_request_id": self.logical_request_id,
            "operation_id": self.operation_id,
            "outcome": self.outcome.value,
            "principal_id": self.principal_id,
            "producer_id": self.producer_id,
            "recorded_at": _canonical_time(self.recorded_at),
            "schema_version": self.schema_version,
            "source_id": self.source_id,
            "source_version": self.source_version,
        }
        if self.observed_at is not None:
            payload["observed_at"] = _canonical_time(self.observed_at)
        return payload

    def compute_payload_digest(self) -> str:
        encoded = _canonical_json(cast(JsonValue, self.canonical_payload()))
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def with_storage_identity(
        self,
        *,
        provider_event_id: str,
        scope_sequences: Mapping[str, int],
    ) -> GovernanceEvent:
        """Attach authoritative storage identity after a successful append."""

        return GovernanceEvent(
            deduplication_key=self.deduplication_key,
            schema_version=self.schema_version,
            event_kind=self.event_kind,
            lifecycle_slot=self.lifecycle_slot,
            operation_id=self.operation_id,
            attempt_id=self.attempt_id,
            idempotency_key=self.idempotency_key,
            logical_request_id=self.logical_request_id,
            principal_id=self.principal_id,
            action=self.action,
            recorded_at=self.recorded_at,
            observed_at=self.observed_at,
            outcome=self.outcome,
            facts=self.facts,
            producer_id=self.producer_id,
            source_id=self.source_id,
            source_version=self.source_version,
            provider_event_id=provider_event_id,
            scope_sequences=scope_sequences,
        )


@dataclass(frozen=True)
class GovernanceEvent(GovernanceEventDraft):
    """Persisted immutable event with authoritative per-scope ordering."""

    provider_event_id: str
    scope_sequences: Mapping[str, int]

    def __post_init__(self) -> None:
        super().__post_init__()
        canonical_identity(self.provider_event_id, "provider_event_id")
        sequences = dict(self.scope_sequences)
        if not sequences:
            raise ValueError("persisted event must belong to at least one history scope")
        for scope, sequence in sequences.items():
            canonical_scope(scope)
            positive_signed_64(sequence, f"scope sequence for {scope!r}")
        if tuple(sequences) != tuple(sorted(sequences)):
            raise ValueError("event scope sequences must be in canonical scope order")
        object.__setattr__(self, "scope_sequences", MappingProxyType(sequences))

    def sequence_for(self, scope: str) -> int:
        canonical_scope(scope)
        try:
            return self.scope_sequences[scope]
        except KeyError as exc:
            raise ValueError(f"event does not belong to history scope {scope!r}") from exc
