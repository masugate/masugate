"""Provider-owned contracts for authenticated governance event kinds."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from masugate.errors import ContractError
from masugate.model import Duration, TypeName

from .model import (
    DeduplicationModel,
    EventFactValue,
    EventOutcome,
    EventTimestampMeaning,
    GovernanceEvent,
    GovernanceEventDraft,
    LifecycleSlot,
    canonical_fact_name,
    canonical_identity,
    canonical_scope,
    positive_signed_64,
)

type EventScopeResolver = Callable[[GovernanceEventDraft], tuple[str, ...]]


class EventHistoryContractError(ContractError):
    """An event or fixed history contract is ambiguous or malformed."""


@dataclass(frozen=True, order=True)
class EventSourceIdentity:
    """One allowlisted producer/source/version tuple."""

    producer_id: str
    source_id: str
    source_version: str

    def __post_init__(self) -> None:
        for field_name in ("producer_id", "source_id", "source_version"):
            canonical_identity(getattr(self, field_name), f"event source {field_name}")


def fact_value_matches_type(value: EventFactValue, expected: TypeName) -> bool:
    if expected is TypeName.BOOL:
        return type(value) is bool
    if expected is TypeName.INT:
        return type(value) is int
    if expected is TypeName.STRING:
        return type(value) is str
    if expected is TypeName.DURATION:
        return type(value) is Duration and type(value.seconds) is int
    return False


@dataclass(frozen=True)
class EventKindContract:
    """Complete mediation contract for one versioned lifecycle event kind.

    ``scope_resolver`` runs over provider-certified envelope fields and typed
    facts, never caller trace metadata.  It must return a sorted tuple so every
    implementation acquires and advances the same scope set deterministically.
    """

    name: str
    contract_version: str
    schema_version: int
    lifecycle_slot: LifecycleSlot
    timestamp_meaning: EventTimestampMeaning
    timestamp_source_id: str
    allowed_sources: frozenset[EventSourceIdentity]
    fact_types: Mapping[str, TypeName]
    optional_facts: frozenset[str]
    allowed_outcomes: frozenset[EventOutcome]
    deduplication_model: DeduplicationModel
    scope_derivation_id: str
    scope_resolver: EventScopeResolver
    maximum_window: Duration
    retention: Duration

    def __post_init__(self) -> None:
        # Import at construction time as well as through the event model so a
        # malformed look-alike StrEnum cannot cross the generic lifecycle API.
        for field_name in (
            "name",
            "contract_version",
            "timestamp_source_id",
            "scope_derivation_id",
        ):
            canonical_identity(getattr(self, field_name), f"event contract {field_name}")
        positive_signed_64(self.schema_version, "event contract schema_version")
        if type(self.lifecycle_slot) is not LifecycleSlot:
            raise TypeError("event contract lifecycle_slot must be a LifecycleSlot")
        if type(self.timestamp_meaning) is not EventTimestampMeaning:
            raise TypeError("timestamp_meaning must be an EventTimestampMeaning")
        if type(self.deduplication_model) is not DeduplicationModel:
            raise TypeError("deduplication_model must be a DeduplicationModel")
        if not callable(self.scope_resolver):
            raise TypeError("event contract scope_resolver must be callable")

        sources = frozenset(self.allowed_sources)
        if not sources or any(type(source) is not EventSourceIdentity for source in sources):
            raise EventHistoryContractError("event contract needs typed allowlisted sources")
        object.__setattr__(self, "allowed_sources", sources)

        fact_types = dict(sorted(self.fact_types.items()))
        for fact_name, fact_type in fact_types.items():
            try:
                canonical_fact_name(fact_name, "event contract fact name")
            except ValueError as exc:
                raise EventHistoryContractError(str(exc)) from exc
            if type(fact_type) is not TypeName:
                raise EventHistoryContractError(
                    f"event fact {fact_name!r} must declare an exact TypeName"
                )
        optional_facts = frozenset(self.optional_facts)
        if not optional_facts <= fact_types.keys():
            raise EventHistoryContractError("optional event facts must be allowlisted")
        object.__setattr__(self, "fact_types", MappingProxyType(fact_types))
        object.__setattr__(self, "optional_facts", optional_facts)

        outcomes = frozenset(self.allowed_outcomes)
        if not outcomes or any(type(outcome) is not EventOutcome for outcome in outcomes):
            raise EventHistoryContractError("event contract needs typed allowed outcomes")
        object.__setattr__(self, "allowed_outcomes", outcomes)

        maximum_window = _positive_duration(self.maximum_window, "maximum_window")
        retention = _positive_duration(self.retention, "retention")
        if retention.seconds < maximum_window.seconds:
            raise EventHistoryContractError(
                "event retention must cover the event kind's maximum policy window"
            )

    @property
    def required_facts(self) -> frozenset[str]:
        return frozenset(self.fact_types) - self.optional_facts

    def source_identity(self, event: GovernanceEventDraft) -> EventSourceIdentity:
        return EventSourceIdentity(event.producer_id, event.source_id, event.source_version)

    def derive_scopes(self, event: GovernanceEventDraft) -> tuple[str, ...]:
        """Resolve and validate the event's complete deterministic write set."""

        scopes = self.scope_resolver(event)
        if type(scopes) is not tuple or not scopes:
            raise EventHistoryContractError("event scope resolver must return a non-empty tuple")
        for scope in scopes:
            try:
                canonical_scope(scope)
            except ValueError as exc:
                raise EventHistoryContractError(str(exc)) from exc
        if scopes != tuple(sorted(set(scopes))):
            raise EventHistoryContractError("event scopes must be sorted and unique")
        return scopes

    def validate_draft(self, event: GovernanceEventDraft) -> tuple[str, ...]:
        """Validate an append proposal and return its authoritative scopes."""

        if not isinstance(event, GovernanceEventDraft):
            raise EventHistoryContractError("event contract requires a GovernanceEventDraft")
        if event.event_kind != self.name:
            raise EventHistoryContractError("event kind does not match its contract")
        if event.schema_version != self.schema_version:
            raise EventHistoryContractError("event schema version does not match its contract")
        if event.lifecycle_slot is not self.lifecycle_slot:
            raise EventHistoryContractError("event lifecycle slot does not match its contract")
        if self.source_identity(event) not in self.allowed_sources:
            raise EventHistoryContractError("event producer/source/version is not allowlisted")
        if event.outcome not in self.allowed_outcomes:
            raise EventHistoryContractError("event outcome is not allowed for this kind")

        supplied = frozenset(event.facts)
        if not self.required_facts <= supplied:
            missing = sorted(self.required_facts - supplied)
            raise EventHistoryContractError(f"event is missing required facts: {missing!r}")
        if not supplied <= self.fact_types.keys():
            extra = sorted(supplied - self.fact_types.keys())
            raise EventHistoryContractError(f"event has undeclared facts: {extra!r}")
        for fact_name, value in event.facts.items():
            expected = self.fact_types[fact_name]
            if not fact_value_matches_type(value, expected):
                raise EventHistoryContractError(
                    f"event fact {fact_name!r} does not match {expected.value}"
                )

        if self.timestamp_meaning.requires_observed_at:
            if event.observed_at is None:
                raise EventHistoryContractError(
                    "external-observed event requires authoritative observed_at"
                )
            if event.observed_at > event.recorded_at:
                raise EventHistoryContractError(
                    "external observed_at cannot follow provider recorded_at"
                )
        elif event.observed_at is not None:
            raise EventHistoryContractError(
                "recorded-time event cannot carry an ambiguously authoritative observed_at"
            )
        return self.derive_scopes(event)

    def validate_event(self, event: GovernanceEvent) -> tuple[str, ...]:
        """Validate both semantic content and assigned per-scope order."""

        if type(event) is not GovernanceEvent:
            raise EventHistoryContractError("persisted history record must be GovernanceEvent")
        scopes = self.validate_draft(event)
        if tuple(event.scope_sequences) != scopes:
            raise EventHistoryContractError(
                "persisted event scope sequences do not match authoritative derivation"
            )
        return scopes


def validate_exact_replay(
    existing: GovernanceEvent,
    proposed: GovernanceEventDraft,
) -> GovernanceEvent:
    """Return the existing event only for an identical deduplicated retry.

    Store implementations call this after a deduplication-key conflict.  A key
    collision with different semantic content is corruption or caller misuse,
    never an idempotent success.
    """

    if type(existing) is not GovernanceEvent or not isinstance(
        proposed, GovernanceEventDraft
    ):
        raise EventHistoryContractError(
            "deduplication comparison requires persisted and proposed event records"
        )
    if existing.deduplication_key != proposed.deduplication_key:
        raise EventHistoryContractError("events do not share a deduplication identity")
    if existing.payload_digest != proposed.payload_digest:
        raise EventHistoryContractError(
            "deduplication identity was reused with different event content"
        )
    return existing


def _positive_duration(value: object, field_name: str) -> Duration:
    if (
        type(value) is not Duration
        or type(value.seconds) is not int
        or not 1 <= value.seconds <= 2**63 - 1
    ):
        raise EventHistoryContractError(
            f"event contract {field_name} must be a positive signed 64-bit Duration"
        )
    return value
