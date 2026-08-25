"""Fixed, typed, bounded event-history query specifications and primitives."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import cast

from masugate.contracts import (
    GovernanceViewContract,
    ProviderIdentity,
    ScopeResolver,
    ViewResolver,
)
from masugate.model import Duration, JsonValue, Scalar, TypeName

from .contracts import EventHistoryContractError
from .model import (
    EventFactValue,
    EventOutcome,
    GovernanceEvent,
    aware_datetime,
    canonical_fact_name,
    canonical_identity,
    canonical_scope,
    nonnegative_signed_64,
    positive_signed_64,
    sha256_digest,
)

TRANSFER_ADMISSION_EVENT_KIND = "history.transfer.protected-admission.v1"
BOUND_APPROVAL_EVENT_KIND = "history.approval.bound.v1"


class HistoryEvaluationError(EventHistoryContractError):
    """A bounded query cannot be evaluated from the supplied event prefix."""


class HistoryOperation(StrEnum):
    EXISTS = "exists"
    COUNT = "count"
    DISTINCT_COUNT = "distinct-count"
    SUM = "sum"


class EventTimeBasis(StrEnum):
    RECORDED_AT = "recorded-at"
    OBSERVED_AT = "observed-at"


class WindowBoundary(StrEnum):
    INCLUSIVE = "inclusive"
    EXCLUSIVE = "exclusive"


class CurrentEventSemantics(StrEnum):
    """When an event from the current governed lifecycle becomes visible."""

    INCLUDE_AFTER_PROTECTED_ADMISSION = "include-after-protected-admission"
    INCLUDE_AFTER_MATCHING_EVENT = "include-after-matching-event"
    COMMITTED_EFFECT_ONLY = "committed-effect-only"
    EXCLUDE_CURRENT_OPERATION = "exclude-current-operation"


class LateEventBehavior(StrEnum):
    """How a fixed view treats an observation received after its source time."""

    PROVIDER_RECORDED_ORDER = "provider-recorded-order"
    OBSERVED_TIME_AT_RECORDED_CUTOFF = "observed-time-at-recorded-cutoff"


class IncompleteEvidenceBehavior(StrEnum):
    FAIL_CLOSED = "fail-closed"
    PRESERVE_UNKNOWN_OUTCOME = "preserve-unknown-outcome"


@dataclass(frozen=True, order=True)
class FactArgumentBinding:
    """Require one allowlisted event fact to equal one typed view argument."""

    fact_name: str
    argument_index: int

    def __post_init__(self) -> None:
        canonical_fact_name(self.fact_name, "history predicate fact")
        nonnegative_signed_64(self.argument_index, "history predicate argument index")


@dataclass(frozen=True)
class HistoryWindow:
    lower: datetime
    upper: datetime
    lower_boundary: WindowBoundary = WindowBoundary.EXCLUSIVE
    upper_boundary: WindowBoundary = WindowBoundary.INCLUSIVE

    def __post_init__(self) -> None:
        aware_datetime(self.lower, "history window lower bound")
        aware_datetime(self.upper, "history window upper bound")
        if self.lower >= self.upper:
            raise ValueError("history window lower bound must precede upper bound")
        if type(self.lower_boundary) is not WindowBoundary:
            raise TypeError("history lower boundary must be a WindowBoundary")
        if type(self.upper_boundary) is not WindowBoundary:
            raise TypeError("history upper boundary must be a WindowBoundary")

    def contains(self, value: datetime) -> bool:
        aware_datetime(value, "history event timestamp")
        lower_ok = (
            value > self.lower
            if self.lower_boundary is WindowBoundary.EXCLUSIVE
            else value >= self.lower
        )
        upper_ok = (
            value < self.upper
            if self.upper_boundary is WindowBoundary.EXCLUSIVE
            else value <= self.upper
        )
        return lower_ok and upper_ok


@dataclass(frozen=True)
class HistoryViewSpec:
    """Serializable specification for one named, non-programmable history view."""

    name: str
    query_version: str
    argument_types: tuple[TypeName, ...]
    return_type: TypeName
    operation: HistoryOperation
    event_kinds: tuple[str, ...]
    included_outcomes: frozenset[EventOutcome]
    fact_argument_bindings: tuple[FactArgumentBinding, ...]
    value_fact: str | None
    window_argument_index: int
    scope_argument_indices: tuple[int, ...]
    time_basis: EventTimeBasis
    current_event_semantics: CurrentEventSemantics
    late_event_behavior: LateEventBehavior
    incomplete_evidence_behavior: IncompleteEvidenceBehavior
    maximum_window: Duration
    retention: Duration
    replay_horizon: Duration
    max_events_scanned: int
    maximum_absolute_result: int
    max_latency_ms: int
    lower_boundary: WindowBoundary = WindowBoundary.EXCLUSIVE
    upper_boundary: WindowBoundary = WindowBoundary.INCLUSIVE

    def __post_init__(self) -> None:
        canonical_identity(self.name, "history view name")
        canonical_identity(self.query_version, "history query version")
        argument_types = tuple(self.argument_types)
        if not argument_types or any(type(item) is not TypeName for item in argument_types):
            raise EventHistoryContractError("history view needs exact argument TypeNames")
        object.__setattr__(self, "argument_types", argument_types)
        if type(self.return_type) is not TypeName:
            raise TypeError("history return_type must be a TypeName")
        if type(self.operation) is not HistoryOperation:
            raise TypeError("history operation must be a HistoryOperation")

        expected_return = (
            TypeName.BOOL if self.operation is HistoryOperation.EXISTS else TypeName.INT
        )
        if self.return_type is not expected_return:
            raise EventHistoryContractError(
                f"history {self.operation.value} must return {expected_return.value}"
            )

        event_kinds = tuple(self.event_kinds)
        for event_kind in event_kinds:
            canonical_identity(event_kind, "history event kind")
        if not event_kinds or event_kinds != tuple(sorted(set(event_kinds))):
            raise EventHistoryContractError("history event kinds must be sorted and unique")
        object.__setattr__(self, "event_kinds", event_kinds)

        outcomes = frozenset(self.included_outcomes)
        if not outcomes or any(type(item) is not EventOutcome for item in outcomes):
            raise EventHistoryContractError("history view needs typed included outcomes")
        object.__setattr__(self, "included_outcomes", outcomes)

        bindings = tuple(self.fact_argument_bindings)
        if any(type(binding) is not FactArgumentBinding for binding in bindings):
            raise EventHistoryContractError("history predicates must be FactArgumentBindings")
        if bindings != tuple(sorted(set(bindings))):
            raise EventHistoryContractError("history fact bindings must be sorted and unique")
        bound_facts: set[str] = set()
        for binding in bindings:
            if binding.fact_name in bound_facts:
                raise EventHistoryContractError("a history fact may bind only one argument")
            bound_facts.add(binding.fact_name)
            if binding.argument_index >= len(self.argument_types):
                raise EventHistoryContractError("history predicate argument index is out of range")
            if self.argument_types[binding.argument_index] is TypeName.DURATION:
                raise EventHistoryContractError("history fact predicates cannot bind the window")
        object.__setattr__(self, "fact_argument_bindings", bindings)

        nonnegative_signed_64(self.window_argument_index, "history window argument index")
        if (
            self.window_argument_index >= len(self.argument_types)
            or self.argument_types[self.window_argument_index] is not TypeName.DURATION
        ):
            raise EventHistoryContractError("history window argument must have Duration type")

        scope_indices = tuple(self.scope_argument_indices)
        if not scope_indices or scope_indices != tuple(sorted(set(scope_indices))):
            raise EventHistoryContractError(
                "history scope argument indices must be sorted and unique"
            )
        for index in scope_indices:
            nonnegative_signed_64(index, "history scope argument index")
            if index >= len(self.argument_types):
                raise EventHistoryContractError("history scope argument index is out of range")
            if self.argument_types[index] is not TypeName.STRING:
                raise EventHistoryContractError(
                    "history scopes may derive only from String arguments"
                )
        object.__setattr__(self, "scope_argument_indices", scope_indices)

        if self.operation in {HistoryOperation.DISTINCT_COUNT, HistoryOperation.SUM}:
            if self.value_fact is None:
                raise EventHistoryContractError(
                    f"history {self.operation.value} requires an allowlisted value fact"
                )
            canonical_fact_name(self.value_fact, "history value fact")
        elif self.value_fact is not None:
            raise EventHistoryContractError(
                f"history {self.operation.value} cannot declare a value fact"
            )

        for enum_value, enum_type, field_name in (
            (self.time_basis, EventTimeBasis, "time_basis"),
            (self.current_event_semantics, CurrentEventSemantics, "current_event_semantics"),
            (self.late_event_behavior, LateEventBehavior, "late_event_behavior"),
            (
                self.incomplete_evidence_behavior,
                IncompleteEvidenceBehavior,
                "incomplete_evidence_behavior",
            ),
            (self.lower_boundary, WindowBoundary, "lower_boundary"),
            (self.upper_boundary, WindowBoundary, "upper_boundary"),
        ):
            if type(enum_value) is not enum_type:
                raise TypeError(f"history {field_name} has an invalid enum value")
        if not (
            self.lower_boundary is WindowBoundary.EXCLUSIVE
            and self.upper_boundary is WindowBoundary.INCLUSIVE
        ):
            raise EventHistoryContractError(
                "V1 history windows have an exclusive lower and inclusive upper bound"
            )
        expected_late_behavior = (
            LateEventBehavior.PROVIDER_RECORDED_ORDER
            if self.time_basis is EventTimeBasis.RECORDED_AT
            else LateEventBehavior.OBSERVED_TIME_AT_RECORDED_CUTOFF
        )
        if self.late_event_behavior is not expected_late_behavior:
            raise EventHistoryContractError("history time basis conflicts with late-event behavior")

        maximum_window = _positive_duration(self.maximum_window, "maximum_window")
        retention = _positive_duration(self.retention, "retention")
        replay_horizon = _positive_duration(self.replay_horizon, "replay_horizon")
        if retention.seconds < maximum_window.seconds:
            raise EventHistoryContractError("history retention must cover maximum_window")
        if retention.seconds < replay_horizon.seconds:
            raise EventHistoryContractError("history retention must cover replay_horizon")
        positive_signed_64(self.max_events_scanned, "history max_events_scanned")
        positive_signed_64(self.maximum_absolute_result, "history maximum_absolute_result")
        if type(self.max_latency_ms) is not int or not 1 <= self.max_latency_ms <= 60_000:
            raise EventHistoryContractError(
                "history max_latency_ms must be an integer between 1 and 60000"
            )

    def validate_arguments(self, arguments: tuple[Scalar | Duration, ...]) -> Duration:
        if type(arguments) is not tuple or len(arguments) != len(self.argument_types):
            raise HistoryEvaluationError("history query argument arity does not match its spec")
        for index, (value, expected) in enumerate(zip(arguments, self.argument_types, strict=True)):
            if not _argument_matches_type(value, expected):
                raise HistoryEvaluationError(
                    f"history argument {index} does not match {expected.value}"
                )
            if type(value) is int and not -(2**63) <= value <= 2**63 - 1:
                raise HistoryEvaluationError("history Int argument must fit signed 64-bit")
            if type(value) is str and (
                not value or len(value) > 1024 or any(ord(character) < 0x20 for character in value)
            ):
                raise HistoryEvaluationError(
                    "history String argument must be non-empty, bounded, and control-free"
                )
        window = arguments[self.window_argument_index]
        if type(window) is not Duration or type(window.seconds) is not int:
            raise HistoryEvaluationError("history window must be a Duration")
        if window.seconds <= 0:
            raise HistoryEvaluationError("history window must be positive")
        if window.seconds > self.maximum_window.seconds:
            raise HistoryEvaluationError("history window exceeds the configured maximum")
        return window

    def window_for(
        self,
        arguments: tuple[Scalar | Duration, ...],
        evaluation_anchor: datetime,
    ) -> HistoryWindow:
        aware_datetime(evaluation_anchor, "history evaluation anchor")
        duration = self.validate_arguments(arguments)
        try:
            lower = evaluation_anchor - timedelta(seconds=duration.seconds)
        except (OverflowError, ValueError) as exc:
            raise HistoryEvaluationError(
                "history window cannot be represented at the evaluation anchor"
            ) from exc
        return HistoryWindow(
            lower=lower,
            upper=evaluation_anchor,
            lower_boundary=self.lower_boundary,
            upper_boundary=self.upper_boundary,
        )

    def to_payload(self) -> dict[str, JsonValue]:
        """Return the complete query semantics retained in replay evidence."""

        return {
            "argument_types": [item.value for item in self.argument_types],
            "current_event_semantics": self.current_event_semantics.value,
            "event_kinds": list(self.event_kinds),
            "fact_argument_bindings": [
                {
                    "argument_index": binding.argument_index,
                    "fact_name": binding.fact_name,
                }
                for binding in self.fact_argument_bindings
            ],
            "included_outcomes": cast(
                list[JsonValue], sorted(item.value for item in self.included_outcomes)
            ),
            "incomplete_evidence_behavior": self.incomplete_evidence_behavior.value,
            "late_event_behavior": self.late_event_behavior.value,
            "lower_boundary": self.lower_boundary.value,
            "max_events_scanned": self.max_events_scanned,
            "max_latency_ms": self.max_latency_ms,
            "maximum_absolute_result": self.maximum_absolute_result,
            "maximum_window_seconds": self.maximum_window.seconds,
            "name": self.name,
            "operation": self.operation.value,
            "query_version": self.query_version,
            "replay_horizon_seconds": self.replay_horizon.seconds,
            "retention_seconds": self.retention.seconds,
            "return_type": self.return_type.value,
            "scope_argument_indices": list(self.scope_argument_indices),
            "time_basis": self.time_basis.value,
            "upper_boundary": self.upper_boundary.value,
            "value_fact": self.value_fact,
            "window_argument_index": self.window_argument_index,
        }

    @property
    def digest(self) -> str:
        encoded = json.dumps(
            self.to_payload(), ensure_ascii=True, sort_keys=True, separators=(",", ":")
        )
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def governance_contract(
        self,
        *,
        owner: str,
        consistency: str,
        scope_resolver: ScopeResolver,
        resolver: ViewResolver,
        provider_identity: ProviderIdentity,
    ) -> GovernanceViewContract:
        """Bind this fixed query to the ordinary policy view ABI."""

        return GovernanceViewContract(
            name=self.name,
            argument_types=self.argument_types,
            return_type=self.return_type,
            owner=owner,
            consistency=consistency,
            max_latency_ms=self.max_latency_ms,
            bounded=True,
            scope_resolver=scope_resolver,
            resolver=resolver,
            provider_identity=provider_identity,
            semantic_digest=self.digest,
        )


@dataclass(frozen=True)
class HistoryQuery:
    spec: HistoryViewSpec
    arguments: tuple[Scalar | Duration, ...]
    evaluation_anchor: datetime
    scope: str
    event_cutoff: int

    def __post_init__(self) -> None:
        if type(self.spec) is not HistoryViewSpec:
            raise TypeError("history query spec must be a HistoryViewSpec")
        self.spec.validate_arguments(self.arguments)
        aware_datetime(self.evaluation_anchor, "history evaluation anchor")
        canonical_scope(self.scope)
        nonnegative_signed_64(self.event_cutoff, "history event cutoff")

    @property
    def window(self) -> HistoryWindow:
        return self.spec.window_for(self.arguments, self.evaluation_anchor)


@dataclass(frozen=True)
class HistoryReplayReference:
    """Locator for a complete scoped prefix retained by the provider.

    ``prefix_digest`` is only a drift detector.  It is not a substitute for
    the complete source prefix addressed by ``history_id``.
    """

    history_id: str
    scope: str
    retained_from: datetime
    replayable_until: datetime
    complete_through_sequence: int
    prefix_digest: str | None = None

    def __post_init__(self) -> None:
        canonical_identity(self.history_id, "history replay source id")
        canonical_scope(self.scope)
        aware_datetime(self.retained_from, "history retained_from")
        aware_datetime(self.replayable_until, "history replayable_until")
        if self.replayable_until <= self.retained_from:
            raise ValueError("history replay lifetime must follow its retained baseline")
        nonnegative_signed_64(self.complete_through_sequence, "history complete-through sequence")
        if self.prefix_digest is not None:
            sha256_digest(self.prefix_digest, "history prefix digest")

    def to_payload(self) -> dict[str, JsonValue]:
        return {
            "complete_through_sequence": self.complete_through_sequence,
            "history_id": self.history_id,
            "prefix_digest": self.prefix_digest,
            "replayable_until": self.replayable_until.isoformat(),
            "retained_from": self.retained_from.isoformat(),
            "scope": self.scope,
        }


@dataclass(frozen=True)
class HistoryViewEvidence:
    """JSON-serializable temporal basis for one policy-visible view value."""

    provider_identity: ProviderIdentity
    query_spec: HistoryViewSpec
    arguments: tuple[Scalar | Duration, ...]
    value: Scalar
    scope: str
    scope_version: int
    evaluation_anchor: datetime
    event_cutoff: int
    replay_reference: HistoryReplayReference

    def __post_init__(self) -> None:
        if type(self.provider_identity) is not ProviderIdentity:
            raise TypeError("history evidence provider_identity must be a ProviderIdentity")
        if type(self.query_spec) is not HistoryViewSpec:
            raise TypeError("history evidence query_spec must be a HistoryViewSpec")
        self.query_spec.validate_arguments(self.arguments)
        if not _argument_matches_type(self.value, self.query_spec.return_type):
            raise TypeError("history evidence value does not match the query return type")
        canonical_scope(self.scope)
        nonnegative_signed_64(self.scope_version, "history evidence scope_version")
        aware_datetime(self.evaluation_anchor, "history evidence evaluation_anchor")
        nonnegative_signed_64(self.event_cutoff, "history evidence event_cutoff")
        if type(self.replay_reference) is not HistoryReplayReference:
            raise TypeError("history evidence needs a HistoryReplayReference")
        if self.replay_reference.scope != self.scope:
            raise ValueError("history replay reference scope does not match the view read")
        if self.replay_reference.complete_through_sequence < self.event_cutoff:
            raise ValueError("history replay reference does not cover the event cutoff")
        if self.replay_reference.replayable_until < self.evaluation_anchor:
            raise ValueError("history evidence expires before its evaluation anchor")
        if (
            self.replay_reference.retained_from
            > self.query_spec.window_for(self.arguments, self.evaluation_anchor).lower
        ):
            raise ValueError("history replay source omits part of the evaluated window")

    def to_payload(self) -> dict[str, JsonValue]:
        """Encode evidence for the generic ``ViewResolution``/``ViewRead`` ABI."""

        return {
            "arguments": [_argument_payload(value) for value in self.arguments],
            "evaluation_anchor": self.evaluation_anchor.isoformat(),
            "event_cutoff": self.event_cutoff,
            "provider_identity": {
                "configuration_version": self.provider_identity.configuration_version,
                "implementation_version": self.provider_identity.implementation_version,
                "provider_id": self.provider_identity.provider_id,
            },
            "query_spec": self.query_spec.to_payload(),
            "query_spec_digest": self.query_spec.digest,
            "replay_reference": self.replay_reference.to_payload(),
            "scope": self.scope,
            "scope_version": self.scope_version,
            "value": self.value,
        }


def evaluate_history_query(query: HistoryQuery, events: Iterable[GovernanceEvent]) -> Scalar:
    """Evaluate one fixed query over a complete provider-scoped event prefix.

    The primitive is intentionally fail-closed.  It never silently deduplicates
    malformed evidence, accepts events outside the declared cutoff, or scans
    beyond the spec's configured work bound.
    """

    if type(query) is not HistoryQuery:
        raise TypeError("history evaluation requires a HistoryQuery")
    materialized = tuple(events)
    if len(materialized) > query.spec.max_events_scanned:
        raise HistoryEvaluationError("history candidate cardinality exceeds the work bound")
    if query.event_cutoff > query.spec.max_events_scanned:
        raise HistoryEvaluationError(
            "complete history prefix exceeds the configured replay work bound"
        )

    ordered: list[tuple[datetime, int, GovernanceEvent]] = []
    event_ids: set[str] = set()
    deduplication_keys: set[str] = set()
    sequences: set[int] = set()
    for event in materialized:
        if type(event) is not GovernanceEvent:
            raise HistoryEvaluationError("history prefix contains a malformed event")
        if event.provider_event_id in event_ids:
            raise HistoryEvaluationError("history prefix repeats a provider event id")
        if event.deduplication_key in deduplication_keys:
            raise HistoryEvaluationError("history prefix repeats a deduplication identity")
        event_ids.add(event.provider_event_id)
        deduplication_keys.add(event.deduplication_key)
        try:
            sequence = event.sequence_for(query.scope)
        except ValueError as exc:
            raise HistoryEvaluationError(
                "history prefix contains an event outside the query scope"
            ) from exc
        if sequence in sequences:
            raise HistoryEvaluationError("history prefix repeats a provider scope sequence")
        if sequence > query.event_cutoff:
            raise HistoryEvaluationError("history prefix extends beyond the declared cutoff")
        sequences.add(sequence)
        timestamp = _event_time(event, query.spec.time_basis)
        ordered.append((timestamp, sequence, event))

    expected_sequences = set(range(1, query.event_cutoff + 1))
    if sequences != expected_sequences:
        missing = sorted(expected_sequences - sequences)
        unexpected = sorted(sequences - expected_sequences)
        raise HistoryEvaluationError(
            "history evidence is not the complete scoped prefix through the cutoff: "
            f"missing={missing[:5]!r}, unexpected={unexpected[:5]!r}"
        )

    matching: list[GovernanceEvent] = []
    for timestamp, _sequence, event in sorted(
        ordered, key=lambda item: (item[0], item[1], item[2].provider_event_id)
    ):
        if event.event_kind not in query.spec.event_kinds:
            continue
        if event.outcome not in query.spec.included_outcomes:
            continue
        if not query.window.contains(timestamp):
            continue
        if not _matches_bindings(query, event):
            continue
        matching.append(event)

    if query.spec.operation is HistoryOperation.EXISTS:
        return bool(matching)
    if query.spec.operation is HistoryOperation.COUNT:
        return _bounded_result(len(matching), query.spec)
    if query.spec.operation is HistoryOperation.DISTINCT_COUNT:
        value_fact = cast(str, query.spec.value_fact)
        values: set[EventFactValue] = set()
        for event in matching:
            if value_fact not in event.facts:
                raise HistoryEvaluationError(
                    f"history event omits distinct value fact {value_fact!r}"
                )
            value = event.facts[value_fact]
            if type(value) is Duration or type(value) in {bool, int, str}:
                values.add(value)
            else:  # pragma: no cover - guarded by GovernanceEvent
                raise HistoryEvaluationError("history distinct fact has an unsupported type")
            if len(values) > query.spec.maximum_absolute_result:
                raise HistoryEvaluationError("history distinct result exceeds its bound")
        return len(values)

    value_fact = cast(str, query.spec.value_fact)
    total = 0
    for event in matching:
        sum_value = event.facts.get(value_fact)
        if type(sum_value) is not int:
            raise HistoryEvaluationError(f"history sum fact {value_fact!r} must be Int")
        total += sum_value
    return _bounded_result(total, query.spec)


def transfer_attempt_count_spec(
    *,
    maximum_window: Duration,
    retention: Duration,
    replay_horizon: Duration,
    max_events_scanned: int,
    maximum_result: int,
    max_latency_ms: int,
) -> HistoryViewSpec:
    return HistoryViewSpec(
        name="history.transfer_attempt_count",
        query_version="v1",
        argument_types=(TypeName.STRING, TypeName.DURATION),
        return_type=TypeName.INT,
        operation=HistoryOperation.COUNT,
        event_kinds=(TRANSFER_ADMISSION_EVENT_KIND,),
        included_outcomes=frozenset({EventOutcome.ADMITTED}),
        fact_argument_bindings=(FactArgumentBinding("team", 0),),
        value_fact=None,
        window_argument_index=1,
        scope_argument_indices=(0,),
        time_basis=EventTimeBasis.RECORDED_AT,
        current_event_semantics=CurrentEventSemantics.INCLUDE_AFTER_PROTECTED_ADMISSION,
        late_event_behavior=LateEventBehavior.PROVIDER_RECORDED_ORDER,
        incomplete_evidence_behavior=IncompleteEvidenceBehavior.FAIL_CLOSED,
        maximum_window=maximum_window,
        retention=retention,
        replay_horizon=replay_horizon,
        max_events_scanned=max_events_scanned,
        maximum_absolute_result=maximum_result,
        max_latency_ms=max_latency_ms,
    )


def recent_bound_approval_spec(
    *,
    maximum_window: Duration,
    retention: Duration,
    replay_horizon: Duration,
    max_events_scanned: int,
    max_latency_ms: int,
) -> HistoryViewSpec:
    return HistoryViewSpec(
        name="history.recent_bound_approval",
        query_version="v1",
        argument_types=(TypeName.STRING, TypeName.STRING, TypeName.DURATION),
        return_type=TypeName.BOOL,
        operation=HistoryOperation.EXISTS,
        event_kinds=(BOUND_APPROVAL_EVENT_KIND,),
        included_outcomes=frozenset({EventOutcome.ALLOWED, EventOutcome.CONFIRMED}),
        fact_argument_bindings=(
            FactArgumentBinding("principal_id", 0),
            FactArgumentBinding("request_digest", 1),
        ),
        value_fact=None,
        window_argument_index=2,
        scope_argument_indices=(0, 1),
        time_basis=EventTimeBasis.RECORDED_AT,
        current_event_semantics=CurrentEventSemantics.INCLUDE_AFTER_MATCHING_EVENT,
        late_event_behavior=LateEventBehavior.PROVIDER_RECORDED_ORDER,
        incomplete_evidence_behavior=IncompleteEvidenceBehavior.FAIL_CLOSED,
        maximum_window=maximum_window,
        retention=retention,
        replay_horizon=replay_horizon,
        max_events_scanned=max_events_scanned,
        maximum_absolute_result=1,
        max_latency_ms=max_latency_ms,
    )


def distinct_transfer_receivers_spec(
    *,
    maximum_window: Duration,
    retention: Duration,
    replay_horizon: Duration,
    max_events_scanned: int,
    maximum_result: int,
    max_latency_ms: int,
) -> HistoryViewSpec:
    return HistoryViewSpec(
        name="history.distinct_transfer_receivers",
        query_version="v1",
        argument_types=(TypeName.STRING, TypeName.DURATION),
        return_type=TypeName.INT,
        operation=HistoryOperation.DISTINCT_COUNT,
        event_kinds=(TRANSFER_ADMISSION_EVENT_KIND,),
        included_outcomes=frozenset({EventOutcome.ADMITTED}),
        fact_argument_bindings=(FactArgumentBinding("team", 0),),
        value_fact="receiver_id",
        window_argument_index=1,
        scope_argument_indices=(0,),
        time_basis=EventTimeBasis.RECORDED_AT,
        current_event_semantics=CurrentEventSemantics.INCLUDE_AFTER_PROTECTED_ADMISSION,
        late_event_behavior=LateEventBehavior.PROVIDER_RECORDED_ORDER,
        incomplete_evidence_behavior=IncompleteEvidenceBehavior.FAIL_CLOSED,
        maximum_window=maximum_window,
        retention=retention,
        replay_horizon=replay_horizon,
        max_events_scanned=max_events_scanned,
        maximum_absolute_result=maximum_result,
        max_latency_ms=max_latency_ms,
    )


def _argument_matches_type(value: Scalar | Duration, expected: TypeName) -> bool:
    if expected is TypeName.BOOL:
        return type(value) is bool
    if expected is TypeName.INT:
        return type(value) is int
    if expected is TypeName.STRING:
        return type(value) is str
    if expected is TypeName.DURATION:
        return type(value) is Duration and type(value.seconds) is int
    return False


def _event_time(event: GovernanceEvent, basis: EventTimeBasis) -> datetime:
    if basis is EventTimeBasis.RECORDED_AT:
        return event.recorded_at
    if event.observed_at is None:
        raise HistoryEvaluationError("observed-time view encountered an event without observed_at")
    return event.observed_at


def _matches_bindings(query: HistoryQuery, event: GovernanceEvent) -> bool:
    for binding in query.spec.fact_argument_bindings:
        if binding.fact_name not in event.facts:
            raise HistoryEvaluationError(
                f"history event omits predicate fact {binding.fact_name!r}"
            )
        event_value = event.facts[binding.fact_name]
        argument = query.arguments[binding.argument_index]
        if type(event_value) is not type(argument) or event_value != argument:
            return False
    return True


def _bounded_result(value: int, spec: HistoryViewSpec) -> int:
    if abs(value) > spec.maximum_absolute_result:
        raise HistoryEvaluationError("history result exceeds its configured bound")
    return value


def _positive_duration(value: object, field_name: str) -> Duration:
    if (
        type(value) is not Duration
        or type(value.seconds) is not int
        or not 1 <= value.seconds <= 2**63 - 1
    ):
        raise EventHistoryContractError(
            f"history {field_name} must be a positive signed 64-bit Duration"
        )
    return value


def _argument_payload(value: Scalar | Duration) -> JsonValue:
    if type(value) is Duration:
        return {"duration_seconds": value.seconds}
    return cast(JsonValue, value)
