"""Concrete PostgreSQL bridge for MasuGate's fixed event-history views.

The provider deliberately does not own a pool or open transactions.  Its
recorder and view resolvers receive the exact :class:`PostgresSession` already
owned by the assembled coordination domain, and every append/read is delegated
to :class:`PostgresEventHistoryStore` through that session.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import partial
from typing import TypedDict, cast

from masugate.contracts import (
    GovernanceViewContract,
    ProviderIdentity,
    ResourceSession,
    ViewResolution,
)
from masugate.errors import ResourceError
from masugate.model import (
    ActionRequest,
    DecisionEffect,
    Duration,
    OperationStatus,
    Scalar,
    TypeName,
    ViewRead,
    request_binding_digest,
)
from masugate.provider_assembly import (
    CoordinationDomain,
    GovernanceLifecycleRecorder,
    LifecycleRecord,
    LifecycleSlot,
    ProviderModule,
)
from masugate.resources.postgres import PostgresSession
from masugate.resources.postgres_event_history import (
    HistoryAdmissionGuard,
    HistoryQueryResult,
    HistorySourceCompleteness,
    PostgresEventHistoryStore,
    ScopedHistoryEvent,
    ScopedHistoryPrefix,
)

from .contracts import (
    EventHistoryContractError,
    EventKindContract,
    EventScopeResolver,
    EventSourceIdentity,
)
from .model import (
    DeduplicationModel,
    EventOutcome,
    EventTimestampMeaning,
    GovernanceEvent,
    GovernanceEventDraft,
)
from .views import (
    BOUND_APPROVAL_EVENT_KIND,
    TRANSFER_ADMISSION_EVENT_KIND,
    HistoryQuery,
    HistoryReplayReference,
    HistoryViewEvidence,
    HistoryViewSpec,
    distinct_transfer_receivers_spec,
    evaluate_history_query,
    recent_bound_approval_spec,
    transfer_attempt_count_spec,
)

EVENT_HISTORY_MODULE_ID = "event-history"
EVENT_HISTORY_RECORDER_ID = "event-history.transfer-lifecycle.v1"
EVENT_HISTORY_IMPLEMENTATION_VERSION = "masugate.event-history-postgres.v1"
TRANSFER_ACTION = "transfer"

AUTHORIZATION_DECISION_EVENT_KIND = "history.transfer.authorization-decision.v1"
RESERVATION_CREATED_EVENT_KIND = "history.transfer.reservation-created.v1"
PENDING_CREATED_EVENT_KIND = "history.transfer.pending-created.v1"
TRANSACTIONAL_EFFECT_EVENT_KIND = "history.transfer.transactional-effect.v1"
REVIEW_RESOLUTION_EVENT_KIND = "history.transfer.review-resolution.v1"
TERMINAL_DECISION_EVENT_KIND = "history.transfer.terminal-decision.v1"

_SCHEMA_VERSION = 1
_SOURCE_ID = EVENT_HISTORY_RECORDER_ID
_MAX_SIGNED_64 = 2**63 - 1


class _GovernanceEventDraftCommon(TypedDict):
    deduplication_key: str
    schema_version: int
    lifecycle_slot: LifecycleSlot
    operation_id: str
    attempt_id: str
    idempotency_key: str
    logical_request_id: str
    principal_id: str
    action: str
    recorded_at: datetime
    observed_at: datetime | None
    producer_id: str
    source_id: str
    source_version: str


class _EventKindContractCommon(TypedDict):
    contract_version: str
    schema_version: int
    timestamp_source_id: str
    allowed_sources: frozenset[EventSourceIdentity]
    deduplication_model: DeduplicationModel
    maximum_window: Duration
    retention: Duration


class EventHistoryProviderError(ResourceError):
    """A fixed history mapping or replay invariant failed closed."""


@dataclass(frozen=True)
class EventHistoryProviderConfig:
    """Bounds whose digest forms the provider configuration identity."""

    maximum_window: Duration = field(default_factory=lambda: Duration(7 * 24 * 60 * 60))
    retention: Duration = field(default_factory=lambda: Duration(90 * 24 * 60 * 60))
    replay_horizon: Duration = field(default_factory=lambda: Duration(30 * 24 * 60 * 60))
    max_events_scanned: int = 10_000
    maximum_result: int = 10_000
    max_latency_ms: int = 1_000

    def __post_init__(self) -> None:
        for field_name in ("maximum_window", "retention", "replay_horizon"):
            value = getattr(self, field_name)
            if (
                type(value) is not Duration
                or type(value.seconds) is not int
                or not 1 <= value.seconds <= _MAX_SIGNED_64
            ):
                raise ValueError(f"event-history {field_name} must be a positive Duration")
        if self.retention.seconds < (
            self.maximum_window.seconds + self.replay_horizon.seconds
        ):
            raise ValueError(
                "event-history retention must cover the maximum window plus replay horizon"
            )
        for field_name in ("max_events_scanned", "maximum_result"):
            value = getattr(self, field_name)
            if type(value) is not int or not 1 <= value <= _MAX_SIGNED_64:
                raise ValueError(f"event-history {field_name} must be a positive integer")
        if self.maximum_result > self.max_events_scanned:
            raise ValueError("event-history maximum_result cannot exceed max_events_scanned")
        if type(self.max_latency_ms) is not int or not 1 <= self.max_latency_ms <= 60_000:
            raise ValueError("event-history max_latency_ms must be between 1 and 60000")

    def payload(self) -> dict[str, int | str]:
        return {
            "max_events_scanned": self.max_events_scanned,
            "max_latency_ms": self.max_latency_ms,
            "maximum_result": self.maximum_result,
            "maximum_window_seconds": self.maximum_window.seconds,
            "replay_horizon_seconds": self.replay_horizon.seconds,
            "retention_seconds": self.retention.seconds,
            "schema": "masugate.event-history-provider-config.v1",
        }


class EventHistoryProvider:
    """Fixed transfer lifecycle recorder and three bounded history views."""

    def __init__(
        self,
        domain: CoordinationDomain,
        *,
        config: EventHistoryProviderConfig | None = None,
        store: PostgresEventHistoryStore | None = None,
    ) -> None:
        if type(domain) is not CoordinationDomain:
            raise TypeError("event-history provider requires a CoordinationDomain")
        if config is None:
            config = EventHistoryProviderConfig()
        if type(config) is not EventHistoryProviderConfig:
            raise TypeError("event-history provider requires EventHistoryProviderConfig")
        self._domain = domain
        self._resource = domain.resource
        self._config = config
        self._identity = _provider_identity(domain, config)
        self._source = EventSourceIdentity(
            producer_id=self._identity.provider_id,
            source_id=_SOURCE_ID,
            source_version=_source_version(self._identity),
        )
        self._event_contracts = _event_contracts(config, self._source)
        self._contracts_by_kind = {
            contract.name: contract for contract in self._event_contracts
        }
        self._specs = (
            transfer_attempt_count_spec(
                maximum_window=config.maximum_window,
                retention=config.retention,
                replay_horizon=config.replay_horizon,
                max_events_scanned=config.max_events_scanned,
                maximum_result=config.maximum_result,
                max_latency_ms=config.max_latency_ms,
            ),
            recent_bound_approval_spec(
                maximum_window=config.maximum_window,
                retention=config.retention,
                replay_horizon=config.replay_horizon,
                max_events_scanned=config.max_events_scanned,
                max_latency_ms=config.max_latency_ms,
            ),
            distinct_transfer_receivers_spec(
                maximum_window=config.maximum_window,
                retention=config.retention,
                replay_horizon=config.replay_horizon,
                max_events_scanned=config.max_events_scanned,
                maximum_result=config.maximum_result,
                max_latency_ms=config.max_latency_ms,
            ),
        )
        self._specs_by_name = {spec.name: spec for spec in self._specs}
        fact_types = {
            (contract.name, fact_name): fact_type
            for contract in self._event_contracts
            for fact_name, fact_type in contract.fact_types.items()
        }
        if store is None:
            store = PostgresEventHistoryStore(
                allowed_event_kinds=frozenset(self._contracts_by_kind),
                allowed_fact_types=fact_types,
                max_window=config.maximum_window,
                retention=config.retention,
                max_events_per_query=config.max_events_scanned,
                max_latency_ms=config.max_latency_ms,
            )
        elif not isinstance(store, PostgresEventHistoryStore):
            raise TypeError("event-history provider requires PostgresEventHistoryStore")
        self._store = store
        self._history_id = "history-source:" + _digest(
            {
                "configuration_version": self._identity.configuration_version,
                "domain_id": domain.domain_id,
                "provider_id": self._identity.provider_id,
            }
        )
        self._lifecycle_recorder = GovernanceLifecycleRecorder(
            recorder_id=EVENT_HISTORY_RECORDER_ID,
            owner=EVENT_HISTORY_MODULE_ID,
            provider_identity=self._identity,
            coordination_domain=domain,
            scope_derivation_id=domain.scope_derivation_id,
            resource=self._resource,
            actions=frozenset({TRANSFER_ACTION}),
            scope_resolver=self.lifecycle_scopes,
            writer=self.record_lifecycle,
        )
        self._views = self._view_contracts()

    @property
    def identity(self) -> ProviderIdentity:
        return self._identity

    @property
    def store(self) -> PostgresEventHistoryStore:
        return self._store

    @property
    def event_contracts(self) -> tuple[EventKindContract, ...]:
        return self._event_contracts

    @property
    def view_specs(self) -> tuple[HistoryViewSpec, ...]:
        return self._specs

    @property
    def views(self) -> tuple[GovernanceViewContract, ...]:
        return self._views

    @property
    def lifecycle_recorder(self) -> GovernanceLifecycleRecorder:
        return self._lifecycle_recorder

    async def initialize(self, session: PostgresSession) -> None:
        """Install schema through the caller's already-open write session."""

        pg = _postgres_session(session)
        await self._store.initialize(pg)
        await self._store.initialize_source(
            pg,
            history_id=self._history_id,
            provider_identity=self._identity,
            admission_guards=(
                HistoryAdmissionGuard(
                    governed_action=TRANSFER_ACTION,
                    protected_admission_event_kind=TRANSFER_ADMISSION_EVENT_KIND,
                    review_resolution_event_kinds=tuple(
                        sorted(
                            {
                                BOUND_APPROVAL_EVENT_KIND,
                                REVIEW_RESOLUTION_EVENT_KIND,
                            }
                        )
                    ),
                    source_id=self._source.source_id,
                    source_version=self._source.source_version,
                ),
            ),
        )

    async def initialize_resource(self) -> None:
        """Initialize through one top-level session from the bound resource.

        The caller must first open/start the resource itself.  This helper owns
        only the one schema transaction shown here; the store still owns no
        pool and cannot create a nested transaction.
        """

        opener = getattr(self._resource, "open_session", None)
        if not callable(opener):  # pragma: no cover - CoordinationDomain validates this
            raise EventHistoryProviderError("bound history resource cannot open sessions")
        async with opener(write=True) as session:
            await self.initialize(session)

    def provider_module(
        self,
        view_names: frozenset[str] | None = None,
    ) -> ProviderModule:
        """Return an exact-domain module with an opt-in fixed view subset.

        ``None`` exposes all three views.  An empty set installs only the
        lifecycle recorder, which lets deployments record history before they
        admit any temporal policy dependency.
        """

        if view_names is None:
            selected_views = self._views
        else:
            if type(view_names) is not frozenset or any(
                type(name) is not str for name in view_names
            ):
                raise TypeError("event-history view_names must be a frozenset of names")
            unknown = view_names - self._specs_by_name.keys()
            if unknown:
                raise EventHistoryProviderError(
                    f"event-history module requested unknown views: {sorted(unknown)!r}"
                )
            selected_views = tuple(
                view for view in self._views if view.name in view_names
            )

        return ProviderModule(
            module_id=EVENT_HISTORY_MODULE_ID,
            identity=self._identity,
            domain=self._domain,
            scope_derivation_id=self._domain.scope_derivation_id,
            views=selected_views,
            lifecycle_recorders=(self._lifecycle_recorder,),
        )

    def lifecycle_scopes(self, request: ActionRequest) -> frozenset[str]:
        """Predeclare every scope any fixed transfer lifecycle event may mutate."""

        team, _receiver = _transfer_dimensions(request)
        return frozenset(
            {
                transfer_attempt_scope(team),
                bound_approval_scope(request.principal.id, request_binding_digest(request)),
                transfer_operation_scope(request.operation_id),
            }
        )

    async def record_lifecycle(
        self,
        session: ResourceSession,
        record: LifecycleRecord,
    ) -> None:
        """Validate, minimize, and append one coordinator lifecycle record."""

        pg = _postgres_session(session)
        if type(record) is not LifecycleRecord:
            raise EventHistoryProviderError("event history requires a LifecycleRecord")
        if record.request.action != TRANSFER_ACTION:
            raise EventHistoryProviderError("event history received an unsupported action")
        if record.slot in {
            LifecycleSlot.PROTECTED_ADMISSION,
            LifecycleSlot.REVIEW_RESOLUTION,
        }:
            certified_boundary = pg.certified_now
        else:
            certified_boundary = pg.certified_evaluation_now
        if certified_boundary is None:
            raise EventHistoryProviderError(
                "event-history lifecycle writes require a certified boundary timestamp"
            )
        if record.occurred_at != certified_boundary:
            raise EventHistoryProviderError(
                "lifecycle timestamp does not match its provider-certified boundary"
            )
        try:
            draft = self._draft_for(record)
            contract = self._contracts_by_kind[draft.event_kind]
            scopes = frozenset(contract.validate_draft(draft))
        except (KeyError, TypeError, ValueError) as exc:
            raise EventHistoryProviderError(
                "lifecycle record cannot be mapped to a fixed event contract"
            ) from exc
        if not scopes <= record.write_scopes:
            raise EventHistoryProviderError(
                "event-history lifecycle mapping attempted an undeclared write scope"
            )
        await self._store.append(pg, draft, scopes)

    async def replay_view(
        self,
        session: PostgresSession,
        evidence: HistoryViewEvidence | Mapping[str, object],
    ) -> ViewResolution:
        """Replay one retained view at its original anchor and event cutoff."""

        pg = _postgres_session(session)
        if isinstance(evidence, Mapping):
            evidence = self.evidence_from_payload(evidence)
        if type(evidence) is not HistoryViewEvidence:
            raise EventHistoryProviderError("history replay requires typed provider evidence")
        if evidence.provider_identity != self._identity:
            raise EventHistoryProviderError("history evidence has a different provider identity")
        expected_spec = self._specs_by_name.get(evidence.query_spec.name)
        if expected_spec is None or evidence.query_spec.digest != expected_spec.digest:
            raise EventHistoryProviderError("history evidence has an unknown query specification")
        expected_scope = self._scope_for(expected_spec, evidence.arguments)
        if evidence.scope != expected_scope:
            raise EventHistoryProviderError("history evidence scope does not match its arguments")
        replay_reference = evidence.replay_reference
        if replay_reference.history_id != self._history_id:
            raise EventHistoryProviderError("history evidence references a different source")
        if replay_reference.complete_through_sequence != evidence.event_cutoff:
            raise EventHistoryProviderError("history replay reference has an inexact cutoff")
        completeness = await self._store.source_completeness(
            pg,
            history_id=self._history_id,
            provider_identity=self._identity,
        )
        self._validate_completeness(completeness)
        if replay_reference.retained_from != completeness.complete_since:
            raise EventHistoryProviderError(
                "history evidence has a different completeness baseline"
            )

        prefix = await self._store.load_scoped_prefix(
            pg,
            scope=evidence.scope,
            through_cutoff=evidence.event_cutoff,
            after_sequence=0,
        )
        events = self._validate_prefix(prefix, evidence)
        replayed = evaluate_history_query(
            HistoryQuery(
                spec=expected_spec,
                arguments=evidence.arguments,
                evaluation_anchor=evidence.evaluation_anchor,
                scope=evidence.scope,
                event_cutoff=evidence.event_cutoff,
            ),
            events,
        )
        if type(replayed) is not type(evidence.value) or replayed != evidence.value:
            raise EventHistoryProviderError("history evidence value does not replay")
        return ViewResolution(
            value=replayed,
            version=evidence.scope_version,
            evidence=evidence.to_payload(),
        )

    async def validate_replay(
        self,
        session: PostgresSession,
        evidence: HistoryViewEvidence | Mapping[str, object],
    ) -> bool:
        """Return true only after complete-prefix provider replay succeeds."""

        await self.replay_view(session, evidence)
        return True

    async def validate_view_reads(
        self,
        session: PostgresSession,
        reads: Iterable[ViewRead],
    ) -> bool:
        """Semantically replay this provider's durable temporal view reads.

        This is the provider validator used alongside generic PSS checking; it
        does not make the generic checker understand wall-clock semantics.
        Every explicitly supplied read must belong to this provider, bind its
        generic fields exactly to the retained evidence, and replay from the
        complete provider prefix at the original anchor and cutoff.
        """

        pg = _postgres_session(session)
        try:
            materialized = tuple(reads)
        except TypeError as exc:
            raise EventHistoryProviderError("history view reads must be iterable") from exc
        seen_queries: dict[tuple[object, ...], str] = {}
        for read in materialized:
            if type(read) is not ViewRead:
                raise EventHistoryProviderError(
                    "history validation requires exact ViewRead records"
                )
            if type(read.function) is not str or type(read.scope) is not str:
                raise EventHistoryProviderError("history ViewRead identity is malformed")
            if type(read.arguments) is not tuple:
                raise EventHistoryProviderError("history ViewRead arguments must be a tuple")
            spec = self._specs_by_name.get(read.function)
            if spec is None:
                raise EventHistoryProviderError(
                    f"view {read.function!r} is not owned by this event-history provider"
                )
            if not read.evidence:
                raise EventHistoryProviderError(
                    f"history view {read.function!r} has no provider replay evidence"
                )
            evidence = self.evidence_from_payload(read.evidence)
            if evidence.query_spec.name != read.function:
                raise EventHistoryProviderError("history read function changed from its evidence")
            if not _typed_arguments_equal(read.arguments, evidence.arguments):
                raise EventHistoryProviderError("history read arguments changed from its evidence")
            if type(read.value) is not type(evidence.value) or read.value != evidence.value:
                raise EventHistoryProviderError("history read value changed from its evidence")
            if read.scope != evidence.scope:
                raise EventHistoryProviderError("history read scope changed from its evidence")
            if type(read.version) is not int or read.version != evidence.scope_version:
                raise EventHistoryProviderError("history read version changed from its evidence")

            query_key = (
                read.function,
                _typed_argument_identity(read.arguments),
                read.scope,
            )
            fingerprint = _view_read_fingerprint(read)
            previous = seen_queries.setdefault(query_key, fingerprint)
            if previous != fingerprint:
                raise EventHistoryProviderError(
                    "duplicate history query has conflicting provider evidence"
                )
            await self.replay_view(pg, evidence)
        return True

    def evidence_from_payload(
        self,
        payload: Mapping[str, object],
    ) -> HistoryViewEvidence:
        """Decode the exact generic ``ViewRead.evidence`` representation."""

        if not isinstance(payload, Mapping):
            raise EventHistoryProviderError("history evidence payload must be an object")
        expected_keys = {
            "arguments",
            "evaluation_anchor",
            "event_cutoff",
            "provider_identity",
            "query_spec",
            "query_spec_digest",
            "replay_reference",
            "scope",
            "scope_version",
            "value",
        }
        if set(payload) != expected_keys:
            raise EventHistoryProviderError("history evidence payload has an unknown shape")
        query_payload = _mapping(payload["query_spec"], "history query specification")
        query_name = query_payload.get("name")
        query_digest = payload["query_spec_digest"]
        if type(query_name) is not str or type(query_digest) is not str:
            raise EventHistoryProviderError("history evidence has no fixed query identity")
        spec = self._specs_by_name.get(query_name)
        if (
            spec is None
            or query_digest != spec.digest
            or dict(query_payload) != spec.to_payload()
        ):
            raise EventHistoryProviderError("history evidence query specification changed")
        identity_payload = _mapping(payload["provider_identity"], "provider identity")
        if dict(identity_payload) != {
            "configuration_version": self._identity.configuration_version,
            "implementation_version": self._identity.implementation_version,
            "provider_id": self._identity.provider_id,
        }:
            raise EventHistoryProviderError("history evidence provider identity changed")
        arguments_payload = payload["arguments"]
        if type(arguments_payload) is not list or len(arguments_payload) != len(
            spec.argument_types
        ):
            raise EventHistoryProviderError("history evidence arguments are malformed")
        arguments = tuple(
            _decode_argument(value, argument_type)
            for value, argument_type in zip(
                arguments_payload, spec.argument_types, strict=True
            )
        )
        scope = payload["scope"]
        scope_version = payload["scope_version"]
        event_cutoff = payload["event_cutoff"]
        value = payload["value"]
        if type(scope) is not str:
            raise EventHistoryProviderError("history evidence scope is malformed")
        if type(scope_version) is not int or type(event_cutoff) is not int:
            raise EventHistoryProviderError("history evidence snapshot identity is malformed")
        if type(value) not in {bool, int, str}:
            raise EventHistoryProviderError("history evidence value is malformed")
        anchor = _timestamp(payload["evaluation_anchor"], "history evaluation anchor")
        replay_payload = _mapping(payload["replay_reference"], "history replay reference")
        expected_replay_keys = {
            "complete_through_sequence",
            "history_id",
            "prefix_digest",
            "replayable_until",
            "retained_from",
            "scope",
        }
        if set(replay_payload) != expected_replay_keys:
            raise EventHistoryProviderError("history replay reference has an unknown shape")
        history_id = replay_payload["history_id"]
        replay_scope = replay_payload["scope"]
        complete_through = replay_payload["complete_through_sequence"]
        prefix_digest = replay_payload["prefix_digest"]
        if type(history_id) is not str or type(replay_scope) is not str:
            raise EventHistoryProviderError("history replay source identity is malformed")
        if type(complete_through) is not int:
            raise EventHistoryProviderError("history replay cutoff is malformed")
        if prefix_digest is not None and type(prefix_digest) is not str:
            raise EventHistoryProviderError("history replay prefix digest is malformed")
        try:
            return HistoryViewEvidence(
                provider_identity=self._identity,
                query_spec=spec,
                arguments=arguments,
                value=cast(Scalar, value),
                scope=scope,
                scope_version=scope_version,
                evaluation_anchor=anchor,
                event_cutoff=event_cutoff,
                replay_reference=HistoryReplayReference(
                    history_id=history_id,
                    scope=replay_scope,
                    retained_from=_timestamp(
                        replay_payload["retained_from"], "history retained_from"
                    ),
                    replayable_until=_timestamp(
                        replay_payload["replayable_until"], "history replayable_until"
                    ),
                    complete_through_sequence=complete_through,
                    prefix_digest=prefix_digest,
                ),
            )
        except (TypeError, ValueError) as exc:
            raise EventHistoryProviderError("history evidence payload is invalid") from exc

    def _view_contracts(self) -> tuple[GovernanceViewContract, ...]:
        contracts: list[GovernanceViewContract] = []
        for spec in self._specs:
            contracts.append(
                spec.governance_contract(
                    owner=EVENT_HISTORY_MODULE_ID,
                    consistency="scoped-policy-state",
                    scope_resolver=partial(self._scope_for, spec),
                    resolver=partial(self._resolve, spec),
                    provider_identity=self._identity,
                )
            )
        return tuple(contracts)

    def _scope_for(
        self,
        spec: HistoryViewSpec,
        arguments: tuple[Scalar | Duration, ...],
    ) -> str:
        spec.validate_arguments(arguments)
        if spec.name in {
            "history.transfer_attempt_count",
            "history.distinct_transfer_receivers",
        }:
            return transfer_attempt_scope(cast(str, arguments[0]))
        if spec.name == "history.recent_bound_approval":
            principal_id = cast(str, arguments[0])
            request_digest = cast(str, arguments[1])
            _sha256(request_digest, "bound approval request digest")
            return bound_approval_scope(principal_id, request_digest)
        raise EventHistoryProviderError(f"unsupported history view: {spec.name}")

    async def _resolve(
        self,
        spec: HistoryViewSpec,
        session: object,
        arguments: tuple[Scalar | Duration, ...],
        scope: str,
    ) -> ViewResolution:
        pg = _postgres_session(session)
        expected_scope = self._scope_for(spec, arguments)
        if scope != expected_scope:
            raise EventHistoryProviderError("history resolver received a mismatched scope")
        anchor = pg.certified_now
        if anchor is None:
            raise EventHistoryProviderError(
                "policy-visible history reads require a certified transaction anchor"
            )
        window = cast(Duration, arguments[spec.window_argument_index])
        completeness = await self._store.source_completeness(
            pg,
            history_id=self._history_id,
            provider_identity=self._identity,
        )
        self._validate_completeness(completeness)
        try:
            lower = anchor - timedelta(seconds=window.seconds)
        except (OverflowError, ValueError) as exc:
            raise EventHistoryProviderError(
                "history query window cannot be represented at its certified anchor"
            ) from exc
        if lower < completeness.complete_since:
            raise EventHistoryProviderError(
                "history query predates the provider's complete recording baseline"
            )
        state = await self._store.scope_state(pg, scope)
        cutoff = state.high_watermark
        if cutoff > spec.max_events_scanned:
            raise EventHistoryProviderError(
                "history scope cutoff exceeds the provider's complete replay "
                "cardinality bound"
            )
        prefix = await self._store.load_scoped_prefix(
            pg,
            scope=scope,
            through_cutoff=cutoff,
            after_sequence=0,
        )
        if prefix.scope_high_watermark != cutoff:
            raise EventHistoryProviderError(
                "history scope changed while resolving its protected snapshot"
            )
        events = self._validated_prefix_events(
            prefix,
            scope=scope,
            cutoff=cutoff,
            scope_version=state.version,
        )
        value = evaluate_history_query(
            HistoryQuery(
                spec=spec,
                arguments=arguments,
                evaluation_anchor=anchor,
                scope=scope,
                event_cutoff=cutoff,
            ),
            events,
        )
        result = HistoryQueryResult(
            value=value,
            scope=scope,
            scope_version=state.version,
            anchor=anchor,
            event_cutoff=cutoff,
            scope_high_watermark=prefix.scope_high_watermark,
            candidate_count=len(events),
        )
        self._validate_query_result(result, spec, scope, anchor, cutoff)
        evidence = self._evidence(spec, arguments, result, completeness)
        return ViewResolution(
            value=result.value,
            version=result.scope_version,
            evidence=evidence.to_payload(),
        )

    def _evidence(
        self,
        spec: HistoryViewSpec,
        arguments: tuple[Scalar | Duration, ...],
        result: HistoryQueryResult,
        completeness: HistorySourceCompleteness,
    ) -> HistoryViewEvidence:
        try:
            replayable_until = result.anchor + timedelta(
                seconds=self._config.replay_horizon.seconds
            )
        except (OverflowError, ValueError) as exc:
            raise EventHistoryProviderError(
                "history replay lifetime cannot be represented"
            ) from exc
        return HistoryViewEvidence(
            provider_identity=self._identity,
            query_spec=spec,
            arguments=arguments,
            value=result.value,
            scope=result.scope,
            scope_version=result.scope_version,
            evaluation_anchor=result.anchor,
            event_cutoff=result.event_cutoff,
            replay_reference=HistoryReplayReference(
                history_id=self._history_id,
                scope=result.scope,
                retained_from=completeness.complete_since,
                replayable_until=replayable_until,
                complete_through_sequence=result.event_cutoff,
            ),
        )

    def _validate_completeness(self, value: HistorySourceCompleteness) -> None:
        if type(value) is not HistorySourceCompleteness:
            raise EventHistoryProviderError(
                "history store returned a malformed completeness baseline"
            )
        if (
            value.history_id != self._history_id
            or value.provider_identity != self._identity
        ):
            raise EventHistoryProviderError(
                "history store returned a foreign completeness baseline"
            )

    @staticmethod
    def _validate_query_result(
        result: HistoryQueryResult,
        spec: HistoryViewSpec,
        scope: str,
        anchor: object,
        cutoff: int,
    ) -> None:
        if type(result) is not HistoryQueryResult:
            raise EventHistoryProviderError("history store returned a malformed query result")
        if (
            result.scope != scope
            or result.anchor != anchor
            or result.event_cutoff != cutoff
            or result.scope_high_watermark != cutoff
        ):
            raise EventHistoryProviderError("history store changed the requested snapshot")
        if type(result.value) is not (bool if spec.return_type is TypeName.BOOL else int):
            raise EventHistoryProviderError("history store returned the wrong scalar type")
        if type(result.value) is int and abs(result.value) > spec.maximum_absolute_result:
            raise EventHistoryProviderError("history store result exceeds the view bound")

    def _validate_prefix(
        self,
        prefix: ScopedHistoryPrefix,
        evidence: HistoryViewEvidence,
    ) -> tuple[GovernanceEvent, ...]:
        events = self._validated_prefix_events(
            prefix,
            scope=evidence.scope,
            cutoff=evidence.event_cutoff,
            scope_version=evidence.scope_version,
        )
        expected_digest = evidence.replay_reference.prefix_digest
        if expected_digest is not None and _prefix_digest(prefix) != expected_digest:
            raise EventHistoryProviderError("history replay prefix digest does not match")
        return events

    def _validated_prefix_events(
        self,
        prefix: ScopedHistoryPrefix,
        *,
        scope: str,
        cutoff: int,
        scope_version: int,
    ) -> tuple[GovernanceEvent, ...]:
        """Authenticate every event before it can influence a live or replayed read."""

        if type(prefix) is not ScopedHistoryPrefix:
            raise EventHistoryProviderError("history store returned a malformed scoped prefix")
        if (
            prefix.scope != scope
            or prefix.after_sequence != 0
            or prefix.through_cutoff != cutoff
            or prefix.scope_high_watermark < cutoff
        ):
            raise EventHistoryProviderError("history store returned the wrong scoped prefix")
        if len(prefix.events) != cutoff:
            raise EventHistoryProviderError(
                "history evidence is not the complete scoped prefix through the cutoff"
            )

        events: list[GovernanceEvent] = []
        for expected_sequence, item in enumerate(prefix.events, start=1):
            if type(item) is not ScopedHistoryEvent:
                raise EventHistoryProviderError(
                    "history store returned a malformed scoped event"
                )
            if item.scope_sequence != expected_sequence:
                raise EventHistoryProviderError(
                    "history store returned non-contiguous scoped event order"
                )
            if (
                type(item.scope_version) is not int
                or item.scope_version != expected_sequence
            ):
                raise EventHistoryProviderError(
                    "history scoped event version must equal its sequence before checkpoints"
                )
            event = item.event
            if type(event) is not GovernanceEvent:
                raise EventHistoryProviderError(
                    "history store returned a malformed governance event"
                )
            try:
                if event.sequence_for(scope) != item.scope_sequence:
                    raise EventHistoryProviderError(
                        "history event membership conflicts with its scoped position"
                    )
                contract = self._contracts_by_kind[event.event_kind]
                authoritative_scopes = contract.validate_event(event)
            except KeyError as exc:
                raise EventHistoryProviderError(
                    f"history prefix contains unknown event kind {event.event_kind!r}"
                ) from exc
            except (EventHistoryContractError, TypeError, ValueError) as exc:
                raise EventHistoryProviderError(
                    "history prefix event violates its authenticated event contract"
                ) from exc
            if scope not in authoritative_scopes:
                raise EventHistoryProviderError(
                    "history event is not authoritative for its stored scope membership"
                )
            events.append(event)

        if scope_version != cutoff:
            raise EventHistoryProviderError("history evidence scope version does not match cutoff")
        return tuple(events)

    def _draft_for(self, record: LifecycleRecord) -> GovernanceEventDraft:
        request = record.request
        common: _GovernanceEventDraftCommon = {
            "deduplication_key": record.transition_id,
            "schema_version": _SCHEMA_VERSION,
            "lifecycle_slot": record.slot,
            "operation_id": request.operation_id,
            "attempt_id": record.transition_id,
            "idempotency_key": request.idempotency_key,
            "logical_request_id": request_binding_digest(request),
            "principal_id": request.principal.id,
            "action": request.action,
            "recorded_at": record.occurred_at,
            "observed_at": None,
            "producer_id": self._source.producer_id,
            "source_id": self._source.source_id,
            "source_version": self._source.source_version,
        }
        if record.slot is LifecycleSlot.PROTECTED_ADMISSION:
            team, receiver_id = _transfer_dimensions(request)
            return GovernanceEventDraft(
                **common,
                event_kind=TRANSFER_ADMISSION_EVENT_KIND,
                outcome=EventOutcome.ADMITTED,
                facts={"receiver_id": receiver_id, "team": team},
            )
        if record.slot is LifecycleSlot.AUTHORIZATION_DECISION:
            if record.decision is None:
                raise EventHistoryProviderError("authorization event requires a decision")
            return GovernanceEventDraft(
                **common,
                event_kind=AUTHORIZATION_DECISION_EVENT_KIND,
                outcome=_decision_outcome(record.decision.effect),
                facts={},
            )
        if record.slot is LifecycleSlot.RESERVATION_CREATED:
            reservation_id = _payload_string(record.payload, "reservation_id")
            return GovernanceEventDraft(
                **common,
                event_kind=RESERVATION_CREATED_EVENT_KIND,
                outcome=EventOutcome.RESERVED,
                facts={"reservation_id": reservation_id},
            )
        if record.slot is LifecycleSlot.PENDING_CREATED:
            if record.result is None or record.result.status is not OperationStatus.PENDING:
                raise EventHistoryProviderError("pending event requires a pending result")
            pending_id = record.result.pending_id
            if type(pending_id) is not str:
                raise EventHistoryProviderError("pending event requires a pending identity")
            return GovernanceEventDraft(
                **common,
                event_kind=PENDING_CREATED_EVENT_KIND,
                outcome=EventOutcome.PENDING,
                facts={"pending_id": pending_id},
            )
        if record.slot is LifecycleSlot.TRANSACTIONAL_EFFECT:
            if record.decision is None or record.decision.effect is not DecisionEffect.ALLOW:
                raise EventHistoryProviderError("transactional effect requires an allow decision")
            return GovernanceEventDraft(
                **common,
                event_kind=TRANSACTIONAL_EFFECT_EVENT_KIND,
                outcome=EventOutcome.COMMITTED,
                facts={},
            )
        if record.slot is LifecycleSlot.REVIEW_RESOLUTION:
            approved = record.payload.get("approved")
            if type(approved) is not bool:
                raise EventHistoryProviderError("review resolution requires a Boolean approval")
            pending_id = _payload_string(record.payload, "pending_id")
            if approved:
                return GovernanceEventDraft(
                    **common,
                    event_kind=BOUND_APPROVAL_EVENT_KIND,
                    outcome=EventOutcome.ALLOWED,
                    facts={
                        "principal_id": request.principal.id,
                        "request_digest": request_binding_digest(request),
                    },
                )
            return GovernanceEventDraft(
                **common,
                event_kind=REVIEW_RESOLUTION_EVENT_KIND,
                outcome=EventOutcome.DENIED,
                facts={"pending_id": pending_id},
            )
        if record.slot is LifecycleSlot.TERMINAL_DECISION:
            if record.result is None:
                raise EventHistoryProviderError("terminal event requires a durable result")
            outcome_by_status = {
                OperationStatus.COMMITTED: EventOutcome.COMMITTED,
                OperationStatus.DENIED: EventOutcome.DENIED,
                OperationStatus.ABORTED: EventOutcome.FAILED,
            }
            try:
                outcome = outcome_by_status[cast(OperationStatus, record.result.status)]
            except KeyError as exc:
                raise EventHistoryProviderError(
                    "terminal event cannot represent a non-terminal result"
                ) from exc
            return GovernanceEventDraft(
                **common,
                event_kind=TERMINAL_DECISION_EVENT_KIND,
                outcome=outcome,
                facts={},
            )
        raise EventHistoryProviderError(
            f"event-history recorder does not support lifecycle slot {record.slot.value!r}"
        )


def transfer_attempt_scope(team: str) -> str:
    """Return the shared partition for attempt count and receiver diversity."""

    return "history:transfer-attempts:v1:" + _component_digest(team, "team")


def bound_approval_scope(principal_id: str, request_digest: str) -> str:
    """Return the exact principal-and-request-bound approval partition."""

    _sha256(request_digest, "bound approval request digest")
    return "history:bound-approval:v1:" + _digest(
        {"principal_id": principal_id, "request_digest": request_digest}
    )


def transfer_operation_scope(operation_id: str) -> str:
    """Return the stable lifecycle partition for one transfer operation."""

    return "history:transfer-operation:v1:" + _component_digest(
        operation_id, "operation_id"
    )


def _provider_identity(
    domain: CoordinationDomain,
    config: EventHistoryProviderConfig,
) -> ProviderIdentity:
    configuration_version = _digest(
        {
            "domain_configuration_id": domain.configuration_id,
            "scope_derivation_id": domain.scope_derivation_id,
            **config.payload(),
        }
    )
    return ProviderIdentity(
        provider_id="masugate.event-history",
        implementation_version=EVENT_HISTORY_IMPLEMENTATION_VERSION,
        configuration_version=configuration_version,
    )


def _source_version(identity: ProviderIdentity) -> str:
    return "source-v1:" + _digest(
        {
            "configuration_version": identity.configuration_version,
            "implementation_version": identity.implementation_version,
        }
    )


def _event_contracts(
    config: EventHistoryProviderConfig,
    source: EventSourceIdentity,
) -> tuple[EventKindContract, ...]:
    common: _EventKindContractCommon = {
        "contract_version": "v1",
        "schema_version": _SCHEMA_VERSION,
        "timestamp_source_id": "postgres-certified-transaction-time.v1",
        "allowed_sources": frozenset({source}),
        "deduplication_model": DeduplicationModel.LIFECYCLE_TRANSITION_V1,
        "maximum_window": config.maximum_window,
        "retention": config.retention,
    }

    def contract(
        *,
        name: str,
        slot: LifecycleSlot,
        timestamp: EventTimestampMeaning,
        facts: Mapping[str, TypeName],
        outcomes: frozenset[EventOutcome],
        scope_derivation_id: str,
        scope_resolver: EventScopeResolver,
    ) -> EventKindContract:
        return EventKindContract(
            **common,
            name=name,
            lifecycle_slot=slot,
            timestamp_meaning=timestamp,
            fact_types=facts,
            optional_facts=frozenset(),
            allowed_outcomes=outcomes,
            scope_derivation_id=scope_derivation_id,
            scope_resolver=scope_resolver,
        )

    return (
        contract(
            name=TRANSFER_ADMISSION_EVENT_KIND,
            slot=LifecycleSlot.PROTECTED_ADMISSION,
            timestamp=EventTimestampMeaning.PROTECTED_ADMISSION,
            facts={"receiver_id": TypeName.STRING, "team": TypeName.STRING},
            outcomes=frozenset({EventOutcome.ADMITTED}),
            scope_derivation_id="history.transfer-attempt.team.v1",
            scope_resolver=lambda event: (transfer_attempt_scope(cast(str, event.facts["team"])),),
        ),
        contract(
            name=AUTHORIZATION_DECISION_EVENT_KIND,
            slot=LifecycleSlot.AUTHORIZATION_DECISION,
            timestamp=EventTimestampMeaning.DECISION_RECORDED,
            facts={},
            outcomes=frozenset(
                {EventOutcome.ALLOWED, EventOutcome.DENIED, EventOutcome.ESCALATED}
            ),
            scope_derivation_id="history.transfer-operation.v1",
            scope_resolver=lambda event: (transfer_operation_scope(event.operation_id),),
        ),
        contract(
            name=RESERVATION_CREATED_EVENT_KIND,
            slot=LifecycleSlot.RESERVATION_CREATED,
            timestamp=EventTimestampMeaning.RESERVATION_RECORDED,
            facts={"reservation_id": TypeName.STRING},
            outcomes=frozenset({EventOutcome.RESERVED}),
            scope_derivation_id="history.transfer-operation.v1",
            scope_resolver=lambda event: (transfer_operation_scope(event.operation_id),),
        ),
        contract(
            name=PENDING_CREATED_EVENT_KIND,
            slot=LifecycleSlot.PENDING_CREATED,
            timestamp=EventTimestampMeaning.TRANSACTION_RECORDED,
            facts={"pending_id": TypeName.STRING},
            outcomes=frozenset({EventOutcome.PENDING}),
            scope_derivation_id="history.transfer-operation.v1",
            scope_resolver=lambda event: (transfer_operation_scope(event.operation_id),),
        ),
        contract(
            name=TRANSACTIONAL_EFFECT_EVENT_KIND,
            slot=LifecycleSlot.TRANSACTIONAL_EFFECT,
            timestamp=EventTimestampMeaning.TRANSACTION_RECORDED,
            facts={},
            outcomes=frozenset({EventOutcome.COMMITTED}),
            scope_derivation_id="history.transfer-operation.v1",
            scope_resolver=lambda event: (transfer_operation_scope(event.operation_id),),
        ),
        contract(
            name=BOUND_APPROVAL_EVENT_KIND,
            slot=LifecycleSlot.REVIEW_RESOLUTION,
            timestamp=EventTimestampMeaning.REVIEW_RECORDED,
            facts={"principal_id": TypeName.STRING, "request_digest": TypeName.STRING},
            outcomes=frozenset({EventOutcome.ALLOWED}),
            scope_derivation_id="history.bound-approval.principal-request.v1",
            scope_resolver=lambda event: (
                bound_approval_scope(
                    cast(str, event.facts["principal_id"]),
                    cast(str, event.facts["request_digest"]),
                ),
            ),
        ),
        contract(
            name=REVIEW_RESOLUTION_EVENT_KIND,
            slot=LifecycleSlot.REVIEW_RESOLUTION,
            timestamp=EventTimestampMeaning.REVIEW_RECORDED,
            facts={"pending_id": TypeName.STRING},
            outcomes=frozenset({EventOutcome.DENIED}),
            scope_derivation_id="history.bound-approval.principal-request.v1",
            scope_resolver=lambda event: (
                bound_approval_scope(event.principal_id, event.logical_request_id),
            ),
        ),
        contract(
            name=TERMINAL_DECISION_EVENT_KIND,
            slot=LifecycleSlot.TERMINAL_DECISION,
            timestamp=EventTimestampMeaning.DECISION_RECORDED,
            facts={},
            outcomes=frozenset(
                {EventOutcome.COMMITTED, EventOutcome.DENIED, EventOutcome.FAILED}
            ),
            scope_derivation_id="history.transfer-operation.v1",
            scope_resolver=lambda event: (transfer_operation_scope(event.operation_id),),
        ),
    )


def _transfer_dimensions(request: ActionRequest) -> tuple[str, str]:
    if type(request) is not ActionRequest or request.action != TRANSFER_ACTION:
        raise EventHistoryProviderError("event history requires a transfer ActionRequest")
    team = request.principal.attributes.get("team")
    receiver_id = request.arguments.get("receiver_id")
    if type(team) is not str or not team:
        raise EventHistoryProviderError("transfer history requires a certified team")
    if type(receiver_id) is not str or not receiver_id:
        raise EventHistoryProviderError("transfer history requires a receiver_id")
    return team, receiver_id


def _decision_outcome(effect: DecisionEffect) -> EventOutcome:
    return {
        DecisionEffect.ALLOW: EventOutcome.ALLOWED,
        DecisionEffect.DENY: EventOutcome.DENIED,
        DecisionEffect.ESCALATE: EventOutcome.ESCALATED,
    }[effect]


def _payload_string(payload: Mapping[str, object], name: str) -> str:
    value = payload.get(name)
    if type(value) is not str or not value:
        raise EventHistoryProviderError(f"lifecycle payload requires {name}")
    return value


def _postgres_session(value: object) -> PostgresSession:
    if not isinstance(value, PostgresSession):
        raise EventHistoryProviderError(
            "event history requires the exact governed PostgreSQL resource session"
        )
    return value


def _mapping(value: object, field_name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or any(type(key) is not str for key in value):
        raise EventHistoryProviderError(f"{field_name} must be an object")
    return cast(Mapping[str, object], value)


def _decode_argument(value: object, expected: TypeName) -> Scalar | Duration:
    if expected is TypeName.BOOL and type(value) is bool:
        return value
    if expected is TypeName.INT and type(value) is int:
        return value
    if expected is TypeName.STRING and type(value) is str:
        return value
    if (
        expected is TypeName.DURATION
        and isinstance(value, Mapping)
        and set(value) == {"duration_seconds"}
    ):
        seconds = value["duration_seconds"]
        if type(seconds) is int:
            return Duration(seconds)
    raise EventHistoryProviderError(
        f"history evidence argument does not match {expected.value}"
    )


def _typed_arguments_equal(
    left: object,
    right: object,
) -> bool:
    if type(left) is not tuple or type(right) is not tuple or len(left) != len(right):
        return False
    return all(
        type(left_item) is type(right_item) and left_item == right_item
        for left_item, right_item in zip(left, right, strict=True)
    )


def _typed_argument_identity(arguments: tuple[Scalar | Duration, ...]) -> tuple[object, ...]:
    return tuple(
        (
            type(value).__name__,
            value.seconds if type(value) is Duration else value,
        )
        for value in arguments
    )


def _view_read_fingerprint(read: ViewRead) -> str:
    return _digest(
        {
            "arguments": [
                {
                    "type": type(value).__name__,
                    "value": value.seconds if type(value) is Duration else value,
                }
                for value in read.arguments
            ],
            "evidence": dict(read.evidence),
            "function": read.function,
            "scope": read.scope,
            "value": {"type": type(read.value).__name__, "value": read.value},
            "version": read.version,
        }
    )


def _timestamp(value: object, field_name: str) -> datetime:
    if type(value) is not str:
        raise EventHistoryProviderError(f"{field_name} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise EventHistoryProviderError(
            f"{field_name} must be an ISO-8601 timestamp"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise EventHistoryProviderError(f"{field_name} must be timezone-aware")
    return parsed


def _component_digest(value: object, field_name: str) -> str:
    if type(value) is not str or not value or len(value) > 1024:
        raise EventHistoryProviderError(f"event-history {field_name} must be bounded text")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sha256(value: object, field_name: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise EventHistoryProviderError(f"{field_name} must be a lowercase SHA-256 digest")
    return value


def _digest(value: Mapping[str, object]) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


def _prefix_digest(prefix: ScopedHistoryPrefix) -> str:
    return _digest(
        {
            "events": [
                {
                    "event": item.event.canonical_payload(),
                    "provider_event_id": item.event.provider_event_id,
                    "scope_sequence": item.scope_sequence,
                    "scope_version": item.scope_version,
                }
                for item in prefix.events
            ],
            "scope": prefix.scope,
            "through_cutoff": prefix.through_cutoff,
        }
    )


__all__ = [
    "AUTHORIZATION_DECISION_EVENT_KIND",
    "EVENT_HISTORY_IMPLEMENTATION_VERSION",
    "EVENT_HISTORY_MODULE_ID",
    "EVENT_HISTORY_RECORDER_ID",
    "EventHistoryProvider",
    "EventHistoryProviderConfig",
    "EventHistoryProviderError",
    "PENDING_CREATED_EVENT_KIND",
    "RESERVATION_CREATED_EVENT_KIND",
    "REVIEW_RESOLUTION_EVENT_KIND",
    "TERMINAL_DECISION_EVENT_KIND",
    "TRANSACTIONAL_EFFECT_EVENT_KIND",
    "bound_approval_scope",
    "transfer_attempt_scope",
    "transfer_operation_scope",
]
