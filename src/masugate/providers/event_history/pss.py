"""Fail-closed building blocks for projecting event history into PSS.

An event append is one atomic policy-state transition even when the event is a
member of several logical history scopes.  The store-assigned sequence for
each scope is therefore both the new scope version and evidence that the append
observed its immediate predecessor.

Temporal view results retain their scalar value in provider-owned replay
evidence.  The generic PSS projection deliberately carries only the certified
scope version: treating a count, sum, or predicate result as the generic scope
state would give it semantics that the PSS checker cannot validate.

These helpers are not a claim-bearing durable exporter.  In particular,
``governance_event_to_pss_operation`` accepts caller-supplied monotonic timing
intervals because ``GovernanceEvent`` does not retain an authenticated append
or commit interval.  A release verifier must obtain those intervals from the
owning resource, assemble baselines and terminal operations, validate lifecycle
pairing, and invoke the provider decision validator.  Callers must not promote
arbitrary interval arguments into retained PSS evidence.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from masugate.model import ViewRead
from masugate.pss.model import Operation, ScopeAccess

from .model import GovernanceEvent, canonical_identity, canonical_scope, positive_signed_64

_OPERATION_ID_PREFIX = "event-history:"
_MISSING = object()


def _validated_interval(begin_ns: object, commit_ns: object) -> tuple[int, int]:
    if type(begin_ns) is not int or begin_ns < 0:
        raise ValueError("event-history PSS begin_ns must be a non-negative integer")
    if type(commit_ns) is not int or commit_ns < begin_ns:
        raise ValueError(
            "event-history PSS commit_ns must be an integer no earlier than begin_ns"
        )
    return begin_ns, commit_ns


def _validated_scope_sequences(event: GovernanceEvent) -> tuple[tuple[str, int], ...]:
    sequences: object = event.scope_sequences
    if not isinstance(sequences, Mapping):
        raise TypeError("persisted event scope_sequences must be a mapping")
    if not sequences:
        raise ValueError("persisted event has no scope sequences to export")

    validated: list[tuple[str, int]] = []
    for scope, sequence in sequences.items():
        try:
            validated_scope = canonical_scope(scope)
            validated_sequence = positive_signed_64(
                sequence,
                f"scope sequence for {validated_scope!r}",
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("persisted event has an invalid or missing scope sequence") from exc
        validated.append((validated_scope, validated_sequence))

    # A custom/malformed Mapping must not be able to expose duplicate logical
    # scopes through ``items()``. GovernanceEvent normally freezes a dict, but
    # this boundary revalidates persisted input instead of relying on that
    # construction history.
    if len({scope for scope, _ in validated}) != len(validated):
        raise ValueError("persisted event repeats a scope sequence")
    return tuple(sorted(validated))


def governance_event_to_pss_operation(
    event: GovernanceEvent,
    *,
    begin_ns: int,
    commit_ns: int,
) -> Operation:
    """Project one persisted atomic append into one committed PSS transition.

    ``begin_ns`` and ``commit_ns`` are trusted inputs from a future
    resource-owned exporter; they are not authenticated by ``event``. Histories
    containing only a retained suffix must separately declare the
    appropriate ``History.initial_versions``. This function never invents a
    baseline for a scope whose first exported append has sequence greater than
    one.
    """

    if type(event) is not GovernanceEvent:
        raise TypeError("event-history PSS export requires a persisted GovernanceEvent")
    try:
        provider_event_id = canonical_identity(
            event.provider_event_id,
            "PSS provider_event_id",
        )
        causal_operation_id = canonical_identity(
            event.operation_id,
            "PSS causal operation_id",
        )
    except ValueError as exc:
        raise ValueError("persisted event has an invalid PSS identity") from exc
    validated_begin_ns, validated_commit_ns = _validated_interval(begin_ns, commit_ns)
    sequences = _validated_scope_sequences(event)

    effect_reads = tuple(
        ScopeAccess(scope=scope, version=sequence - 1, value=None)
        for scope, sequence in sequences
    )
    effect_writes = tuple(
        ScopeAccess(scope=scope, version=sequence, value=None)
        for scope, sequence in sequences
    )
    return Operation(
        op_id=f"{_OPERATION_ID_PREFIX}{provider_event_id}",
        begin_ns=validated_begin_ns,
        commit_ns=validated_commit_ns,
        committed=True,
        effect_reads=effect_reads,
        effect_writes=effect_writes,
        decision="allow",
        causal_operation_id=causal_operation_id,
        transition_kind="coordination-history-event",
    )


def temporal_view_reads_to_scope_accesses(
    reads: Iterable[ViewRead],
) -> tuple[ScopeAccess, ...]:
    """Project replayable temporal reads to deterministic version-only accesses.

    Multiple temporal queries may legitimately observe the same scope version;
    they collapse to one generic access. Conflicting versions for one scope
    cannot describe one PSS transition and are rejected here. Query values,
    anchors, cutoffs, and predicate semantics remain in the original
    ``ViewRead.evidence`` for the provider decision validator.
    """

    try:
        materialized = tuple(reads)
    except TypeError as exc:
        raise TypeError("temporal policy reads must be an iterable of ViewRead values") from exc

    versions_by_scope: dict[str, int] = {}
    for read in materialized:
        if type(read) is not ViewRead:
            raise TypeError("temporal policy reads must contain exact ViewRead values")
        try:
            scope = canonical_scope(read.scope, "temporal policy-read scope")
        except ValueError as exc:
            raise ValueError("temporal policy read has an invalid scope") from exc
        if type(read.version) is not int or read.version < 0:
            raise ValueError("temporal policy read has an invalid or missing scope version")

        evidence = read.evidence
        if not isinstance(evidence, Mapping) or not evidence:
            raise ValueError("temporal policy read is missing provider replay evidence")
        evidence_scope = evidence.get("scope", _MISSING)
        evidence_version = evidence.get("scope_version", _MISSING)
        if evidence_scope != scope:
            raise ValueError("temporal policy-read evidence does not bind the read scope")
        if type(evidence_version) is not int or evidence_version != read.version:
            raise ValueError("temporal policy-read evidence does not bind the read version")

        existing = versions_by_scope.setdefault(scope, read.version)
        if existing != read.version:
            raise ValueError(
                f"temporal policy reads observe conflicting versions of {scope!r}"
            )

    return tuple(
        ScopeAccess(scope=scope, version=version, value=None)
        for scope, version in sorted(versions_by_scope.items())
    )


__all__ = [
    "governance_event_to_pss_operation",
    "temporal_view_reads_to_scope_accesses",
]
