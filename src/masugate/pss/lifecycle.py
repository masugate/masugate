"""Provider-facing causal checks for policy-visible history transitions.

The generic PSS checker intentionally proves only declared-state
serializability. Event-history exporters additionally use this small validator
to prove that every visible history append belongs to one governed operation
and reaches one later terminal transition. Event-kind and temporal semantics
remain the event provider's responsibility.
"""

from __future__ import annotations

from dataclasses import dataclass

from masugate.pss.model import History, Operation

_TERMINAL_KINDS = frozenset(
    {
        "terminal-effect",
        "terminal-denial",
        "terminal-settlement",
    }
)


@dataclass(frozen=True)
class PSSCausalLifecycleVerdict:
    valid: bool
    reason: str


def validate_event_history_lifecycles(
    history: History,
    *,
    allow_open: bool = False,
) -> PSSCausalLifecycleVerdict:
    """Validate append-to-terminal pairing for event-history PSS evidence.

    ``allow_open`` is intended only for a retained snapshot that explicitly
    includes still-pending work. Claim-bearing terminal histories should keep
    the default and fail closed when a causal terminal is absent.
    """

    if type(history) is not History:
        return PSSCausalLifecycleVerdict(False, "event lifecycle input is not a PSS history")
    terminals_by_cause: dict[str, list[Operation]] = {}
    history_events: list[Operation] = []
    for operation in history.operations:
        if operation.kind == "coordination-history-event":
            history_events.append(operation)
        elif operation.kind in _TERMINAL_KINDS:
            terminals_by_cause.setdefault(operation.causal_id, []).append(operation)

    for event in history_events:
        if not event.committed:
            return PSSCausalLifecycleVerdict(
                False,
                f"history event {event.op_id!r} is not a committed state transition",
            )
        if not event.effect_writes:
            return PSSCausalLifecycleVerdict(
                False,
                f"history event {event.op_id!r} advances no declared scope",
            )
        if event.causal_operation_id is None:
            return PSSCausalLifecycleVerdict(
                False,
                f"history event {event.op_id!r} has no explicit causal operation id",
            )
        terminals = terminals_by_cause.get(event.causal_id, [])
        if not terminals:
            if allow_open:
                continue
            return PSSCausalLifecycleVerdict(
                False,
                f"history event {event.op_id!r} has no causal terminal transition",
            )
        if len(terminals) != 1:
            return PSSCausalLifecycleVerdict(
                False,
                f"causal operation {event.causal_id!r} has multiple terminal transitions",
            )
        terminal = terminals[0]
        if terminal.commit_ns < event.commit_ns:
            return PSSCausalLifecycleVerdict(
                False,
                f"history event {event.op_id!r} is recorded after its causal terminal",
            )

    return PSSCausalLifecycleVerdict(True, "event-history causal lifecycle is complete")


__all__ = ["PSSCausalLifecycleVerdict", "validate_event_history_lifecycles"]
