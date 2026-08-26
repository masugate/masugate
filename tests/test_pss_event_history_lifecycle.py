from masugate.pss import (
    History,
    Operation,
    ScopeAccess,
    validate_event_history_lifecycles,
)


def _event(*, causal_id: str | None = "transfer", committed: bool = True) -> Operation:
    return Operation(
        op_id="transfer:history-attempt",
        begin_ns=0,
        commit_ns=5,
        committed=committed,
        effect_reads=(ScopeAccess("history:attempts:research", 0),),
        effect_writes=(ScopeAccess("history:attempts:research", 1),),
        causal_operation_id=causal_id,
        transition_kind="coordination-history-event",
    )


def _terminal(*, causal_id: str = "transfer", commit_ns: int = 10) -> Operation:
    return Operation(
        op_id="transfer:terminal",
        begin_ns=5,
        commit_ns=commit_ns,
        committed=False,
        policy_reads=(ScopeAccess("history:attempts:research", 1),),
        causal_operation_id=causal_id,
        transition_kind="terminal-denial",
    )


def test_event_history_lifecycle_pairs_append_with_terminal() -> None:
    verdict = validate_event_history_lifecycles(History((_event(), _terminal())))

    assert verdict.valid


def test_event_history_lifecycle_rejects_missing_terminal() -> None:
    verdict = validate_event_history_lifecycles(History((_event(),)))

    assert not verdict.valid
    assert "no causal terminal" in verdict.reason
    assert validate_event_history_lifecycles(History((_event(),)), allow_open=True).valid


def test_event_history_lifecycle_rejects_missing_causal_identity() -> None:
    verdict = validate_event_history_lifecycles(History((_event(causal_id=None), _terminal())))

    assert not verdict.valid
    assert "no explicit causal" in verdict.reason


def test_event_history_lifecycle_rejects_duplicate_or_early_terminal() -> None:
    duplicate = validate_event_history_lifecycles(
        History((_event(), _terminal(), _terminal(commit_ns=11)))
    )
    early = validate_event_history_lifecycles(History((_event(), _terminal(commit_ns=4))))

    assert not duplicate.valid
    assert "multiple terminal" in duplicate.reason
    assert not early.valid
    assert "after its causal terminal" in early.reason
