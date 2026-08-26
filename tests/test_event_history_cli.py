"""Opt-in bootstrap checks for the event-history provider."""

from __future__ import annotations

import pytest

from masugate.errors import ContractError, PolicyValidationError
from masugate.masugated.cli import _parser, build_app
from masugate.model import Duration, MasuGateMode
from masugate.providers.event_history import EventHistoryProviderConfig

_POLICY = """
policy recent_attempt_guard on transfer {
  deny too_many_attempts when
    history.transfer_attempt_count(principal.team, 10m) > 5;
  allow otherwise;
}
"""

_ALLOW_POLICY = """
policy allow_transfer on transfer {
  allow otherwise;
}
"""


def _config() -> EventHistoryProviderConfig:
    return EventHistoryProviderConfig(
        maximum_window=Duration(3_600),
        retention=Duration(10_800),
        replay_horizon=Duration(7_200),
        max_events_scanned=100,
        maximum_result=100,
        max_latency_ms=100,
    )


def test_raw_bootstrap_requires_explicit_event_history_opt_in() -> None:
    arguments = {
        "dsn": "postgresql://not-opened.test/masugate",
        "policy_sources": (_POLICY,),
        "principals": {"alice": {"team": "research"}},
        "token_principals": {"token": "alice"},
    }

    with pytest.raises(PolicyValidationError, match="unregistered governance view"):
        build_app(**arguments)

    app = build_app(**arguments, event_history_config=_config())

    assert app.title == "masugated"


def test_cli_event_history_flag_is_explicit_and_disabled_by_default() -> None:
    base = [
        "--dsn",
        "postgresql://not-opened.test/masugate",
        "--governance-profile",
        "deployment.json",
        "--principals",
        "principals.json",
        "--tokens",
        "tokens.json",
    ]

    assert _parser().parse_args(base).event_history is False
    assert _parser().parse_args([*base, "--event-history"]).event_history is True


def test_event_history_fails_closed_with_scoped_hold_mode() -> None:
    arguments = {
        "dsn": "postgresql://not-opened.test/masugate",
        "policy_sources": (_POLICY,),
        "principals": {"alice": {"team": "research"}},
        "token_principals": {"token": "alice"},
        "mode": MasuGateMode.SCOPED_HOLD,
        "event_history_config": _config(),
    }

    with pytest.raises(
        ContractError,
        match=(
            "cannot be composed with MasuGateMode.SCOPED_HOLD.*" "before the scope-hold denial gate"
        ),
    ):
        build_app(**arguments)


def test_scoped_hold_without_event_history_remains_supported() -> None:
    app = build_app(
        dsn="postgresql://not-opened.test/masugate",
        policy_sources=(_ALLOW_POLICY,),
        principals={"alice": {"team": "research"}},
        token_principals={"token": "alice"},
        mode=MasuGateMode.SCOPED_HOLD,
    )

    assert app.title == "masugated"
