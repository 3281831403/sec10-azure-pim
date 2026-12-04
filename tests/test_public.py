"""Public contract tests for privileged role activation."""

from __future__ import annotations

import pytest

from pim import (
    advance_activation,
    approvals_ok,
    check_window,
    duration_ok,
    open_activation,
    parse_policy,
    parse_request,
    run_activation,
)

POLICY = "\n".join([
    "role=PIM-Owner",
    "max_minutes=240",
    "window_start=2026-12-01",
    "window_end=2026-12-31",
    "approvers=bob@corp,carol@corp",
    "approver_min=1",
    "require_ticket=true",
])

REQUEST = "\n".join([
    "role=PIM-Owner",
    "scope=subscription/prod",
    "principal=alice@corp",
    "minutes=60",
    "mfa=true",
    "ticket=INC-1001",
    "justification=db migration window",
])


def test_policy_bounds_and_window_order() -> None:
    policy = parse_policy(POLICY)
    assert policy["max_minutes"] == 240
    assert policy["approvers"] == ("bob@corp", "carol@corp")
    assert policy["require_ticket"] is True
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("approver_min=1", "approver_min=0"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("max_minutes=240", "max_minutes=14"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("max_minutes=240", "max_minutes=481"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("window_end=2026-12-31", "window_end=2026-11-30"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("window_end=2026-12-31", "window_end=2026-02-30"))


def test_request_fields_and_flags() -> None:
    request = parse_request(REQUEST)
    assert request["minutes"] == 60
    assert request["mfa"] is True
    assert parse_request(REQUEST.replace("mfa=true", "mfa=false"))["mfa"] is False
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("mfa=true", "mfa=yes"))
    with pytest.raises(ValueError):
        parse_request(REQUEST + "\nminutes=90")
    with pytest.raises(ValueError):
        parse_request(REQUEST + "\nowner=alice@corp")
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("minutes=60", "minutes=0"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("justification=db migration window", "justification=short"))


def test_window_is_a_closed_interval() -> None:
    policy = parse_policy(POLICY)
    assert check_window(policy, "2026-12-01") is True
    assert check_window(policy, "2026-12-15") is True
    assert check_window(policy, "2026-12-31") is True
    assert check_window(policy, "2026-11-30") is False
    assert check_window(policy, "2027-01-01") is False
    with pytest.raises(ValueError):
        check_window(policy, "2026-12-32")


def test_duration_and_approval_counts() -> None:
    policy = parse_policy(POLICY)
    request = parse_request(REQUEST)
    assert duration_ok(policy, 240) is True
    assert duration_ok(policy, 60) is True
    assert duration_ok(policy, 241) is False
    assert approvals_ok(policy, request, ["bob@corp"]) == 1
    assert approvals_ok(policy, request, ["bob@corp", "carol@corp"]) == 2
    assert approvals_ok(policy, request, ["alice@corp", "bob@corp"]) == 1
    assert approvals_ok(policy, request, ["bob@corp", "bob@corp"]) == 1
    with pytest.raises(ValueError):
        approvals_ok(policy, request, ["dave@corp"])
    with pytest.raises(ValueError):
        approvals_ok(policy, request, [])


def test_activation_walks_every_gate() -> None:
    assert run_activation(POLICY, REQUEST, ["bob@corp"], "2026-12-15") == {
        "verdict": "grant",
        "stage": "grant",
        "reason": "",
        "role": "PIM-Owner",
        "minutes": 60,
        "approvers": 1,
        "scope": "subscription/prod",
    }
    session = open_activation(POLICY, REQUEST, ["bob@corp"], "2026-12-15")
    with pytest.raises(ValueError):
        advance_activation(session, "duration")
    assert session["stage"] == "ingest"
    assert session["policy"] is None
    assert run_activation(POLICY, REQUEST.replace("minutes=60", "minutes=240"),
                          ["bob@corp"], "2026-12-31")["verdict"] == "grant"
