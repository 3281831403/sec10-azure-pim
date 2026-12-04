"""Spec coverage tests derived from the on-duty note, including the three
reported incidents and boundary conditions the public suite does not pin.
"""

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


# ---------- document shape ----------

def test_duplicate_keys_void_documents() -> None:
    with pytest.raises(ValueError):
        parse_request(REQUEST + "\nminutes=90")
    with pytest.raises(ValueError):
        parse_policy(POLICY + "\nrole=Other")


def test_strict_value_grammar_no_padding_or_leading_zeros() -> None:
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("minutes=60", "minutes=060"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("max_minutes=240", "max_minutes= 240"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("mfa=true", "mfa=true "))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("approvers=bob@corp,carol@corp",
                                    "approvers=bob@corp, carol@corp"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("role=PIM-Owner", "role= PIM-Owner"))


def test_unknown_missing_and_empty_keys_are_void() -> None:
    with pytest.raises(ValueError):
        parse_request(REQUEST + "\nowner=alice@corp")
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("role=PIM-Owner\n", ""))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("role=PIM-Owner", "role="))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("approver_min=1", "approver_min="))
    with pytest.raises(ValueError):
        parse_request("garbage line without separator")


# ---------- policy field rules ----------

def test_role_chars_reject_underscore() -> None:
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("role=PIM-Owner", "role=PIM_Owner"))
    parse_policy(POLICY.replace("role=PIM-Owner", "role=A1-"))  # hyphen accepted


def test_policy_numeric_and_flag_bounds() -> None:
    parse_policy(POLICY)  # baseline
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("max_minutes=240", "max_minutes=14"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("max_minutes=240", "max_minutes=481"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("approver_min=1", "approver_min=0"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("approver_min=1", "approver_min=4"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("require_ticket=true", "require_ticket=True"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("require_ticket=true", "require_ticket=yes"))
    assert parse_policy(POLICY.replace("require_ticket=true",
                                       "require_ticket=false"))["require_ticket"] is False


def test_window_order_and_real_calendar_days() -> None:
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("window_end=2026-12-31", "window_end=2026-11-30"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("window_end=2026-12-31", "window_end=2026-02-30"))
    # equal start and end is allowed
    one = parse_policy(POLICY.replace("window_start=2026-12-01", "window_start=2026-12-31"))
    assert check_window(one, "2026-12-31") is True


def test_approver_list_rules() -> None:
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("approvers=bob@corp,carol@corp",
                                    "approvers=bob@corp,bob@corp"))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("approver_min=1", "approver_min=3"))
    five = ",".join(f"u{i}@corp" for i in range(5))
    with pytest.raises(ValueError):
        parse_policy(POLICY.replace("approvers=bob@corp,carol@corp", f"approvers={five}"))


# ---------- request field rules ----------

def test_request_flag_and_principal_chars() -> None:
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("mfa=true", "mfa=yes"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("principal=alice@corp", "principal=Alice@corp"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("principal=alice@corp", "principal=ab"))


def test_request_length_bounds() -> None:
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("scope=subscription/prod", "scope=ab"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("scope=subscription/prod", "scope=" + "x" * 97))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("minutes=60", "minutes=0"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("minutes=60", "minutes=481"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("ticket=INC-1001", "ticket=" + "T" * 33))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("justification=db migration window",
                                      "justification=short"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("justification=db migration window",
                                      "justification=" + "x" * 97))


# ---------- incident 1: last-day requests rejected (closed interval) ----------

def test_incident_window_includes_both_endpoints() -> None:
    policy = parse_policy(POLICY)
    assert check_window(policy, "2026-12-01") is True
    assert check_window(policy, "2026-12-31") is True
    assert check_window(policy, "2026-11-30") is False
    assert check_window(policy, "2027-01-01") is False
    out = run_activation(POLICY, REQUEST, ["bob@corp"], "2026-12-31")
    assert out["verdict"] == "grant"
    outside = run_activation(POLICY, REQUEST, ["bob@corp"], "2027-01-01")
    assert outside == {
        "verdict": "none", "stage": "window", "reason": "out_of_window",
        "role": None, "minutes": 0, "approvers": 0, "scope": None,
    }


# ---------- duration gate: ceiling valid, one minute over rejected, mfa ----------

def test_duration_ceiling_is_inclusive() -> None:
    policy = parse_policy(POLICY)
    assert duration_ok(policy, 240) is True
    assert duration_ok(policy, 241) is False
    granted = run_activation(POLICY, REQUEST.replace("minutes=60", "minutes=240"),
                             ["bob@corp"], "2026-12-15")
    assert granted["verdict"] == "grant"
    denied = run_activation(POLICY, REQUEST.replace("minutes=60", "minutes=241"),
                            ["bob@corp"], "2026-12-15")
    assert denied["stage"] == "duration"
    assert denied["reason"] == "too_long"
    # failure keeps the markers already decided
    assert denied["role"] == "PIM-Owner"
    assert denied["scope"] == "subscription/prod"
    assert denied["minutes"] == 241
    assert denied["approvers"] == 0


def test_mfa_failure_stops_at_duration_gate() -> None:
    out = run_activation(POLICY, REQUEST.replace("mfa=true", "mfa=false"),
                         ["bob@corp"], "2026-12-15")
    assert out["stage"] == "duration"
    assert out["reason"] == "too_long"
    assert out["verdict"] == "none"
    assert out["approvers"] == 0  # approval count never published


# ---------- incident: duplicate / self approvals do not pad the count ----------

def test_distinct_approvers_only() -> None:
    policy = parse_policy(POLICY)
    request = parse_request(REQUEST)
    assert approvals_ok(policy, request, ["bob@corp", "bob@corp"]) == 1
    assert approvals_ok(policy, request, ["bob@corp", "carol@corp"]) == 2
    # applicant self-approval is not counted
    assert approvals_ok(policy, request, ["alice@corp", "bob@corp"]) == 1
    with pytest.raises(ValueError):
        approvals_ok(policy, request, ["dave@corp"])
    with pytest.raises(ValueError):
        approvals_ok(policy, request, [])


def test_duplicate_approval_cannot_reach_quorum() -> None:
    strict = POLICY.replace("approver_min=1", "approver_min=2")
    out = run_activation(strict, REQUEST, ["bob@corp", "bob@corp"], "2026-12-15")
    assert out["stage"] == "approval"
    assert out["reason"] == "not_approved"
    assert out["approvers"] == 0
    ok = run_activation(strict, REQUEST, ["bob@corp", "carol@corp"], "2026-12-15")
    assert ok["verdict"] == "grant"
    assert ok["approvers"] == 2


def test_ticket_gate_branches() -> None:
    # ticket value "-" is a valid non-empty ticket (rule is only a 32-char cap)
    out = run_activation(POLICY, REQUEST.replace("ticket=INC-1001", "ticket=-"),
                         ["bob@corp"], "2026-12-15")
    assert out["verdict"] == "grant"
    # an empty ticket value voids the document at intake (parsed in window stage)
    voided = run_activation(POLICY, REQUEST.replace("ticket=INC-1001", "ticket="),
                            ["bob@corp"], "2026-12-15")
    assert voided["stage"] == "window"
    assert voided["role"] is None
    # when the policy does not require a ticket, missing content is no blocker
    relaxed = POLICY.replace("require_ticket=true", "require_ticket=false")
    assert run_activation(relaxed, REQUEST, ["bob@corp"], "2026-12-15")["verdict"] == "grant"


# ---------- role match is exact and case sensitive ----------

def test_role_match_is_case_sensitive() -> None:
    lower = REQUEST.replace("role=PIM-Owner", "role=pim-owner")
    out = run_activation(POLICY, lower, ["bob@corp"], "2026-12-15")
    assert out["stage"] == "window"
    assert out["reason"] == "out_of_window"
    assert out["role"] is None


# ---------- stage machine: one step forward only ----------

def test_skipping_replaying_and_backtracking_raise() -> None:
    session = open_activation(POLICY, REQUEST, ["bob@corp"], "2026-12-15")
    with pytest.raises(ValueError):
        advance_activation(session, "duration")  # skips window
    with pytest.raises(ValueError):
        advance_activation(session, "ingest")    # replay
    assert session["stage"] == "ingest"
    assert session["policy"] is None
    window = advance_activation(session, "window")
    with pytest.raises(ValueError):
        advance_activation(window, "ingest")     # backtrack
    with pytest.raises(ValueError):
        advance_activation(window, "approval")   # skip duration
    duration = advance_activation(window, "duration")
    approval = advance_activation(duration, "approval")
    grant = advance_activation(approval, "grant")
    assert grant["result"] == {
        "verdict": "grant",
        "role": "PIM-Owner",
        "scope": "subscription/prod",
        "minutes": 60,
        "approvers": 1,
    }
    with pytest.raises(ValueError):
        advance_activation(grant, "grant")       # no stage past grant


# ---------- determinism: repeated verdicts are field-identical ----------

def test_repeated_evaluation_is_identical() -> None:
    first = run_activation(POLICY, REQUEST, ["bob@corp"], "2026-12-15")
    second = run_activation(POLICY, REQUEST, ["bob@corp"], "2026-12-15")
    assert first == second
    bad = run_activation(POLICY, REQUEST.replace("minutes=60", "minutes=300"),
                         ["bob@corp"], "2026-12-15")
    bad_again = run_activation(POLICY, REQUEST.replace("minutes=60", "minutes=300"),
                               ["bob@corp"], "2026-12-15")
    assert bad == bad_again


def test_malformed_intake_returns_empty_verdict() -> None:
    # intake only records inputs; documents are parsed when entering window,
    # so a malformed document fails there with the default markers retained
    out = run_activation("not a document", REQUEST, ["bob@corp"], "2026-12-15")
    assert out == {
        "verdict": "none", "stage": "window", "reason": "out_of_window",
        "role": None, "minutes": 0, "approvers": 0, "scope": None,
    }
    bad_text = run_activation(POLICY, "not a document", ["bob@corp"], "2026-12-15")
    assert bad_text["role"] is None and bad_text["verdict"] == "none"
    # genuinely wrong-typed intake inputs are rejected by open_activation itself
    assert run_activation(123, REQUEST, ["bob@corp"], "2026-12-15") == {
        "verdict": "none", "stage": "ingest", "reason": "malformed",
        "role": None, "minutes": 0, "approvers": 0, "scope": None,
    }
