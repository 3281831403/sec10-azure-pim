"""Privileged role activation: policy intake, request intake, window and
duration gates, approval counting and the activation stage machine.

A policy and a request are key value documents.  Activation walks
``ingest -> window -> duration -> approval -> grant`` and stops at the first
failing gate while keeping the markers already decided.
"""

from __future__ import annotations

import re
from datetime import date

VERSION = "1"
STAGES = ("ingest", "window", "duration", "approval", "grant")
MAX_MINUTES = 480
MIN_MINUTES = 15
MAX_APPROVERS = 4
MAX_APPROVER_MIN = 3
MIN_APPROVER_MIN = 1
MAX_TICKET = 32
MAX_JUSTIFICATION = 96
ERROR = "invalid activation"
POLICY_FIELDS = ("role", "max_minutes", "window_start", "window_end",
                 "approvers", "approver_min", "require_ticket")
REQUEST_FIELDS = ("role", "scope", "principal", "minutes", "mfa", "ticket", "justification")
ROLE_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
PRINCIPAL_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789@._-")
FLAGS = {"true": True, "false": False}
_INT_RE = re.compile(r"(?:0|[1-9][0-9]*)")
_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "role": None,
    "minutes": 0,
    "approvers": 0,
    "scope": None,
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _fields(text, required):
    value = _text(text)
    fields = {}
    for line in value.split("\n"):
        if not line:
            continue
        key, separator, raw = line.partition("=")
        if not separator or not key or not raw:
            raise ValueError(ERROR)
        if key != key.strip() or raw != raw.strip():
            raise ValueError(ERROR)
        key = key.lower()
        if key not in required:
            raise ValueError(ERROR)
        if key in fields:
            raise ValueError(ERROR)
        fields[key] = raw
    if set(fields) != set(required):
        raise ValueError(ERROR)
    return fields


def _day(value):
    if not isinstance(value, str) or len(value) != 10:
        raise ValueError(ERROR)
    if value[4] != "-" or value[7] != "-" or not (value[:4] + value[5:7] + value[8:]).isdigit():
        raise ValueError(ERROR)
    try:
        date.fromisoformat(value)
    except ValueError:
        raise ValueError(ERROR) from None
    return value


def _flag(value):
    if value not in FLAGS:
        raise ValueError(ERROR)
    return FLAGS[value]


def _int(value, low, high):
    if not _INT_RE.fullmatch(value):
        raise ValueError(ERROR)
    number = int(value)
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def _role(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        raise ValueError(ERROR)
    if not set(value) <= ROLE_CHARS:
        raise ValueError(ERROR)
    return value


def _principal(value):
    if not isinstance(value, str) or not 3 <= len(value) <= 64:
        raise ValueError(ERROR)
    if not set(value) <= PRINCIPAL_CHARS:
        raise ValueError(ERROR)
    return value


def parse_policy(text):
    """Return the validated activation policy."""
    fields = _fields(text, POLICY_FIELDS)
    role = _role(fields["role"])
    max_minutes = _int(fields["max_minutes"], MIN_MINUTES, MAX_MINUTES)
    start = _day(fields["window_start"])
    end = _day(fields["window_end"])
    if start > end:
        raise ValueError(ERROR)
    approvers = fields["approvers"].split(",")
    if not 1 <= len(approvers) <= MAX_APPROVERS:
        raise ValueError(ERROR)
    cooked = tuple(_principal(part) for part in approvers)
    if len(set(cooked)) != len(cooked):
        raise ValueError(ERROR)
    approver_min = _int(fields["approver_min"], MIN_APPROVER_MIN, MAX_APPROVER_MIN)
    if approver_min > len(cooked):
        raise ValueError(ERROR)
    return {
        "role": role,
        "max_minutes": max_minutes,
        "window_start": start,
        "window_end": end,
        "approvers": cooked,
        "approver_min": approver_min,
        "require_ticket": _flag(fields["require_ticket"]),
    }


def parse_request(text):
    """Return the validated activation request."""
    fields = _fields(text, REQUEST_FIELDS)
    role = _role(fields["role"])
    scope = fields["scope"]
    if not 3 <= len(scope) <= 96:
        raise ValueError(ERROR)
    if any(ord(char) < 32 or ord(char) > 126 for char in scope):
        raise ValueError(ERROR)
    principal = _principal(fields["principal"])
    minutes = _int(fields["minutes"], 1, MAX_MINUTES)
    mfa = _flag(fields["mfa"])
    ticket = fields["ticket"]
    if len(ticket) > MAX_TICKET:
        raise ValueError(ERROR)
    justification = fields["justification"]
    if not 8 <= len(justification) <= MAX_JUSTIFICATION:
        raise ValueError(ERROR)
    if any(ord(char) < 32 or ord(char) > 126 for char in justification):
        raise ValueError(ERROR)
    return {
        "role": role,
        "scope": scope,
        "principal": principal,
        "minutes": minutes,
        "mfa": mfa,
        "ticket": ticket,
        "justification": justification,
    }


def check_window(policy, day):
    """Return True when the day falls inside the closed activation window."""
    _day(day)
    return policy["window_start"] <= day <= policy["window_end"]


def duration_ok(policy, minutes):
    """Return True when the requested minutes fit the policy ceiling."""
    if not isinstance(minutes, int) or isinstance(minutes, bool):
        raise ValueError(ERROR)
    if not 1 <= minutes <= MAX_MINUTES:
        raise ValueError(ERROR)
    return minutes <= policy["max_minutes"]


def approvals_ok(policy, request, approvals):
    """Return the number of distinct eligible approvers, or raise."""
    if not isinstance(approvals, (list, tuple)):
        raise ValueError(ERROR)
    seen = set()
    for name in approvals:
        person = _principal(name)
        if person == request["principal"]:
            continue
        if person not in policy["approvers"]:
            raise ValueError(ERROR)
        seen.add(person)
    if len(seen) < policy["approver_min"]:
        raise ValueError(ERROR)
    return len(seen)


def open_activation(policy_text, request_text, approvals, day):
    """Open an activation in the ingest stage."""
    return {
        "stage": "ingest",
        "policy_text": _text(policy_text),
        "request_text": _text(request_text),
        "approvals": tuple(approvals) if isinstance(approvals, (list, tuple)) else approvals,
        "day": _text(day),
        "policy": None,
        "request": None,
        "count": 0,
        "result": None,
    }


def advance_activation(session, stage):
    """Advance an activation exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError(ERROR)
    state = dict(session)
    state["stage"] = stage
    if stage == "window":
        state["policy"] = parse_policy(state["policy_text"])
        state["request"] = parse_request(state["request_text"])
        _day(state["day"])
        if state["request"]["role"] != state["policy"]["role"]:
            raise ValueError(ERROR)
        if not check_window(state["policy"], state["day"]):
            raise ValueError(ERROR)
    elif stage == "duration":
        if not duration_ok(state["policy"], state["request"]["minutes"]):
            raise ValueError(ERROR)
        if not state["request"]["mfa"]:
            raise ValueError(ERROR)
    elif stage == "approval":
        if state["policy"]["require_ticket"] and not state["request"]["ticket"]:
            raise ValueError(ERROR)
        state["count"] = approvals_ok(state["policy"], state["request"], state["approvals"])
    else:
        state["result"] = {
            "verdict": "grant",
            "role": state["request"]["role"],
            "scope": state["request"]["scope"],
            "minutes": state["request"]["minutes"],
            "approvers": state["count"],
        }
    return state


def run_activation(policy_text, request_text, approvals, day):
    """Walk every gate and return one atomic activation verdict."""
    result = dict(_EMPTY)
    try:
        session = open_activation(policy_text, request_text, approvals, day)
    except ValueError:
        return result
    result["stage"] = "window"
    result["reason"] = "out_of_window"
    try:
        session = advance_activation(session, "window")
    except ValueError:
        return result
    result["role"] = session["request"]["role"]
    result["scope"] = session["request"]["scope"]
    result["minutes"] = session["request"]["minutes"]
    result["stage"] = "duration"
    result["reason"] = "too_long"
    try:
        session = advance_activation(session, "duration")
    except ValueError:
        return result
    result["stage"] = "approval"
    result["reason"] = "not_approved"
    try:
        session = advance_activation(session, "approval")
    except ValueError:
        return result
    result["approvers"] = session["count"]
    result["stage"] = "grant"
    result["reason"] = ""
    try:
        session = advance_activation(session, "grant")
    except ValueError:
        return result
    result["verdict"] = "grant"
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "MAX_MINUTES",
    "MIN_MINUTES",
    "parse_policy",
    "parse_request",
    "check_window",
    "duration_ok",
    "approvals_ok",
    "open_activation",
    "advance_activation",
    "run_activation",
]
