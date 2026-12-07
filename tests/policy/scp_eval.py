"""A small SCP evaluator, standard library only.

It answers one question: given the SCPs attached along an account's path
(root, OUs, account), is this request allowed by the SCP layer? It does not
evaluate identity policies, resource policies or permission boundaries; an
SCP "allow" only means the SCPs do not stop the call.

Semantics implemented, following the IAM policy evaluation logic docs:

* An explicit Deny in any SCP at any level wins.
* Otherwise every level (root, each OU, the account) must have at least one
  Allow that matches. A level with no matching Allow is an implicit deny,
  which is why FullAWSAccess is attached everywhere by default.
* Action and NotAction match case-insensitively with * and ? wildcards.
  Resource and NotResource match case-sensitively.
* All condition operators in a statement must hold, and all keys under an
  operator must hold. Several values for one key are ORed.
* When the key is missing from the request: ...IfExists operators hold,
  negated operators (StringNotEquals, ArnNotLike, ...) hold, Null checks
  presence, and everything else fails.

Anything outside that (policy variables, ForAllValues on empty sets, date
operators, IP operators) raises UnsupportedPolicyError rather than guessing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable, Mapping, Sequence

FULL_AWS_ACCESS: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}


class UnsupportedPolicyError(ValueError):
    """The policy uses something this evaluator does not model."""


@dataclass(frozen=True)
class Request:
    action: str
    resource: str = "*"
    context: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str  # "allow", "explicit-deny" or "implicit-deny"
    policy: str | None = None
    sid: str | None = None
    level: int | None = None

    def __str__(self) -> str:
        where = f" by {self.policy}/{self.sid}" if self.policy else ""
        return f"{self.reason}{where}"


# ---------------------------------------------------------------- matching


@lru_cache(maxsize=4096)
def _wildcard_regex(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    parts = []
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    return re.compile("^" + "".join(parts) + "$", re.IGNORECASE if ignore_case else 0)


def wildcard_match(pattern: str, value: str, *, ignore_case: bool = False) -> bool:
    if "${" in pattern:
        raise UnsupportedPolicyError(f"policy variables are not supported: {pattern}")
    return bool(_wildcard_regex(pattern, ignore_case).match(value))


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _matches_any(patterns: Iterable[str], value: str, *, ignore_case: bool) -> bool:
    return any(wildcard_match(p, value, ignore_case=ignore_case) for p in patterns)


def _action_matches(stmt: Mapping[str, Any], action: str) -> bool:
    if "Action" in stmt and "NotAction" in stmt:
        raise UnsupportedPolicyError("statement has both Action and NotAction")
    if "Action" in stmt:
        return _matches_any(_as_list(stmt["Action"]), action, ignore_case=True)
    if "NotAction" in stmt:
        return not _matches_any(_as_list(stmt["NotAction"]), action, ignore_case=True)
    raise UnsupportedPolicyError("statement has neither Action nor NotAction")


def _resource_matches(stmt: Mapping[str, Any], resource: str) -> bool:
    if "Resource" in stmt and "NotResource" in stmt:
        raise UnsupportedPolicyError("statement has both Resource and NotResource")
    if "Resource" in stmt:
        return _matches_any(_as_list(stmt["Resource"]), resource, ignore_case=False)
    if "NotResource" in stmt:
        return not _matches_any(_as_list(stmt["NotResource"]), resource, ignore_case=False)
    # SCPs may omit Resource; it then defaults to "*".
    return True


# ---------------------------------------------------------------- conditions


def _lookup(context: Mapping[str, Any], key: str) -> tuple[bool, list[str]]:
    """Condition keys are case-insensitive. Returns (present, values)."""
    lowered = key.lower()
    for k, v in context.items():
        if k.lower() == lowered:
            return True, [str(x) for x in _as_list(v)]
    return False, []


def _num(x: str) -> float:
    try:
        return float(x)
    except ValueError as exc:
        raise UnsupportedPolicyError(f"not a number: {x!r}") from exc


_POSITIVE = {
    "StringEquals": lambda p, v: p == v,
    "StringEqualsIgnoreCase": lambda p, v: p.lower() == v.lower(),
    "StringLike": lambda p, v: wildcard_match(p, v),
    "ArnEquals": lambda p, v: p == v,
    "ArnLike": lambda p, v: wildcard_match(p, v),
    "NumericEquals": lambda p, v: _num(v) == _num(p),
    "NumericLessThan": lambda p, v: _num(v) < _num(p),
    "NumericLessThanEquals": lambda p, v: _num(v) <= _num(p),
    "NumericGreaterThan": lambda p, v: _num(v) > _num(p),
    "NumericGreaterThanEquals": lambda p, v: _num(v) >= _num(p),
    "Bool": lambda p, v: p.lower() == v.lower(),
}

_NEGATED = {
    "StringNotEquals": "StringEquals",
    "StringNotEqualsIgnoreCase": "StringEqualsIgnoreCase",
    "StringNotLike": "StringLike",
    "ArnNotEquals": "ArnEquals",
    "ArnNotLike": "ArnLike",
    "NumericNotEquals": "NumericEquals",
}


def _condition_holds(operator: str, key: str, policy_values: list[str], context: Mapping[str, Any]) -> bool:
    qualifier = None
    if ":" in operator and operator.split(":", 1)[0] in ("ForAnyValue", "ForAllValues"):
        qualifier, operator = operator.split(":", 1)

    if_exists = operator.endswith("IfExists")
    base = operator[: -len("IfExists")] if if_exists else operator
    present, values = _lookup(context, key)

    if base == "Null":
        if qualifier or if_exists:
            raise UnsupportedPolicyError("Null cannot be qualified")
        want_absent = [p.lower() for p in policy_values] == ["true"]
        return (not present) if want_absent else present

    if not present:
        if if_exists:
            return True
        if qualifier == "ForAllValues":
            raise UnsupportedPolicyError("ForAllValues on a missing key is vacuously true and almost always a bug")
        return base in _NEGATED

    negated = base in _NEGATED
    test = _POSITIVE.get(_NEGATED.get(base, base))
    if test is None:
        raise UnsupportedPolicyError(f"condition operator not supported: {operator}")

    def one_value_matches(v: str) -> bool:
        return any(test(p, v) for p in policy_values)

    if qualifier == "ForAllValues":
        result = all(one_value_matches(v) for v in values)
    else:
        # Single-valued keys and ForAnyValue: any request value matching
        # any policy value counts as a match.
        result = any(one_value_matches(v) for v in values)
    return not result if negated else result


def _conditions_hold(stmt: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
    for operator, block in (stmt.get("Condition") or {}).items():
        for key, raw in block.items():
            if not _condition_holds(operator, key, [str(x) for x in _as_list(raw)], context):
                return False
    return True


def statement_applies(stmt: Mapping[str, Any], request: Request) -> bool:
    return (
        _action_matches(stmt, request.action)
        and _resource_matches(stmt, request.resource)
        and _conditions_hold(stmt, request.context)
    )


# ---------------------------------------------------------------- evaluation

Level = Sequence[tuple[str, Mapping[str, Any]]]


def evaluate(levels: Sequence[Level], request: Request) -> Decision:
    """levels: one list of (policy name, policy document) per node on the
    path from the root to the account, root first."""
    for depth, level in enumerate(levels):
        for name, doc in level:
            for stmt in _as_list(doc.get("Statement")):
                if stmt.get("Effect") == "Deny" and statement_applies(stmt, request):
                    return Decision(False, "explicit-deny", name, stmt.get("Sid"), depth)

    for depth, level in enumerate(levels):
        allowed_here = any(
            stmt.get("Effect") == "Allow" and statement_applies(stmt, request)
            for _, doc in level
            for stmt in _as_list(doc.get("Statement"))
        )
        if not allowed_here:
            return Decision(False, "implicit-deny", None, None, depth)

    return Decision(True, "allow")
