"""IAM policy-document helpers: parsing, wildcard matching, statement applicability,
and identity-policy decisions."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from urllib.parse import unquote


def as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def load_doc(doc) -> dict:
    """Accept a policy document as a dict, a JSON string, or a URL-encoded JSON string
    (the raw IAM API encoding)."""
    if doc is None:
        return {}
    if isinstance(doc, str):
        s = doc.strip()
        if not s.startswith("{"):
            s = unquote(s)
        return json.loads(s)
    return doc


def statements(doc) -> list[dict]:
    return as_list(load_doc(doc).get("Statement"))


@lru_cache(maxsize=8192)
def _wild_re(pattern: str, ignore_case: bool) -> re.Pattern:
    parts = []
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    return re.compile("^" + "".join(parts) + "$", re.IGNORECASE if ignore_case else 0)


def wildcard_match(pattern: str, value: str, ignore_case: bool = False) -> bool:
    """IAM-style glob: '*' matches any run of characters, '?' matches one character."""
    return bool(_wild_re(str(pattern), ignore_case).match(str(value)))


def _matches_any(patterns, value, ignore_case) -> bool:
    return any(wildcard_match(p, value, ignore_case) for p in as_list(patterns))


def action_matches(stmt: dict, action: str) -> bool:
    """Actions are case-insensitive. Supports Action and NotAction."""
    if "Action" in stmt:
        return _matches_any(stmt["Action"], action, ignore_case=True)
    if "NotAction" in stmt:
        return not _matches_any(stmt["NotAction"], action, ignore_case=True)
    return False


def resource_matches(stmt: dict, resource: str) -> bool:
    """Supports Resource and NotResource."""
    if "Resource" in stmt:
        return _matches_any(stmt["Resource"], resource, ignore_case=False)
    if "NotResource" in stmt:
        return not _matches_any(stmt["NotResource"], resource, ignore_case=False)
    return False


def identity_decision(policies, action: str, resource: str, ctx: dict | None = None,
                      use_deny: bool = True) -> str:
    """Evaluate identity-based policies for (action, resource).

    Returns "deny" (explicit deny), "allow", or "none" (implicit deny).
    ctx=None ignores statement conditions entirely (structural modes). With a ctx, an
    Allow whose condition is UNKNOWN still counts as allow, erring toward reporting the path,
    while a Deny only applies when its condition is definitely true.
    """
    from .conditions import evaluate_condition_block

    allowed = False
    for doc in policies:
        for st in statements(doc):
            if not (action_matches(st, action) and resource_matches(st, resource)):
                continue
            cond = True if ctx is None else evaluate_condition_block(st.get("Condition"), ctx)
            if st.get("Effect") == "Deny":
                if use_deny and cond is True:
                    return "deny"
            elif st.get("Effect") == "Allow" and cond is not False:
                allowed = True
    return "allow" if allowed else "none"
