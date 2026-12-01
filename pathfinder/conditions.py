"""Three-valued evaluation of IAM `Condition` blocks.

Every function returns True, False, or None for unknown. A result is unknown when the
condition uses a key or operator Pathfinder doesn't model. Callers treat unknown as
"might be satisfied", so an unmodeled condition can cause a false alarm but never hides
a real path.

The rules follow IAM's own policy evaluation logic:
  * different operators in a block, and different keys under one operator, must all hold;
  * any one of the values listed for a key is enough (for negated operators, none may match);
  * when a context key is missing, positive operators are false, negated operators are
    true, and anything with the IfExists suffix is true;
  * condition key names are not case-sensitive.
"""

from __future__ import annotations

from .policy import as_list, wildcard_match

# Context keys Pathfinder can populate for a role principal making an sts:AssumeRole call.
MODELED_EXACT = {
    "aws:principalarn",
    "aws:principalaccount",
    "aws:principalorgid",
    "aws:principaltype",
    "sts:externalid",
}
MODELED_PREFIXES = ("aws:principaltag/",)

_NEGATED = {
    "StringNotEquals", "StringNotEqualsIgnoreCase", "StringNotLike",
    "ArnNotEquals", "ArnNotLike",
}
_SUPPORTED = _NEGATED | {
    "StringEquals", "StringEqualsIgnoreCase", "StringLike",
    "ArnEquals", "ArnLike", "Bool", "Null",
}


def is_modeled(key: str) -> bool:
    k = key.lower()
    return k in MODELED_EXACT or k.startswith(MODELED_PREFIXES)


def and3(values) -> bool | None:
    values = list(values)
    if any(v is False for v in values):
        return False
    if any(v is None for v in values):
        return None
    return True


def or3(values) -> bool | None:
    values = list(values)
    if any(v is True for v in values):
        return True
    if any(v is None for v in values):
        return None
    return False


def not3(v: bool | None) -> bool | None:
    return None if v is None else not v


def _parse_operator(op: str):
    set_op = None
    for prefix in ("ForAnyValue:", "ForAllValues:"):
        if op.startswith(prefix):
            set_op, op = prefix[:-1], op[len(prefix):]
    if_exists = op.endswith("IfExists")
    if if_exists:
        op = op[: -len("IfExists")]
    return set_op, op, if_exists


def _match(base: str, policy_value, ctx_value) -> bool:
    pv, cv = str(policy_value), str(ctx_value)
    if base in ("StringEquals", "StringNotEquals"):
        return pv == cv
    if base in ("StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"):
        return pv.lower() == cv.lower()
    if base in ("StringLike", "StringNotLike"):
        return wildcard_match(pv, cv)
    if base in ("ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike"):
        # IAM treats ArnEquals and ArnLike identically (both accept wildcards).
        return wildcard_match(pv, cv)
    if base == "Bool":
        return pv.lower() == cv.lower()
    raise ValueError(base)


def evaluate_operator(op: str, key_values: dict, ctx: dict) -> bool | None:
    set_op, base, if_exists = _parse_operator(op)
    if base not in _SUPPORTED:
        return None
    negated = base in _NEGATED
    results = []
    for key, values in key_values.items():
        if not is_modeled(key):
            results.append(None)
            continue
        values = as_list(values)
        ctx_value = ctx.get(key.lower())

        if base == "Null":
            want_absent = str(values[0]).lower() == "true"
            results.append((ctx_value is None) == want_absent)
            continue

        if ctx_value is None:
            if set_op == "ForAllValues":
                results.append(True)
            elif set_op == "ForAnyValue":
                results.append(False)
            else:
                results.append(True if (if_exists or negated) else False)
            continue

        def one(cv):
            hit = any(_match(base, pv, cv) for pv in values)
            return not hit if negated else hit

        ctx_values = as_list(ctx_value)
        if set_op == "ForAllValues":
            results.append(all(one(cv) for cv in ctx_values))
        elif set_op == "ForAnyValue":
            results.append(any(one(cv) for cv in ctx_values))
        else:
            results.append(one(ctx_values[0]))
    return and3(results)


def evaluate_condition_block(condition: dict | None, ctx: dict) -> bool | None:
    if not condition:
        return True
    return and3(evaluate_operator(op, kv, ctx) for op, kv in condition.items())


def unmodeled_keys(condition: dict | None) -> set[str]:
    """Keys (or operators) in a condition block that Pathfinder cannot evaluate."""
    out = set()
    for op, kv in (condition or {}).items():
        _, base, _ = _parse_operator(op)
        for key in kv:
            if base not in _SUPPORTED:
                out.add(f"{op}:{key}")
            elif not is_modeled(key):
                out.add(key)
    return out
