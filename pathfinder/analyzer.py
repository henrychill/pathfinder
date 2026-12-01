"""Cross-tenant path detection over an IAM role graph.

A breadth-first search runs from each entry role, and each edge is only checked when
the search reaches it. There are four detector modes, and each one adds a layer of IAM
checks on top of the one before it:

  permission     only asks whether the caller's identity policy allows
                 sts:AssumeRole on the target, and ignores trust policies
  structural     also requires the target's trust Principal to cover the caller, but
                 still ignores Conditions and Deny statements ("raw reachability")
  pathfinder     also evaluates trust and identity Conditions from the current
                 caller's point of view, honors explicit Deny, and tries every
                 sts:ExternalId the attacker knows (the exploitability filter)
  origin-tags    same as pathfinder, except aws:PrincipalTag is read from the original
                 entry role instead of the current caller. This is how the milestone
                 prototype worked, and it is kept to measure what that mistake costs.

A reached role can access a bucket when its identity policy allows s3:ListBucket on a
bucket in the same account. Bucket policies are out of scope.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field

from .conditions import and3, evaluate_condition_block, not3, or3
from .model import Environment, Role
from .policy import action_matches, as_list, identity_decision, statements

MODES = ("permission", "structural", "pathfinder", "origin-tags")
RESOURCE_ACTION = "s3:ListBucket"


@dataclass
class Edge:
    external_id: str | None
    verified: bool  # False when an unmodeled condition was treated as satisfiable


@dataclass
class Finding:
    entry: str
    bucket: str
    entry_tenant: str
    bucket_tenant: str
    path: list[str] = field(default_factory=list)
    verified: bool = True
    external_ids: list[str] = field(default_factory=list)


def principal_context(caller: Role, env: Environment, external_id: str | None = None,
                      tag_source: Role | None = None) -> dict:
    """Request context for an sts:AssumeRole call made by a session of `caller`."""
    ctx = {
        "aws:principalarn": caller.arn,
        "aws:principalaccount": caller.account,
        "aws:principaltype": "AssumedRole",
    }
    org = env.org_of(caller.account)
    if org:
        ctx["aws:principalorgid"] = org
    for k, v in (tag_source or caller).tags.items():
        ctx[f"aws:principaltag/{k.lower()}"] = v
    if external_id is not None:
        ctx["sts:externalid"] = external_id
    return ctx


def _principal_match(stmt: dict, caller: Role) -> tuple[bool | None, bool]:
    """Does the statement's Principal cover the caller? Returns (match, explicit_arn)."""
    if "NotPrincipal" in stmt:
        return None, False
    # A wildcard principal works like a named ARN rather than an account root: it lets a
    # caller in the same account assume the role without any identity-policy permission.
    # The lab probe confirmed this with the pf-b-acct-e to pf-b-org-x hop.
    p = stmt.get("Principal")
    if p == "*":
        return True, True
    if not isinstance(p, dict):
        return False, False
    for a in as_list(p.get("AWS")):
        a = str(a)
        if a == "*":
            return True, True
        if re.fullmatch(r"\d{12}", a):
            a = f"arn:aws:iam::{a}:root"
        if a == f"arn:aws:iam::{caller.account}:root":
            return True, False
        if a == caller.arn:
            return True, True
        if a.startswith(f"arn:aws:sts::{caller.account}:assumed-role/{caller.name}/"):
            return True, True
    return False, False


def evaluate_trust(trust: dict, caller: Role, ctx: dict, use_conditions: bool = True,
                   use_deny: bool = True) -> tuple[bool | None, bool]:
    """Evaluate a role trust policy for an sts:AssumeRole call by `caller`.
    Returns (allowed, explicit) where explicit means the caller's ARN is named directly."""
    allows, denies, explicit = [], [], False
    for st in statements(trust):
        if not action_matches(st, "sts:AssumeRole"):
            continue
        pm, exp = _principal_match(st, caller)
        cond = evaluate_condition_block(st.get("Condition"), ctx) if use_conditions else True
        val = and3([pm, cond])
        if st.get("Effect") == "Allow":
            allows.append(val)
            explicit = explicit or (exp and val is not False)
        elif st.get("Effect") == "Deny" and use_deny:
            denies.append(val)
    allowed = or3(allows) if allows else False
    denied = or3(denies) if denies else False
    return and3([allowed, not3(denied)]), explicit


def can_assume(env: Environment, cur: Role, tgt: Role, mode: str, known_ext: set[str],
               origin: Role) -> Edge | None:
    if cur.arn == tgt.arn:
        return None
    if mode == "permission":
        ok = identity_decision(cur.policies, "sts:AssumeRole", tgt.arn) == "allow"
        return Edge(None, True) if ok else None

    use_cond = mode in ("pathfinder", "origin-tags")
    candidates = [None] + sorted(known_ext) if use_cond else [None]
    best = None
    for ext in candidates:
        tag_src = origin if mode == "origin-tags" else cur
        ctx = principal_context(cur, env, ext, tag_source=tag_src)
        ident = identity_decision(cur.policies, "sts:AssumeRole", tgt.arn,
                                  ctx=ctx if use_cond else None, use_deny=use_cond)
        if ident == "deny":
            continue
        trust, explicit = evaluate_trust(tgt.trust, cur, ctx, use_conditions=use_cond,
                                         use_deny=use_cond)
        if trust is False:
            continue
        # Cross-account calls need both sides. Within one account, a trust policy that
        # names the caller's ARN or uses a wildcard principal is enough on its own.
        if ident != "allow" and not (cur.account == tgt.account and explicit):
            continue
        if trust is True:
            return Edge(ext, True)
        best = best or Edge(ext, False)
    return best


def reachable_roles(env: Environment, entry: Role, mode: str,
                    known_ext: set[str] | None = None) -> dict[str, tuple[str | None, Edge | None]]:
    """BFS from `entry`. Returns {role_arn: (parent_arn, edge)} for every reached role."""
    if known_ext is None:
        known_ext = env.external_ids_known_to(entry.account)
    parent: dict[str, tuple[str | None, Edge | None]] = {entry.arn: (None, None)}
    queue = deque([entry.arn])
    targets = sorted(env.roles.values(), key=lambda r: r.arn)
    while queue:
        cur = env.roles[queue.popleft()]
        for tgt in targets:
            if tgt.arn in parent:
                continue
            edge = can_assume(env, cur, tgt, mode, known_ext, origin=entry)
            if edge is not None:
                parent[tgt.arn] = (cur.arn, edge)
                queue.append(tgt.arn)
    return parent


def _path_to(parent, arn):
    path, verified, exts = [], True, []
    while arn is not None:
        path.append(arn)
        prev, edge = parent[arn]
        if edge is not None:
            verified = verified and edge.verified
            if edge.external_id:
                exts.append(edge.external_id)
        arn = prev
    return list(reversed(path)), verified, list(reversed(exts))


def find_cross_tenant_paths(env: Environment, mode: str) -> list[Finding]:
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}; expected one of {MODES}")
    findings = []
    for entry in env.entry_roles():
        entry_tenant = env.tenant(entry.account)
        parent = reachable_roles(env, entry, mode)
        best: dict[str, Finding] = {}
        for role_arn in parent:
            role = env.roles[role_arn]
            for bucket in env.buckets.values():
                b_tenant = env.tenant(bucket.account)
                if b_tenant == entry_tenant or bucket.account != role.account:
                    continue
                if identity_decision(role.policies, RESOURCE_ACTION, bucket.arn) != "allow":
                    continue
                path, verified, exts = _path_to(parent, role_arn)
                f = Finding(entry.arn, bucket.name, entry_tenant, b_tenant,
                            path + [bucket.arn], verified, exts)
                old = best.get(bucket.name)
                if old is None or (f.verified and not old.verified):
                    best[bucket.name] = f
        findings.extend(best.values())
    return findings
