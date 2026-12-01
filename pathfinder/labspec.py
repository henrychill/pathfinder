"""Render the lab scenario catalogue (lab/scenarios.json.tftpl) and build the identical
Environment offline. Terraform renders the same template, so the simulated environment
and the deployed one share their policy documents exactly."""

from __future__ import annotations

import json
from pathlib import Path
from string import Template

from .model import Bucket, Environment, Role

DEFAULT_TEMPLATE = Path(__file__).resolve().parent.parent / "lab" / "scenarios.json.tftpl"


def render(accounts: dict[str, str], org_id: str, template: Path = DEFAULT_TEMPLATE) -> dict:
    """accounts maps each tenant label ('A', 'B', 'C') to its 12-digit account ID."""
    text = Template(Path(template).read_text()).substitute(**accounts, ORG=org_id)
    return json.loads(text)


def bucket_name(account: str, scenario: str) -> str:
    return f"pf-{account}-{scenario}"


def identity_policy(role_spec: dict, account: str) -> dict | None:
    """This has to match lab/modules/lab_role/main.tf exactly."""
    stmts = []
    if role_spec["assume"]:
        stmts.append({"Sid": "Assume", "Effect": "Allow", "Action": ["sts:AssumeRole"],
                      "Resource": role_spec["assume"]})
    if role_spec["scenario"]:
        stmts.append({"Sid": "Bucket", "Effect": "Allow", "Action": ["s3:ListBucket"],
                      "Resource": [f"arn:aws:s3:::{bucket_name(account, role_spec['scenario'])}"]})
    return {"Version": "2012-10-17", "Statement": stmts} if stmts else None


def build_environment(accounts: dict[str, str], org_id: str,
                      template: Path = DEFAULT_TEMPLATE) -> Environment:
    spec = render(accounts, org_id, template)
    roles, buckets = {}, {}
    for r in spec["roles"]:
        acct = accounts[r["tenant"]]
        arn = f"arn:aws:iam::{acct}:role/{r['name']}"
        # This has to match the tag merge in lab/main.tf.
        tags = {**r["tags"], "pathfinder:lab": "true",
                "pathfinder:entry": str(r["entry"]).lower(), "pathfinder:scenario": r["scenario"]}
        pol = identity_policy(r, acct)
        roles[arn] = Role(arn=arn, name=r["name"], account=acct, trust=r["trust"],
                          policies=[pol] if pol else [], tags=tags)
        if r["scenario"]:
            name = bucket_name(acct, r["scenario"])
            buckets[name] = Bucket(name, acct)
    tenants = {acct: label for label, acct in accounts.items()}
    orgs = {acct: org_id for acct in accounts.values()}
    return Environment(roles, buckets, tenants, orgs)


def scenario_info(template: Path = DEFAULT_TEMPLATE) -> dict[str, dict]:
    """Map each scenario name to its tenant, condition key and expected label, read from the catalogue."""
    spec = render({"A": "111111111111", "B": "222222222222", "C": "333333333333"}, "o-x", template)
    out = {}
    for r in spec["roles"]:
        s = r["scenario"]
        if not s:
            continue
        expected = "exploitable" if s.endswith("-e") else "blocked" if s.endswith("-x") else "own-tenant"
        out[s] = {"tenant": r["tenant"], "condition_key": r["condition_key"], "expected": expected}
    return out
