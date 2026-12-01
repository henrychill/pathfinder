"""Build an Environment from real AWS exports (see pathfinder.export).

Export directory layout:
    lab.json                              {"org_id", "tenants": {account: label}, "role_prefix"}
    <account>/authorization-details.json  output of iam:GetAccountAuthorizationDetails
    <account>/buckets.json                ["bucket-name", ...]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .model import Bucket, Environment, Role
from .policy import load_doc


def _default_version(policy: dict):
    for v in policy.get("PolicyVersionList", []):
        if v.get("IsDefaultVersion"):
            return load_doc(v["Document"])
    return None


def parse_authorization_details(data: dict, account: str, role_prefix: str = "") -> list[Role]:
    managed = {p["Arn"]: _default_version(p) for p in data.get("Policies", [])}
    roles = []
    for rd in data.get("RoleDetailList", []):
        path = rd.get("Path", "/")
        if path.startswith(("/aws-service-role/", "/aws-reserved/")):
            continue
        if role_prefix and not rd["RoleName"].startswith(role_prefix):
            continue
        policies = [load_doc(p["PolicyDocument"]) for p in rd.get("RolePolicyList", [])]
        for ap in rd.get("AttachedManagedPolicies", []):
            doc = managed.get(ap["PolicyArn"])
            if doc is None:
                print(f"warning: managed policy {ap['PolicyArn']} not in export; skipped",
                      file=sys.stderr)
            else:
                policies.append(doc)
        tags = {t["Key"]: t["Value"] for t in rd.get("Tags", [])}
        roles.append(Role(arn=rd["Arn"], name=rd["RoleName"], account=account,
                          trust=load_doc(rd["AssumeRolePolicyDocument"]),
                          policies=policies, tags=tags))
    return roles


def load_export_dir(export_dir: str | Path) -> Environment:
    export_dir = Path(export_dir)
    meta = json.loads((export_dir / "lab.json").read_text())
    tenants = meta["tenants"]
    prefix = meta.get("role_prefix", "")
    roles, buckets = {}, {}
    for account in tenants:
        acct_dir = export_dir / account
        data = json.loads((acct_dir / "authorization-details.json").read_text())
        for r in parse_authorization_details(data, account, prefix):
            roles[r.arn] = r
        for name in json.loads((acct_dir / "buckets.json").read_text()):
            buckets[name] = Bucket(name, account)
    orgs = {a: meta["org_id"] for a in tenants} if meta.get("org_id") else {}
    return Environment(roles, buckets, tenants, orgs)
