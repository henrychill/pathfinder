"""Export IAM state from each tenant account (read-only calls only)."""

from __future__ import annotations

import json
from pathlib import Path

import boto3

from .aws import RETRY, org_admin_session

_LIST_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")


def export(lab_config: str | Path, out_dir: str | Path) -> Path:
    cfg = json.loads(Path(lab_config).read_text())
    region = cfg.get("region", "us-east-2")
    prefix = cfg.get("role_prefix", "pf-")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    mgmt = boto3.Session(region_name=region)

    org_id = cfg.get("org_id") or mgmt.client("organizations").describe_organization()[
        "Organization"]["Id"]

    for account, label in cfg["tenants"].items():
        s = org_admin_session(mgmt, account, region)
        iam = s.client("iam", config=RETRY)
        merged = {k: [] for k in _LIST_KEYS}
        for page in iam.get_paginator("get_account_authorization_details").paginate():
            for k in _LIST_KEYS:
                merged[k].extend(page.get(k, []))
        # Make sure lab roles have their tags, since aws:PrincipalTag depends on them.
        for rd in merged["RoleDetailList"]:
            if rd["RoleName"].startswith(prefix) and "Tags" not in rd:
                rd["Tags"] = iam.list_role_tags(RoleName=rd["RoleName"])["Tags"]
        buckets = sorted(b["Name"] for b in s.client("s3", config=RETRY).list_buckets()["Buckets"]
                         if b["Name"].startswith(prefix))
        acct_dir = out_dir / account
        acct_dir.mkdir(exist_ok=True)
        (acct_dir / "authorization-details.json").write_text(
            json.dumps(merged, indent=1, default=str))
        (acct_dir / "buckets.json").write_text(json.dumps(buckets, indent=1))
        print(f"exported tenant {label} ({account}): "
              f"{sum(r['RoleName'].startswith(prefix) for r in merged['RoleDetailList'])} lab roles, "
              f"{len(buckets)} buckets")

    (out_dir / "lab.json").write_text(json.dumps(
        {"org_id": org_id, "tenants": cfg["tenants"], "role_prefix": prefix}, indent=1))
    return out_dir
