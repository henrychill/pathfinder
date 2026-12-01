"""Ground truth from AWS itself: let AWS decide which cross-tenant paths are exploitable.

For each entry role, the probe obtains a real session for it, then runs a breadth-first
search using real sts:AssumeRole calls against every lab role (trying no ExternalId
and each ExternalId the attacker is assumed to know). Every session it obtains then
attempts s3:ListObjectsV2 on every lab bucket. The probe uses only the inventory of role
and bucket names, never Pathfinder's policy reasoning, so its labels are independent of
the detectors being evaluated.
"""

from __future__ import annotations

import json
import time
from collections import deque
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from .aws import RETRY, assume, org_admin_session, session_from_creds
from .ingest import load_export_dir


def _try_assume(creds: dict, role_arn: str, ext: str | None, region: str):
    try:
        return assume(session_from_creds(creds, region), role_arn, "pathfinder-probe", ext), "OK"
    except ClientError as e:
        return None, e.response["Error"]["Code"]


def _can_list(creds: dict, bucket: str, region: str) -> str:
    try:
        session_from_creds(creds, region).client("s3", config=RETRY).list_objects_v2(
            Bucket=bucket, MaxKeys=1)
        return "OK"
    except ClientError as e:
        return e.response["Error"]["Code"]


def probe(export_dir: str | Path, out_path: str | Path, region: str = "us-east-2") -> dict:
    env = load_export_dir(export_dir)
    mgmt = boto3.Session(region_name=region)
    roles = sorted(env.roles)
    result = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "entries": {}}

    for entry in env.entry_roles():
        known = sorted(env.external_ids_known_to(entry.account))
        admin = org_admin_session(mgmt, entry.account, region)
        sessions = {entry.arn: assume(admin, entry.arn, "pathfinder-probe")}
        parent = {entry.arn: None}
        attempts = []
        queue = deque([entry.arn])
        while queue:
            cur = queue.popleft()
            for tgt in roles:
                if tgt in sessions:
                    continue
                for ext in [None] + known:
                    creds, code = _try_assume(sessions[cur], tgt, ext, region)
                    attempts.append({"from": cur, "to": tgt, "external_id": ext, "result": code})
                    if creds:
                        sessions[tgt], parent[tgt] = creds, cur
                        queue.append(tgt)
                        break

        access = []
        for role_arn, creds in sessions.items():
            for bucket in sorted(env.buckets):
                code = _can_list(creds, bucket, region)
                if code == "OK":
                    access.append({"role": role_arn, "bucket": bucket})

        def path(arn):
            out = []
            while arn:
                out.append(arn)
                arn = parent[arn]
            return list(reversed(out))

        entry_tenant = env.tenant(entry.account)
        cross = {}
        for a in access:
            b = env.buckets[a["bucket"]]
            if env.tenant(b.account) != entry_tenant and a["bucket"] not in cross:
                cross[a["bucket"]] = path(a["role"]) + [b.arn]
        result["entries"][entry.arn] = {
            "tenant": entry_tenant,
            "reached_roles": sorted(sessions),
            "cross_tenant_buckets": cross,
            "attempts": attempts,
            "bucket_access": access,
        }
        print(f"probe {entry.arn}: {len(sessions) - 1} roles assumed, "
              f"{len(cross)} cross-tenant buckets readable, {len(attempts)} AssumeRole attempts")

    Path(out_path).write_text(json.dumps(result, indent=1))
    return result


def ground_truth_pairs(probe_result: dict) -> set[tuple[str, str]]:
    return {(entry, bucket)
            for entry, r in probe_result["entries"].items()
            for bucket in r["cross_tenant_buckets"]}
