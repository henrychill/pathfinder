"""Thin boto3 helpers shared by export and probe. Credentials come from the standard
chain (environment variables exported from `aws login`, or a profile)."""

from __future__ import annotations

import boto3
from botocore.config import Config

RETRY = Config(retries={"max_attempts": 8, "mode": "standard"})
ORG_ROLE = "OrganizationAccountAccessRole"


def session_from_creds(creds: dict, region: str) -> boto3.Session:
    return boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                         aws_secret_access_key=creds["SecretAccessKey"],
                         aws_session_token=creds["SessionToken"],
                         region_name=region)


def assume(session: boto3.Session, role_arn: str, session_name: str = "pathfinder",
           external_id: str | None = None) -> dict:
    kwargs = {"RoleArn": role_arn, "RoleSessionName": session_name}
    if external_id is not None:
        kwargs["ExternalId"] = external_id
    return session.client("sts", config=RETRY).assume_role(**kwargs)["Credentials"]


def org_admin_session(mgmt: boto3.Session, account: str, region: str) -> boto3.Session:
    creds = assume(mgmt, f"arn:aws:iam::{account}:role/{ORG_ROLE}", "pathfinder-admin")
    return session_from_creds(creds, region)
