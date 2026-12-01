"""Normalized IAM environment: roles, buckets, account->tenant and account->org maps."""

from __future__ import annotations

from dataclasses import dataclass, field

from .policy import as_list, statements


@dataclass
class Role:
    arn: str
    name: str
    account: str
    trust: dict
    policies: list = field(default_factory=list)  # identity policy documents
    tags: dict = field(default_factory=dict)

    @property
    def is_entry(self) -> bool:
        return self.tags.get("pathfinder:entry", "").lower() == "true"


@dataclass
class Bucket:
    name: str
    account: str

    @property
    def arn(self) -> str:
        return f"arn:aws:s3:::{self.name}"


@dataclass
class Environment:
    roles: dict[str, Role]
    buckets: dict[str, Bucket]
    tenants: dict[str, str]            # maps account ID to tenant label
    orgs: dict[str, str] = field(default_factory=dict)  # maps account ID to org ID

    def tenant(self, account: str) -> str:
        return self.tenants.get(account, account)

    def org_of(self, account: str) -> str | None:
        return self.orgs.get(account)

    def entry_roles(self) -> list[Role]:
        return sorted((r for r in self.roles.values() if r.is_entry), key=lambda r: r.arn)

    def external_ids_known_to(self, account: str) -> set[str]:
        """Attacker-knowledge assumption: a tenant knows every sts:ExternalId value that
        appears in trust policies inside its own account, which is how shared or reused IDs leak."""
        out = set()
        for role in self.roles.values():
            if role.account != account:
                continue
            for st in statements(role.trust):
                for op, kv in (st.get("Condition") or {}).items():
                    for key, vals in kv.items():
                        if key.lower() == "sts:externalid" and "Like" not in op and "Not" not in op:
                            out.update(str(v) for v in as_list(vals))
        return out
