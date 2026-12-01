import pytest

from pathfinder.analyzer import MODES, evaluate_trust, find_cross_tenant_paths, principal_context
from pathfinder.evaluate import scenario_of
from pathfinder.labspec import build_environment, scenario_info
from pathfinder.model import Bucket, Environment, Role

ACCTS = {"A": "111111111111", "B": "222222222222", "C": "333333333333"}


@pytest.fixture(scope="module")
def env():
    return build_environment(ACCTS, "o-test")


def flagged(env, mode):
    return {scenario_of(f.bucket): f for f in find_cross_tenant_paths(env, mode)}


def test_ablation_is_monotone(env):
    """Each mode adds IAM semantics, so it can only remove flags relative to the previous."""
    sets = [set(flagged(env, m)) for m in ("permission", "structural", "pathfinder")]
    assert sets[0] >= sets[1] >= sets[2]


def test_pathfinder_matches_design_labels(env):
    info = scenario_info()
    got = flagged(env, "pathfinder")
    for scenario, meta in info.items():
        if meta["tenant"] != "B":
            continue
        if meta["expected"] == "exploitable":
            assert scenario in got and got[scenario].verified, scenario
        elif scenario == "org-x":
            # Designed as blocked; the AWS probe showed it is reachable by pivoting through
            # a Tenant-B-tagged role (tag laundering), and the model now agrees.
            assert scenario in got and got[scenario].verified
        elif scenario == "mfa-x":
            assert scenario in got and not got[scenario].verified  # unmodeled key, so it is kept but marked unverified
        else:
            assert scenario not in got, scenario


def test_control_tenant_never_flagged_with_trust(env):
    for mode in ("structural", "pathfinder", "origin-tags"):
        assert "c-data" not in flagged(env, mode)
    assert "c-data" in flagged(env, "permission")


def test_only_tenant_a_is_an_attacker(env):
    for mode in MODES:
        assert {f.entry_tenant for f in find_cross_tenant_paths(env, mode)} <= {"A"}


def test_external_id_from_attacker_knowledge(env):
    f = flagged(env, "pathfinder")["extid-e"]
    assert f.external_ids == ["pf-shared-ext"]


def test_chain_uses_current_caller_tags(env):
    f = flagged(env, "pathfinder")["chain-e"]
    assert [p.rsplit("/", 1)[-1] for p in f.path[:-1]] == [
        "pf-a-app-role", "pf-b-bridge-role", "pf-b-chain-e"]
    assert "chain-e" not in flagged(env, "origin-tags")


def test_same_account_explicit_principal_needs_no_identity_policy():
    caller = Role("arn:aws:iam::111111111111:role/caller", "caller", "111111111111", {}, [], {})
    target = Role("arn:aws:iam::111111111111:role/target", "target", "111111111111",
                  {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                  "Principal": {"AWS": caller.arn}}]}, [], {})
    env = Environment({caller.arn: caller, target.arn: target}, {}, {"111111111111": "A"})
    ok, explicit = evaluate_trust(target.trust, caller, principal_context(caller, env))
    assert ok is True and explicit is True


def test_cross_account_requires_identity_permission():
    a = "111111111111"
    b = "222222222222"
    entry = Role(f"arn:aws:iam::{a}:role/e", "e", a, {}, [], {"pathfinder:entry": "true"})
    target = Role(f"arn:aws:iam::{b}:role/t", "t", b,
                  {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                  "Principal": {"AWS": entry.arn}}]},
                  [{"Statement": [{"Effect": "Allow", "Action": "s3:ListBucket",
                                   "Resource": "arn:aws:s3:::bkt"}]}], {})
    env = Environment({entry.arn: entry, target.arn: target}, {"bkt": Bucket("bkt", b)},
                      {a: "A", b: "B"})
    assert find_cross_tenant_paths(env, "pathfinder") == []


def test_wildcard_principal_same_account_needs_no_identity_permission(env):
    f = flagged(env, "pathfinder")["org-x"]
    hops = [p.rsplit("/", 1)[-1] for p in f.path[:-1]]
    assert hops[0] == "pf-a-app-role" and hops[-1] == "pf-b-org-x" and len(hops) == 3
