"""Synthetic scaling environments: the lab catalogue with the victim tenant (B) replicated
N times. Tenant A stays the single attacker, and tenant C is the control. Each victim
tenant contributes 20 roles and 18 buckets."""

from __future__ import annotations

import time

from .analyzer import MODES, find_cross_tenant_paths
from .labspec import build_environment
from .model import Environment

A, C = "100000000001", "100000000003"


def scaled_environment(n_victims: int) -> Environment:
    merged = Environment({}, {}, {A: "A", C: "C"}, {})
    for i in range(n_victims):
        b = f"2{i:011d}"
        env = build_environment({"A": A, "B": b, "C": C}, "o-scale")
        merged.roles.update(env.roles)
        merged.buckets.update(env.buckets)
        merged.tenants[b] = f"B{i}"
        merged.orgs.update(env.orgs)
    return merged


def run_scaling(sizes=(1, 2, 4, 8, 16, 32), modes=MODES, repeats: int = 3) -> list[dict]:
    rows = []
    for n in sizes:
        env = scaled_environment(n)
        for mode in modes:
            best, flagged = float("inf"), 0
            for _ in range(repeats):
                t0 = time.perf_counter()
                flagged = len(find_cross_tenant_paths(env, mode))
                best = min(best, time.perf_counter() - t0)
            rows.append({"victims": n, "roles": len(env.roles), "buckets": len(env.buckets),
                         "entries": len(env.entry_roles()), "mode": mode,
                         "seconds": best, "flagged": flagged})
            print(f"n={n:3d} roles={len(env.roles):4d} {mode:12s} {best:8.3f}s flagged={flagged}")
    return rows
