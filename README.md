# Pathfinder

(Personal project in association with CAP 5150 final project, University of Central Florida.)

Graph-based detection of **cross-tenant privilege-escalation paths** in multi-account AWS IAM,
with an **exploitability filter** that separates paths that are merely *reachable* on paper from
paths AWS will actually allow.


## How it works

1. **Ingest:** `iam:GetAccountAuthorizationDetails` exports from every tenant account become a role graph.
2. **Detect:** a breadth-first search runs from each tenant's entry role. Each `sts:AssumeRole` edge is evaluated under one of four detector modes (an ablation):

   | Mode | What it checks |
   |---|---|
   | `permission` | The caller's identity policy allows `sts:AssumeRole` on the target |
   | `structural` | + the target trust policy's `Principal` covers the caller (conditions ignored) |
   | `pathfinder` | + trust and identity `Condition`s and explicit `Deny`, evaluated for the **current caller**, with `sts:ExternalId` drawn from attacker knowledge |
   | `origin-tags` | `pathfinder`, but tags are read from the original identity (the milestone prototype's behavior) |

   Modeled condition keys: `aws:PrincipalTag/*`, `aws:PrincipalAccount`, `aws:PrincipalArn`, `aws:PrincipalOrgID`, `aws:PrincipalType`, `sts:ExternalId`. Any other key evaluates to **UNKNOWN**. An UNKNOWN condition is treated as satisfiable, and the resulting path is reported as *unverified*.

3. **Ground truth:** a probe performs real `sts:AssumeRole` calls (breadth-first, across all lab roles) and `s3:ListObjectsV2` calls, so **AWS itself labels** which paths are exploitable.
4. **Evaluate:** precision, recall and F1 for each mode, plus a scenario-by-scenario table.

## Lab

`lab/scenarios.json.tftpl` is the single source of truth: 25 roles and 20 buckets across 3 tenant accounts.
- Each condition key has an exploitable scenario (`-e`) and a blocked twin (`-x`).
- Tenant C is an isolated control.
- No trust policy can be assumed from outside the organization.

Terraform deploys the lab, and the same file drives the offline simulation.

## Usage

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest                       # unit tests
.venv/bin/python -m pathfinder simulate          # offline, no AWS needed

# Real lab (needs an AWS Organization with 3 member accounts and `aws login --profile pathfinder`)
cp lab/terraform.tfvars.example lab/terraform.tfvars   # fill in account IDs
lab/run.sh            # deploy -> export -> probe -> evaluate  (writes output/results.md)
lab/run.sh destroy    # tear down
```

Other commands: `python -m pathfinder {export,probe,analyze,evaluate,run,scale} --help`.

Figures for the report: `python -m pathfinder scale` (synthetic scaling sweep, about 2 minutes), then `python scripts/make_figures.py`, which writes the figures to `output/figures/`.

Results from the deployed lab are in [`output/results.md`](output/results.md). In the committed outputs, the real account IDs are replaced with `111111111111` (A), `222222222222` (B) and `333333333333` (C), the same IDs the offline simulation uses. The run from before the wildcard-principal fix is kept in `output/results_v1_prefix.md`.
