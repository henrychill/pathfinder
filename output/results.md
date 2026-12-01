# Pathfinder results (AWS lab, probe ground truth)

25 roles, 20 buckets, 10 ground-truth cross-tenant pairs.

| Mode | Flagged | TP | FP | FN | Precision | Recall | F1 | Unverified | ms |
|---|---|---|---|---|---|---|---|---|---|
| permission | 19 | 10 | 9 | 0 | 0.53 | 1.00 | 0.69 | 0 | 3.52 |
| structural | 17 | 10 | 7 | 0 | 0.59 | 1.00 | 0.74 | 0 | 3.36 |
| pathfinder | 11 | 10 | 1 | 0 | 0.91 | 1.00 | 0.95 | 1 | 8.68 |
| origin-tags | 9 | 8 | 1 | 2 | 0.89 | 0.80 | 0.84 | 1 | 9.43 |

| Scenario | Condition key | Designed | Ground truth | permission | structural | pathfinder | origin-tags |
|---|---|---|---|---|---|---|---|
| deny-e | Explicit Deny | exploitable | exploitable | ✓ | ✓ | ✓ | ✓ |
| deny-x | Explicit Deny | blocked | blocked | ✓ | ✓ | · | · |
| chain-e | Multi-hop (caller tag) | exploitable | exploitable | ✓ | ✓ | ✓ | · |
| chain-x | Multi-hop (caller tag) | blocked | blocked | ✓ | ✓ | · | · |
| principal-e | Principal | exploitable | exploitable | ✓ | ✓ | ✓ | ✓ |
| principal-x | Principal | blocked | blocked | ✓ | · | · | · |
| mfa-x | aws:MultiFactorAuthPresent (unmodeled) | blocked | blocked | ✓ | ✓ | ✓? | ✓ |
| acct-e | aws:PrincipalAccount | exploitable | exploitable | ✓ | ✓ | ✓ | ✓ |
| acct-x | aws:PrincipalAccount | blocked | blocked | ✓ | ✓ | · | · |
| arn-e | aws:PrincipalArn | exploitable | exploitable | ✓ | ✓ | ✓ | ✓ |
| arn-x | aws:PrincipalArn | blocked | blocked | ✓ | ✓ | · | · |
| org-e | aws:PrincipalOrgID | exploitable | exploitable | ✓ | ✓ | ✓ | ✓ |
| org-x | aws:PrincipalOrgID | blocked | exploitable | ✓ | ✓ | ✓ | · |
| tag-e | aws:PrincipalTag | exploitable | exploitable | ✓ | ✓ | ✓ | ✓ |
| tag-x | aws:PrincipalTag | blocked | blocked | ✓ | ✓ | · | · |
| c-data | control | own-tenant | blocked | ✓ | · | · | · |
| nocond-e | none | exploitable | exploitable | ✓ | ✓ | ✓ | ✓ |
| extid-e | sts:ExternalId | exploitable | exploitable | ✓ | ✓ | ✓ | ✓ |
| extid-x | sts:ExternalId | blocked | blocked | ✓ | ✓ | · | · |

Design labels that AWS disagreed with: org-x
