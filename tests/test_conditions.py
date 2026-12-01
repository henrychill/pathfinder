from pathfinder.conditions import evaluate_condition_block as ev

CTX = {
    "aws:principalarn": "arn:aws:iam::111111111111:role/pf-a-app-role",
    "aws:principalaccount": "111111111111",
    "aws:principalorgid": "o-abc",
    "aws:principaltag/tenantid": "A",
}


def test_empty_condition_is_true():
    assert ev(None, CTX) is True
    assert ev({}, CTX) is True


def test_string_equals_and_multi_value_or():
    assert ev({"StringEquals": {"aws:PrincipalTag/TenantID": "A"}}, CTX) is True
    assert ev({"StringEquals": {"aws:PrincipalTag/TenantID": "B"}}, CTX) is False
    assert ev({"StringEquals": {"aws:PrincipalAccount": ["999999999999", "111111111111"]}}, CTX) is True


def test_keys_are_case_insensitive():
    assert ev({"StringEquals": {"AWS:PRINCIPALTAG/TENANTID": "A"}}, CTX) is True


def test_multiple_keys_and_operators_are_anded():
    cond = {"StringEquals": {"aws:PrincipalOrgID": "o-abc", "aws:PrincipalTag/TenantID": "B"}}
    assert ev(cond, CTX) is False
    cond = {"StringEquals": {"aws:PrincipalOrgID": "o-abc"},
            "ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/pf-*"}}
    assert ev(cond, CTX) is True


def test_arn_like_wildcards():
    assert ev({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/pf-*-app-role"}}, CTX) is True
    assert ev({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::222222222222:role/*"}}, CTX) is False


def test_missing_key_semantics():
    # with the key missing, a positive operator is false, while a negated one or IfExists is true
    assert ev({"StringEquals": {"sts:ExternalId": "x"}}, CTX) is False
    assert ev({"StringNotEquals": {"sts:ExternalId": "x"}}, CTX) is True
    assert ev({"StringEqualsIfExists": {"sts:ExternalId": "x"}}, CTX) is True
    assert ev({"Null": {"sts:ExternalId": "true"}}, CTX) is True
    assert ev({"Null": {"sts:ExternalId": "false"}}, CTX) is False


def test_negated_operator():
    assert ev({"StringNotEquals": {"aws:PrincipalAccount": "222222222222"}}, CTX) is True
    assert ev({"StringNotEquals": {"aws:PrincipalAccount": "111111111111"}}, CTX) is False


def test_unmodeled_key_is_unknown_but_false_dominates():
    assert ev({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, CTX) is None
    cond = {"Bool": {"aws:MultiFactorAuthPresent": "true"},
            "StringEquals": {"aws:PrincipalTag/TenantID": "B"}}
    assert ev(cond, CTX) is False


def test_unknown_operator_is_unknown():
    assert ev({"DateLessThan": {"aws:CurrentTime": "2020-01-01T00:00:00Z"}}, CTX) is None
