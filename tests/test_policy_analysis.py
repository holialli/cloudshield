import pytest

from scanners.policy_analysis import analyse_policy_document, highest_severity


def grade(**statement):
    return highest_severity(analyse_policy_document({"Statement": [{"Effect": "Allow", **statement}]}))


@pytest.mark.parametrize(
    "statement, expected",
    [
        ({"Action": "*", "Resource": "*"}, "High"),
        ({"Action": "*", "Resource": "*", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}, "Medium"),
        ({"Action": "s3:*", "Resource": "arn:aws:s3:::logs/*"}, "Medium"),
        ({"Action": "s3:GetObject", "Resource": "*"}, "Medium"),
        ({"NotAction": "iam:*", "Resource": "arn:aws:s3:::logs"}, "Medium"),
        ({"Action": "s3:GetObject", "Resource": "arn:aws:s3:::logs/*"}, "Informational"),
    ],
)
def test_allow_statements_are_graded(statement, expected):
    assert grade(**statement) == expected


def test_deny_is_never_a_finding():
    document = {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}
    assert analyse_policy_document(document) == []
