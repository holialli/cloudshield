from datetime import date
from unittest.mock import MagicMock

import pytest

from core.models import CheckResult
from core.suppressions import Suppression, SuppressionError, apply_suppressions, load_suppressions
from main import EXIT_OK, EXIT_THRESHOLD_BREACHED, gate
from remediators import registry
from reporters.pdf_reporter import calculate_risk_score


def failed_check(check_id="EC2-IMDSV2-REQUIRED", severity="High", **overrides):
    values = dict(
        service="ec2", resource_id="i-123", resource_type="instance", check_id=check_id,
        check_name="test", status="FAIL", severity=severity, cis_control="5.6",
        message="test", region="us-east-1",
    )
    values.update(overrides)
    return CheckResult(**values)


@pytest.mark.parametrize(
    "allow, apply_changes, expected",
    [
        ([], False, registry.STATUS_SKIPPED),
        ([], True, registry.STATUS_SKIPPED),
        (["EC2-IMDSV2-REQUIRED"], False, registry.STATUS_PLANNED),
        (["EC2-IMDSV2-REQUIRED"], True, registry.STATUS_APPLIED),
    ],
)
def test_nothing_changes_unless_allowed_and_applying(allow, apply_changes, expected):
    session = MagicMock()
    [result] = registry.run(session, [failed_check()], allow=allow, apply_changes=apply_changes)

    assert result.status == expected
    assert session.client.called == (expected == registry.STATUS_APPLIED)


def test_suppressed_checks_are_never_remediated():
    session = MagicMock()
    check = failed_check(suppressed=True)
    assert registry.run(session, [check], allow=["all"], apply_changes=True) == []
    assert not session.client.called


def test_one_failed_fix_does_not_stop_the_rest():
    broken = failed_check("IAM-USER-KEY-AGE", details={})  # no user or key id
    results = registry.run(MagicMock(), [broken, failed_check()], allow=["all"], apply_changes=True)
    assert [r.status for r in results] == [registry.STATUS_FAILED, registry.STATUS_APPLIED]


def test_gate_fails_on_threshold_and_ignores_suppressed():
    assert gate([failed_check()], 90, "high", None)[0] == EXIT_THRESHOLD_BREACHED
    assert gate([failed_check(severity="Low")], 90, "high", None)[0] == EXIT_OK
    assert gate([failed_check(suppressed=True)], 90, "high", None)[0] == EXIT_OK
    assert gate([], 50, "none", 80)[0] == EXIT_THRESHOLD_BREACHED


def test_suppression_applies_until_it_expires():
    rule = Suppression(check_id="EC2-*", reason="accepted", expires=date(2030, 1, 1))

    [live], expired = apply_suppressions([failed_check()], [rule], today=date(2029, 1, 1))
    assert live.suppressed and expired == []

    [stale], expired = apply_suppressions([failed_check()], [rule], today=date(2031, 1, 1))
    assert not stale.suppressed and expired == [rule]


def test_suppression_without_a_reason_is_refused(tmp_path):
    path = tmp_path / "s.json"
    path.write_text('{"suppressions": [{"check_id": "X", "expires": "2030-01-01"}]}')
    with pytest.raises(SuppressionError):
        load_suppressions(str(path))


def test_risk_score_ignores_suppressed_failures():
    assert calculate_risk_score([failed_check().to_dict()]) < 100
    assert calculate_risk_score([failed_check(suppressed=True).to_dict()]) == 100
