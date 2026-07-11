from datetime import UTC, datetime

from app.schemas import (
    CheckResponse,
    DataFreshness,
    DecisionType,
    PackageRef,
    Policy,
    Reason,
    ReasonSeverity,
)
from app.services.policy import evaluate_policy


def test_evaluate_policy_package_not_found() -> None:
    # check that nonexistent packages evaluate to unknown
    res = CheckResponse(
        decision=DecisionType.unknown,
        risk_score=0,
        package=PackageRef(ecosystem="npm", name="expresss", version="1.0.0", exists=False),
        reasons=[],
        recommended_action="Do not install.",
        data_freshness=DataFreshness(
            registry_checked_at=datetime.now(UTC), vulnerabilities_checked_at=datetime.now(UTC)
        ),
    )
    pol = Policy()
    eval_res = evaluate_policy(res, pol)
    assert eval_res.decision == DecisionType.unknown
    assert eval_res.triggered_rules[0].code == "PACKAGE_NOT_FOUND"


def test_evaluate_policy_allow_clean() -> None:
    # check that clean package evaluates to allow
    res = CheckResponse(
        decision=DecisionType.allow,
        risk_score=10,
        package=PackageRef(ecosystem="npm", name="express", version="4.18.2", exists=True),
        reasons=[],
        recommended_action="",
        data_freshness=DataFreshness(
            registry_checked_at=datetime.now(UTC), vulnerabilities_checked_at=datetime.now(UTC)
        ),
    )
    pol = Policy(maximum_risk_score=60)
    eval_res = evaluate_policy(res, pol)
    assert eval_res.decision == DecisionType.allow
    assert len(eval_res.triggered_rules) == 0


def test_evaluate_policy_block_vulnerable() -> None:
    # check that vulnerable package gets blocked
    res = CheckResponse(
        decision=DecisionType.allow,
        risk_score=60,
        package=PackageRef(ecosystem="npm", name="vulnerable-pkg", version="1.0.0", exists=True),
        reasons=[],
        vulnerabilities=[{"id": "GHSA-1234"}],  # type: ignore
        recommended_action="",
        data_freshness=DataFreshness(
            registry_checked_at=datetime.now(UTC), vulnerabilities_checked_at=datetime.now(UTC)
        ),
    )
    pol = Policy(block_known_vulnerabilities=True)
    eval_res = evaluate_policy(res, pol)
    assert eval_res.decision == DecisionType.block
    assert eval_res.triggered_rules[0].code == "KNOWN_VULNERABILITIES"


def test_evaluate_policy_block_unapproved_license() -> None:
    # check that unapproved license gets blocked
    res = CheckResponse(
        decision=DecisionType.allow,
        risk_score=20,
        package=PackageRef(ecosystem="npm", name="some-pkg", version="1.0.0", exists=True),
        reasons=[
            Reason(
                code="UNAPPROVED_LICENSE",
                severity=ReasonSeverity.medium,
                message="license GPL is not allowed",
            )
        ],
        recommended_action="",
        data_freshness=DataFreshness(
            registry_checked_at=datetime.now(UTC), vulnerabilities_checked_at=datetime.now(UTC)
        ),
    )
    pol = Policy(block_unapproved_licenses=True)
    eval_res = evaluate_policy(res, pol)
    assert eval_res.decision == DecisionType.block
    assert eval_res.triggered_rules[0].code == "UNAPPROVED_LICENSE"


def test_evaluate_policy_block_recent() -> None:
    # check that recent publication gets blocked
    res = CheckResponse(
        decision=DecisionType.allow,
        risk_score=25,
        package=PackageRef(ecosystem="npm", name="new-pkg", version="1.0.0", exists=True),
        reasons=[
            Reason(
                code="RECENTLY_PUBLISHED",
                severity=ReasonSeverity.high,
                message="published 2 days ago",
            )
        ],
        recommended_action="",
        data_freshness=DataFreshness(
            registry_checked_at=datetime.now(UTC), vulnerabilities_checked_at=datetime.now(UTC)
        ),
    )
    pol = Policy(minimum_package_age_days=30)
    eval_res = evaluate_policy(res, pol)
    assert eval_res.decision == DecisionType.block
    assert eval_res.triggered_rules[0].code == "MINIMUM_AGE_NOT_MET"


def test_evaluate_policy_warn_deprecated() -> None:
    # check that deprecated versions trigger a warn decision
    res = CheckResponse(
        decision=DecisionType.allow,
        risk_score=35,
        package=PackageRef(ecosystem="npm", name="old-pkg", version="1.0.0", exists=True),
        reasons=[
            Reason(code="DEPRECATED", severity=ReasonSeverity.high, message="version is deprecated")
        ],
        recommended_action="",
        data_freshness=DataFreshness(
            registry_checked_at=datetime.now(UTC), vulnerabilities_checked_at=datetime.now(UTC)
        ),
    )
    pol = Policy(block_unapproved_licenses=False)
    eval_res = evaluate_policy(res, pol)
    assert eval_res.decision == DecisionType.warn
    assert len(eval_res.triggered_rules) == 0
