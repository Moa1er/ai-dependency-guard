from app.schemas import (
    CheckResponse,
    DecisionType,
    Policy,
    PolicyEvaluationResponse,
    TriggeredRule,
)


def evaluate_policy(check_result: CheckResponse, policy: Policy) -> PolicyEvaluationResponse:
    # return unknown if the package does not exist
    if not check_result.package.exists:
        return PolicyEvaluationResponse(
            decision=DecisionType.unknown,
            triggered_rules=[
                TriggeredRule(
                    code="PACKAGE_NOT_FOUND",
                    message=f"package '{check_result.package.name}' does not exist in registry",
                )
            ],
        )

    triggered = []

    # 1. check known vulnerabilities
    if policy.block_known_vulnerabilities and check_result.vulnerabilities:
        triggered.append(
            TriggeredRule(
                code="KNOWN_VULNERABILITIES",
                message=f"blocked due to {len(check_result.vulnerabilities)} known vulnerabilities",
            )
        )

    # 2. check unapproved license
    if policy.block_unapproved_licenses:
        # check if checker flagged the license as unapproved
        has_license_risk = any(r.code == "UNAPPROVED_LICENSE" for r in check_result.reasons)
        if has_license_risk:
            triggered.append(
                TriggeredRule(
                    code="UNAPPROVED_LICENSE",
                    message="blocked due to unapproved or copyleft license",
                )
            )

    # 3. check minimum package age
    has_age_risk = any(r.code == "RECENTLY_PUBLISHED" for r in check_result.reasons)
    if has_age_risk:
        triggered.append(TriggeredRule(code="MINIMUM_AGE_NOT_MET", message="package is too new"))

    # 4. check maximum risk score
    if check_result.risk_score > policy.maximum_risk_score:
        msg = (
            f"risk score {check_result.risk_score} "
            f"exceeds the maximum allowed score of {policy.maximum_risk_score}"
        )
        triggered.append(TriggeredRule(code="MAXIMUM_RISK_SCORE_EXCEEDED", message=msg))

    # determine the final decision
    if triggered:
        decision = DecisionType.block
    else:
        # check if there are warnings in reasons (e.g. deprecated, yanked, typosquatting)
        has_warnings = any(
            r.code
            in {
                "DEPRECATED",
                "YANKED",
                "POSSIBLE_TYPOSQUAT",
                "INSTALL_SCRIPTS",
                "REPO_MISMATCH",
            }
            for r in check_result.reasons
        )
        if has_warnings:
            decision = DecisionType.warn
        else:
            decision = DecisionType.allow

    return PolicyEvaluationResponse(decision=decision, triggered_rules=triggered)
