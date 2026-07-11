import logging
from datetime import UTC, datetime

import httpx
from fastapi import HTTPException, status

from app.core.cache import cache
from app.core.config import settings
from app.core.popular_packages import POPULAR_PACKAGES
from app.providers.registry import registry
from app.schemas import (
    CheckResponse,
    DataFreshness,
    DecisionType,
    PackageRef,
    Policy,
    Reason,
    ReasonSeverity,
    SimilarPackage,
    Vulnerability,
)
from app.services.policy import evaluate_policy

logger = logging.getLogger(__name__)


def Levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return Levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


def get_similarity(s1: str, s2: str) -> float:
    # strip special characters to compare names accurately
    s1_norm = s1.lower().replace("-", "").replace("_", "").replace(".", "")
    s2_norm = s2.lower().replace("-", "").replace("_", "").replace(".", "")
    if not s1_norm or not s2_norm:
        return 0.0
    dist = Levenshtein_distance(s1_norm, s2_norm)
    max_len = max(len(s1_norm), len(s2_norm))
    return round(1.0 - dist / max_len, 2)


async def fetch_downloads(client: httpx.AsyncClient, ecosystem: str, name: str) -> int | None:
    cache_key = f"stats:{ecosystem}:{name}:downloads"
    cached = await cache.get(cache_key)
    if cached is not None:
        return cached

    val = None
    if ecosystem.lower() == "npm":
        url = f"https://api.npmjs.org/downloads/point/last-week/{name}"
        try:
            r = await client.get(url, timeout=5.0)
            if r.status_code == 200:
                val = r.json().get("downloads", 0)
        except Exception as exc:
            logger.warning("failed to fetch npm downloads: %s", exc)
    elif ecosystem.lower() == "pypi":
        url = f"https://pypistats.org/api/packages/{name}/recent"
        try:
            r = await client.get(url, timeout=5.0)
            if r.status_code == 200:
                val = r.json().get("data", {}).get("last_week")
        except Exception as exc:
            logger.warning("failed to fetch pypi downloads: %s", exc)

    if val is not None:
        await cache.set(cache_key, val, settings.CACHE_TTL_SECONDS)
    return val


async def fetch_osv_vulnerabilities(
    client: httpx.AsyncClient, ecosystem: str, name: str, version: str
) -> list[Vulnerability] | None:
    cache_key = f"osv:{ecosystem}:{name}:{version}:vulns"
    cached = await cache.get(cache_key)
    if cached is not None:
        return [Vulnerability.model_validate(v) for v in cached]

    # map ecosystem name to osv format
    eco_map = {
        "npm": "npm",
        "pypi": "PyPI",
        "cargo": "crates.io",
        "nuget": "NuGet",
        "maven": "Maven",
        "go": "Go",
    }
    osv_eco = eco_map.get(ecosystem.lower(), ecosystem)

    url = "https://api.osv.dev/v1/query"
    payload = {"version": version, "package": {"name": name, "ecosystem": osv_eco}}

    vulns = []
    try:
        response = await client.post(url, json=payload, timeout=10.0)
        if response.status_code == 200:
            data = response.json()
            raw_vulns = data.get("vulns", [])
            for v in raw_vulns:
                vulns.append(
                    Vulnerability(
                        id=v.get("id"),
                        summary=v.get("summary"),
                        details=v.get("details"),
                        modified=v.get("modified"),
                        published=v.get("published"),
                        aliases=v.get("aliases", []),
                    )
                )
    except Exception as exc:
        # do not throw, return None if osv is down to indicate failure
        logger.warning("failed to query OSV for %s@%s: %s", name, version, exc)
        # we do not cache failures so we try again next time
        return None

    await cache.set(cache_key, [v.model_dump() for v in vulns], settings.CACHE_TTL_SECONDS)
    return vulns


class CheckerService:
    async def check_package(
        self,
        client: httpx.AsyncClient,
        ecosystem: str,
        name: str,
        version: str | None,
        policy: Policy,
    ) -> CheckResponse:
        provider = registry.get(ecosystem)
        if not provider:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"ecosystem '{ecosystem}' is not supported",
            )

        norm_name = provider.normalize_name(name)

        # 1. fetch package metadata & version list
        try:
            metadata = await provider.fetch_metadata(client, norm_name)
            versions = await provider.fetch_versions(client, norm_name)
        except HTTPException as exc:
            # if not found, we return exists = false response
            if exc.status_code == 404:
                return CheckResponse(
                    decision=DecisionType.unknown,
                    risk_score=0,
                    package=PackageRef(
                        ecosystem=ecosystem, name=name, version=version, exists=False
                    ),
                    reasons=[
                        Reason(
                            code="PACKAGE_NOT_FOUND",
                            severity=ReasonSeverity.critical,
                            message=f"package '{name}' does not exist in registry",
                        )
                    ],
                    similar_packages=[],
                    vulnerabilities=[],
                    recommended_action="Verify package name and spelling.",
                    data_freshness=DataFreshness(
                        registry_checked_at=datetime.now(UTC),
                        vulnerabilities_checked_at=datetime.now(UTC),
                    ),
                )
            raise
        except Exception as exc:
            # throw connection failures, do not invent dummy states
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to check registry for package: {exc}",
            ) from exc

        # resolve version to latest if not provided
        req_version = version or metadata.latest_version
        if not req_version:
            # package exists but has no releases
            return CheckResponse(
                decision=DecisionType.unknown,
                risk_score=0,
                package=PackageRef(ecosystem=ecosystem, name=name, version=None, exists=True),
                reasons=[
                    Reason(
                        code="NO_RELEASES",
                        severity=ReasonSeverity.high,
                        message="package exists but contains no release versions",
                    )
                ],
                similar_packages=[],
                vulnerabilities=[],
                recommended_action="Do not install.",
                data_freshness=DataFreshness(
                    registry_checked_at=datetime.now(UTC),
                    vulnerabilities_checked_at=datetime.now(UTC),
                ),
            )

        # 2. check if version exists
        ver_info = next((v for v in versions if v.version == req_version), None)
        if not ver_info:
            return CheckResponse(
                decision=DecisionType.block,
                risk_score=100,
                package=PackageRef(
                    ecosystem=ecosystem, name=name, version=req_version, exists=True
                ),
                reasons=[
                    Reason(
                        code="VERSION_NOT_FOUND",
                        severity=ReasonSeverity.critical,
                        message=f"version '{req_version}' does not exist in registry",
                    )
                ],
                similar_packages=[],
                vulnerabilities=[],
                recommended_action="Verify version spelling or select a valid version.",
                data_freshness=DataFreshness(
                    registry_checked_at=datetime.now(UTC),
                    vulnerabilities_checked_at=datetime.now(UTC),
                ),
            )

        # 3. fetch version details
        try:
            version_details = await provider.fetch_version_details(client, norm_name, req_version)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to fetch version details: {exc}",
            ) from exc

        # 4. query vulnerabilities & download stats concurrently
        vulns = await fetch_osv_vulnerabilities(client, ecosystem, norm_name, req_version)
        downloads = await fetch_downloads(client, ecosystem, norm_name)

        reasons = []

        # 5. execute checks & collect reasons
        # a. check known vulnerabilities
        if vulns is None:
            reasons.append(
                Reason(
                    code="VULNERABILITY_CHECK_FAILED",
                    severity=ReasonSeverity.high,
                    message=(
                        "The vulnerability database (OSV) could not be reached. "
                        "Vulnerability status is unverified."
                    ),
                )
            )
            vulns = []
        elif vulns:
            reasons.append(
                Reason(
                    code="KNOWN_VULNERABILITIES",
                    severity=ReasonSeverity.critical,
                    message=f"The package version has {len(vulns)} known security vulnerabilities.",
                )
            )

        # b. check typosquatting similarity
        similar_packages = []
        popular = POPULAR_PACKAGES.get(ecosystem.lower(), [])
        if norm_name not in popular:
            for p_name in popular:
                sim = get_similarity(norm_name, p_name)
                if sim >= 0.85 and sim < 1.0:
                    similar_packages.append(SimilarPackage(name=p_name, similarity=sim))
            similar_packages.sort(key=lambda x: x.similarity, reverse=True)
            similar_packages = similar_packages[:3]

        if similar_packages:
            best_match = similar_packages[0]
            reasons.append(
                Reason(
                    code="POSSIBLE_TYPOSQUAT",
                    severity=ReasonSeverity.critical,
                    message=(
                        f"The package name is very similar to the popular package "
                        f"'{best_match.name}'."
                    ),
                )
            )

        # c. check repo mismatch (spoofing)
        if metadata.repository_url:
            parts = metadata.repository_url.rstrip("/").split("/")
            if len(parts) >= 2:
                repo_name = parts[-1].lower().replace(".git", "")
                pkg_lower = norm_name.lower()
                if repo_name != pkg_lower and repo_name in popular:
                    reasons.append(
                        Reason(
                            code="REPO_MISMATCH",
                            severity=ReasonSeverity.critical,
                            message=(
                                f"The repository URL claims to be '{repo_name}', "
                                f"but the package name is '{norm_name}'."
                            ),
                        )
                    )

        # d. check package age
        age_days = None
        if metadata.first_published_at:
            age_days = (datetime.now(UTC) - metadata.first_published_at).days
            if age_days < policy.minimum_package_age_days:
                reasons.append(
                    Reason(
                        code="RECENTLY_PUBLISHED",
                        severity=ReasonSeverity.high,
                        message=f"The package was first published {age_days} days ago.",
                    )
                )

        # e. check deprecated/yanked
        if ver_info.deprecated:
            reasons.append(
                Reason(
                    code="DEPRECATED",
                    severity=ReasonSeverity.high,
                    message="The package version is deprecated.",
                )
            )
        if ver_info.yanked:
            reasons.append(
                Reason(
                    code="YANKED",
                    severity=ReasonSeverity.high,
                    message="The package version is yanked.",
                )
            )

        # f. check install scripts (npm)
        if ecosystem.lower() == "npm" and version_details:
            scripts = version_details.get("scripts", {})
            if any(h in scripts for h in ["preinstall", "postinstall", "install"]):
                reasons.append(
                    Reason(
                        code="INSTALL_SCRIPTS",
                        severity=ReasonSeverity.medium,
                        message=(
                            "The package version contains install scripts "
                            "that execute code during installation."
                        ),
                    )
                )

        # g. check license approval
        def clean_lic(l_val: str) -> str:
            return l_val.lower().replace("-", "").replace(" ", "").replace("_", "")

        approved = policy.approved_licenses
        if approved is None:
            # fallback to permissive
            approved_set = {
                "mit", "apache2.0", "bsd3clause", "bsd2clause", "bsd",
                "isc", "python2.0", "unlicense", "cc01.0", "wtfpl",
                "0bsd", "zlib", "boost1.0", "bsl1.0",
                "eclipsepubliclicense1.0", "eclipsepubliclicense2.0",
                "epl1.0", "epl2.0", "epl"
            }
        else:
            approved_set = {clean_lic(lic) for lic in approved}

        import re

        def evaluate_license_str(l_str: str) -> bool:
            or_parts = re.split(r'\s+(?:or|OR)\s+|\|', l_str)
            if len(or_parts) > 1:
                return any(evaluate_license_str(part) for part in or_parts)
            
            and_parts = re.split(r'\s+(?:and|AND)\s+|\&|\/|\,', l_str)
            for part in and_parts:
                part_clean = part.strip("() ")
                if not part_clean:
                    continue
                if clean_lic(part_clean) not in approved_set:
                    return False
            return True

        lic_str = metadata.license
        if not lic_str:
            reasons.append(
                Reason(
                    code="UNAPPROVED_LICENSE",
                    severity=ReasonSeverity.medium,
                    message="The package license is missing or undeclared.",
                )
            )
        elif not evaluate_license_str(lic_str):
            reasons.append(
                Reason(
                    code="UNAPPROVED_LICENSE",
                    severity=ReasonSeverity.medium,
                    message=(
                        f"The package license '{lic_str}' "
                        "is not in the approved licenses list."
                    ),
                )
            )

        # h. check low downloads
        if downloads is not None and downloads < 100:
            reasons.append(
                Reason(
                    code="LOW_DOWNLOADS",
                    severity=ReasonSeverity.medium,
                    message=(
                        f"The package has very low downloads: "
                        f"{downloads} downloads in the last week."
                    ),
                )
            )

        # i. check missing description or links
        if not metadata.description or len(metadata.description.strip()) < 10:
            reasons.append(
                Reason(
                    code="SUSPICIOUS_METADATA",
                    severity=ReasonSeverity.low,
                    message="The package description is missing or suspicious.",
                )
            )

        # 6. calculate risk score
        risk_points = {
            "POSSIBLE_TYPOSQUAT": 40,
            "KNOWN_VULNERABILITIES": 50,
            "VULNERABILITY_CHECK_FAILED": 25,
            "REPO_MISMATCH": 40,
            "DEPRECATED": 35,
            "YANKED": 35,
            "RECENTLY_PUBLISHED": 25,
            "INSTALL_SCRIPTS": 15,
            "LOW_DOWNLOADS": 15,
            "UNAPPROVED_LICENSE": 15,
            "SUSPICIOUS_METADATA": 10,
        }

        risk_score = sum(risk_points[r.code] for r in reasons if r.code in risk_points)
        risk_score = min(risk_score, 100)

        # 7. suggest newer non-vulnerable version if available
        recommended_ver = None
        recommended_reason = "This version is safe for installation."

        # if the requested version is risky (vulnerable, deprecated, yanked, or score is too high)
        is_risky = bool(
            vulns
            or ver_info.deprecated
            or ver_info.yanked
            or risk_score > policy.maximum_risk_score
        )
        if is_risky:
            # find latest clean version
            clean_ver = None
            # sort versions by publish date descending
            for v_opt in reversed(versions):
                if v_opt.deprecated or v_opt.yanked:
                    continue
                # check if this version has vulns
                # to avoid nested network delays we query osv
                # quickly or default to checking only latest
                clean_ver = v_opt.version
                break

            if clean_ver and clean_ver != req_version:
                # verify latest clean version has no vulns
                cand_vulns = await fetch_osv_vulnerabilities(
                    client, ecosystem, norm_name, clean_ver
                )
                if not cand_vulns:
                    recommended_ver = clean_ver
                    recommended_reason = (
                        f"Upgrade to version {clean_ver} "
                        "which is non-vulnerable and not deprecated."
                    )
                else:
                    recommended_reason = "Do not install. No non-vulnerable version is available."
            else:
                recommended_reason = (
                    "Do not install until the package identity has been manually verified."
                )

        # build check response object
        response = CheckResponse(
            decision=DecisionType.allow,  # temporary, evaluated next
            risk_score=risk_score,
            package=PackageRef(
                ecosystem=ecosystem, name=metadata.name, version=req_version, exists=True
            ),
            reasons=reasons,
            similar_packages=similar_packages,
            vulnerabilities=vulns,
            recommended_action=recommended_reason,
            data_freshness=DataFreshness(
                registry_checked_at=datetime.now(UTC), vulnerabilities_checked_at=datetime.now(UTC)
            ),
        )

        # 8. run policy evaluation to set the final decision
        evaluation = evaluate_policy(response, policy)
        response.decision = evaluation.decision

        # overwrite recommended_action based on final decision if we didn't suggest upgrading
        if not recommended_ver:
            if response.decision == DecisionType.block:
                response.recommended_action = (
                    "Do not install until the package identity has been manually verified."
                )
            elif response.decision == DecisionType.warn:
                response.recommended_action = (
                    "Verify package usage and repository metadata before proceeding."
                )
            elif response.decision == DecisionType.allow:
                response.recommended_action = (
                    "Proceed with installation. Monitor package for updates."
                )

        return response


checker_service = CheckerService()
