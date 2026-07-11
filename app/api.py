import asyncio

import httpx
from fastapi import APIRouter, HTTPException, status

from app.core.config import settings
from app.core.popular_packages import POPULAR_PACKAGES
from app.providers.registry import registry
from app.schemas import (
    BatchCheckRequest,
    BatchCheckResponse,
    CheckRequest,
    CheckResponse,
    PackageMetadata,
    PackageVersionsResponse,
    PackageVulnerabilitiesResponse,
    PolicyEvaluationRequest,
    PolicyEvaluationResponse,
    RecommendedVersionResponse,
    SimilarNamesResponse,
    SimilarPackage,
    SourcesStatusResponse,
)
from app.services.checker import (
    checker_service,
    fetch_osv_vulnerabilities,
    get_similarity,
)
from app.services.policy import evaluate_policy

router = APIRouter()


@router.post("/v1/check", response_model=CheckResponse)
async def check_package(request: CheckRequest) -> CheckResponse:
    async with httpx.AsyncClient(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
        return await checker_service.check_package(
            client, request.ecosystem, request.package, request.version, request.policy
        )


@router.post("/v1/check/batch", response_model=BatchCheckResponse)
async def check_package_batch(request: BatchCheckRequest) -> BatchCheckResponse:
    async with httpx.AsyncClient(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
        tasks = [
            checker_service.check_package(
                client, req.ecosystem, req.package, req.version, request.policy
            )
            for req in request.packages
        ]
        results = await asyncio.gather(*tasks)
        return BatchCheckResponse(results=list(results))



@router.get(
    "/v1/packages/{ecosystem}/{package_name:path}/versions",
    response_model=PackageVersionsResponse,
)
async def get_package_versions(ecosystem: str, package_name: str) -> PackageVersionsResponse:
    provider = registry.get(ecosystem)
    if not provider:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"ecosystem '{ecosystem}' is not supported",
        )
    async with httpx.AsyncClient(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
        versions = await provider.fetch_versions(client, package_name)
        return PackageVersionsResponse(package=package_name, ecosystem=ecosystem, versions=versions)


@router.get(
    "/v1/packages/{ecosystem}/{package_name:path}/{version}/vulnerabilities",
    response_model=PackageVulnerabilitiesResponse,
)
async def get_package_vulnerabilities(
    ecosystem: str, package_name: str, version: str
) -> PackageVulnerabilitiesResponse:
    provider = registry.get(ecosystem)
    if not provider:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"ecosystem '{ecosystem}' is not supported",
        )
    async with httpx.AsyncClient(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
        # check if version exists to prevent returning empty values for fake versions
        versions = await provider.fetch_versions(client, package_name)
        if not any(v.version == version for v in versions):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"version '{version}' not found for package '{package_name}'",
            )
        vulns = await fetch_osv_vulnerabilities(client, ecosystem, package_name, version)
        return PackageVulnerabilitiesResponse(
            package=package_name, ecosystem=ecosystem, version=version, vulnerabilities=vulns
        )


@router.get(
    "/v1/packages/{ecosystem}/{package_name:path}/similar-names",
    response_model=SimilarNamesResponse,
)
async def get_similar_names(ecosystem: str, package_name: str) -> SimilarNamesResponse:
    provider = registry.get(ecosystem)
    if not provider:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"ecosystem '{ecosystem}' is not supported",
        )
    norm_name = provider.normalize_name(package_name)
    popular = POPULAR_PACKAGES.get(ecosystem.lower(), [])

    similar_packages = []
    if norm_name not in popular:
        for p_name in popular:
            sim = get_similarity(norm_name, p_name)
            if sim >= 0.85 and sim < 1.0:
                similar_packages.append(SimilarPackage(name=p_name, similarity=sim))
        similar_packages.sort(key=lambda x: x.similarity, reverse=True)
        similar_packages = similar_packages[:3]

    return SimilarNamesResponse(
        package=package_name, ecosystem=ecosystem, similar_packages=similar_packages
    )


@router.get(
    "/v1/packages/{ecosystem}/{package_name:path}/recommended-version",
    response_model=RecommendedVersionResponse,
)
async def get_recommended_version(ecosystem: str, package_name: str) -> RecommendedVersionResponse:
    provider = registry.get(ecosystem)
    if not provider:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"ecosystem '{ecosystem}' is not supported",
        )
    async with httpx.AsyncClient(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
        await provider.fetch_metadata(client, package_name)
        versions = await provider.fetch_versions(client, package_name)

        # look for latest version without known vulnerabilities
        clean_ver = None
        for v_opt in reversed(versions):
            if v_opt.deprecated or v_opt.yanked:
                continue
            cand_vulns = await fetch_osv_vulnerabilities(
                client, ecosystem, package_name, v_opt.version
            )
            if not cand_vulns:
                clean_ver = v_opt.version
                break

        if clean_ver:
            return RecommendedVersionResponse(
                package=package_name,
                ecosystem=ecosystem,
                recommended_version=clean_ver,
                reason=f"version {clean_ver} is the latest release with no known vulnerabilities.",
            )
        else:
            return RecommendedVersionResponse(
                package=package_name,
                ecosystem=ecosystem,
                recommended_version=None,
                reason="no release with no known vulnerabilities was found.",
            )


@router.get("/v1/packages/{ecosystem}/{package_name:path}", response_model=PackageMetadata)
async def get_package_metadata(ecosystem: str, package_name: str) -> PackageMetadata:
    provider = registry.get(ecosystem)
    if not provider:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"ecosystem '{ecosystem}' is not supported",
        )
    async with httpx.AsyncClient(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
        return await provider.fetch_metadata(client, package_name)


@router.post("/v1/policies/evaluate", response_model=PolicyEvaluationResponse)
def evaluate_check_policy(request: PolicyEvaluationRequest) -> PolicyEvaluationResponse:
    return evaluate_policy(request.check_result, request.policy)


@router.get("/v1/sources/status", response_model=SourcesStatusResponse)
async def get_sources_status() -> SourcesStatusResponse:
    statuses = {}
    async with httpx.AsyncClient(timeout=5.0) as client:
        # verify npm registry reachability
        try:
            r = await client.get("https://registry.npmjs.org/", timeout=3.0)
            statuses["npm_registry"] = "up" if r.status_code == 200 else "degraded"
        except Exception:
            statuses["npm_registry"] = "down"

        # verify pypi registry reachability
        try:
            r = await client.get("https://pypi.org/", timeout=3.0)
            statuses["pypi_registry"] = "up" if r.status_code == 200 else "degraded"
        except Exception:
            statuses["pypi_registry"] = "down"

        # verify osv api reachability
        try:
            r = await client.get("https://api.osv.dev/", timeout=3.0)
            statuses["osv_api"] = "up" if r.status_code in {200, 404} else "degraded"
        except Exception:
            statuses["osv_api"] = "down"

    overall = "operational"
    if any(s == "down" for s in statuses.values()):
        overall = "degraded"
    return SourcesStatusResponse(status=overall, sources=statuses)
