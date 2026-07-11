import httpx
import pytest

from app.schemas import Policy
from app.services.checker import checker_service, get_similarity


def test_similarity_calculation() -> None:
    # check similarity algorithm works as expected
    assert get_similarity("expresss", "express") == 0.88
    assert get_similarity("requestss", "requests") == 0.89
    assert get_similarity("react", "react") == 1.0


@pytest.mark.asyncio
async def test_checker_expresss_typosquat() -> None:
    # check typosquatting and recent publication signals
    async with httpx.AsyncClient() as client:
        res = await checker_service.check_package(client, "npm", "expresss", "1.0.0", Policy())
        assert res.package.exists is True
        assert res.risk_score >= 40
        # check that typosquatting reason is present
        reasons_codes = [r.code for r in res.reasons]
        assert "POSSIBLE_TYPOSQUAT" in reasons_codes
        assert "RECENTLY_PUBLISHED" in reasons_codes
        assert "INSTALL_SCRIPTS" in reasons_codes
        assert res.decision == "block"


@pytest.mark.asyncio
async def test_checker_clean_requests() -> None:
    # check requests is clean and approved
    async with httpx.AsyncClient() as client:
        res = await checker_service.check_package(client, "pypi", "Requests", "2.28.1", Policy())
        assert res.package.exists is True
        assert res.package.name == "requests"  # check normalization
        assert res.risk_score == 0
        assert res.decision == "allow"


@pytest.mark.asyncio
async def test_checker_vulnerable_package() -> None:
    # check vulnerable-pkg gets blocked and recommends version 2.0.0
    async with httpx.AsyncClient() as client:
        res = await checker_service.check_package(
            client, "npm", "vulnerable-pkg", "1.0.0", Policy()
        )
        assert res.package.exists is True
        assert res.decision == "block"
        assert len(res.vulnerabilities) == 1
        assert res.vulnerabilities[0].id == "GHSA-1234"
        assert "2.0.0" in res.recommended_action
