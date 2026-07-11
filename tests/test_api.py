from fastapi.testclient import TestClient


def test_api_health(client: TestClient) -> None:
    # check health status
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


def test_api_ready(client: TestClient) -> None:
    # check ready endpoint
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"


def test_api_check_package(client: TestClient) -> None:
    # check check single package endpoint
    payload = {
        "ecosystem": "npm",
        "package": "express",
        "version": "4.18.2",
        "policy": {
            "block_known_vulnerabilities": True,
            "block_unapproved_licenses": True,
            "minimum_package_age_days": 30,
            "maximum_risk_score": 60,
        },
    }
    response = client.post("/v1/check", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["package"]["name"] == "express"
    assert data["decision"] == "allow"
    assert data["risk_score"] == 0


def test_api_check_batch(client: TestClient) -> None:
    # check batch package checking
    payload = {
        "packages": [
            {"ecosystem": "npm", "package": "express", "version": "4.18.2"},
            {"ecosystem": "pypi", "package": "requests", "version": "2.28.1"},
        ],
        "policy": {
            "block_known_vulnerabilities": True,
            "block_unapproved_licenses": True,
            "minimum_package_age_days": 30,
            "maximum_risk_score": 60,
        },
    }
    response = client.post("/v1/check/batch", json=payload)
    assert response.status_code == 200
    results = response.json()["results"]
    assert len(results) == 2
    assert results[0]["package"]["name"] == "express"
    assert results[1]["package"]["name"] == "requests"


def test_api_get_metadata(client: TestClient) -> None:
    # check package metadata retrieval
    response = client.get("/v1/packages/npm/express")
    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "express"
    assert data["license"] == "MIT"


def test_api_get_versions(client: TestClient) -> None:
    # check package version listing
    response = client.get("/v1/packages/pypi/requests/versions")
    assert response.status_code == 200
    data = response.json()
    assert data["package"] == "requests"
    assert len(data["versions"]) > 0


def test_api_get_vulnerabilities(client: TestClient) -> None:
    # check vulnerabilities endpoint
    response = client.get("/v1/packages/npm/vulnerable-pkg/1.0.0/vulnerabilities")
    assert response.status_code == 200
    data = response.json()
    assert len(data["vulnerabilities"]) == 1
    assert data["vulnerabilities"][0]["id"] == "GHSA-1234"


def test_api_similar_names(client: TestClient) -> None:
    # check similar names endpoint
    response = client.get("/v1/packages/npm/expresss/similar-names")
    assert response.status_code == 200
    data = response.json()
    assert len(data["similar_packages"]) > 0
    assert data["similar_packages"][0]["name"] == "express"


def test_api_recommended_version(client: TestClient) -> None:
    # check recommended version endpoint
    response = client.get("/v1/packages/npm/vulnerable-pkg/recommended-version")
    assert response.status_code == 200
    data = response.json()
    assert data["recommended_version"] == "2.0.0"


def test_api_policies_evaluate(client: TestClient) -> None:
    # check policy evaluation endpoint
    payload = {
        "check_result": {
            "decision": "allow",
            "risk_score": 75,
            "package": {"ecosystem": "npm", "name": "expresss", "version": "1.0.0", "exists": True},
            "reasons": [],
            "similar_packages": [],
            "vulnerabilities": [],
            "recommended_action": "Do not install.",
            "data_freshness": {
                "registry_checked_at": "2026-07-11T10:00:00Z",
                "vulnerabilities_checked_at": "2026-07-11T10:00:00Z",
            },
        },
        "policy": {
            "block_known_vulnerabilities": True,
            "block_unapproved_licenses": True,
            "minimum_package_age_days": 30,
            "maximum_risk_score": 60,
        },
    }
    response = client.post("/v1/policies/evaluate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["decision"] == "block"
    assert data["triggered_rules"][0]["code"] == "MAXIMUM_RISK_SCORE_EXCEEDED"


def test_api_sources_status(client: TestClient) -> None:
    # check source status endpoint
    response = client.get("/v1/sources/status")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] in {"operational", "degraded"}
    assert "npm_registry" in data["sources"]
    assert "pypi_registry" in data["sources"]
    assert "osv_api" in data["sources"]
