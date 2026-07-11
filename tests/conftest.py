import os

import pytest
from fastapi.testclient import TestClient

# disable redis for tests
os.environ["REDIS_URL"] = ""

from app.main import app


class MockResponse:
    def __init__(self, status_code, json_data):
        self.status_code = status_code
        self._json = json_data

    def json(self):
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            raise Exception("http error")


@pytest.fixture(autouse=True)
def mock_httpx(monkeypatch):
    async def mock_get(_self, url, *_args, **_kwargs):
        url_str = str(url)
        # mock npm registry
        if "registry.npmjs.org/expresss" in url_str:
            if "/1.0.0" in url_str:
                return MockResponse(
                    200,
                    {
                        "name": "expresss",
                        "version": "1.0.0",
                        "license": "MIT",
                        "scripts": {"preinstall": "node malware.js"},
                    },
                )
            return MockResponse(
                200,
                {
                    "name": "expresss",
                    "dist-tags": {"latest": "1.0.0"},
                    "versions": {
                        "1.0.0": {"name": "expresss", "version": "1.0.0", "license": "MIT"}
                    },
                    "time": {
                        "created": "2026-07-09T10:00:00Z",
                        "modified": "2026-07-09T10:00:00Z",
                        "1.0.0": "2026-07-09T10:00:00Z",
                    },
                    "description": "malicious express typosquat",
                    "homepage": "https://github.com/expresss/expresss",
                    # repo spoofing!
                    "repository": {"type": "git", "url": "https://github.com/expressjs/express"},
                },
            )
        elif "registry.npmjs.org/express" in url_str:
            if "/4.18.2" in url_str:
                return MockResponse(200, {"name": "express", "version": "4.18.2", "license": "MIT"})
            return MockResponse(
                200,
                {
                    "name": "express",
                    "dist-tags": {"latest": "4.18.2"},
                    "versions": {
                        "4.18.2": {"name": "express", "version": "4.18.2", "license": "MIT"}
                    },
                    "time": {
                        "created": "2018-01-01T10:00:00Z",
                        "modified": "2022-10-08T10:00:00Z",
                        "4.18.2": "2022-10-08T10:00:00Z",
                    },
                    "description": "fast minimalist web framework",
                    "homepage": "https://expressjs.com",
                    "repository": {"type": "git", "url": "https://github.com/expressjs/express"},
                },
            )
        # mock pypi registry
        elif "pypi.org/pypi/requests/json" in url_str:
            return MockResponse(
                200,
                {
                    "info": {
                        "name": "requests",
                        "version": "2.28.1",
                        "license": "Apache 2.0",
                        "summary": "python HTTP for humans.",
                        "home_page": "https://requests.readthedocs.io",
                        "project_urls": {"Source": "https://github.com/psf/requests"},
                    },
                    "releases": {
                        "2.28.1": [
                            {"upload_time_iso_8601": "2022-10-01T10:00:00Z", "yanked": False}
                        ]
                    },
                },
            )
        elif "pypi.org/pypi/requests/2.28.1/json" in url_str:
            return MockResponse(
                200,
                {
                    "info": {
                        "name": "requests",
                        "version": "2.28.1",
                        "license": "Apache 2.0",
                        "summary": "python HTTP for humans.",
                    }
                },
            )
        # mock vulnerable-pkg npm
        elif "registry.npmjs.org/vulnerable-pkg" in url_str:
            if "/1.0.0" in url_str:
                return MockResponse(
                    200, {"name": "vulnerable-pkg", "version": "1.0.0", "license": "MIT"}
                )
            if "/2.0.0" in url_str:
                return MockResponse(
                    200, {"name": "vulnerable-pkg", "version": "2.0.0", "license": "MIT"}
                )
            return MockResponse(
                200,
                {
                    "name": "vulnerable-pkg",
                    "dist-tags": {"latest": "2.0.0"},
                    "versions": {
                        "1.0.0": {"name": "vulnerable-pkg", "version": "1.0.0", "license": "MIT"},
                        "2.0.0": {"name": "vulnerable-pkg", "version": "2.0.0", "license": "MIT"},
                    },
                    "time": {
                        "created": "2026-01-01T10:00:00Z",
                        "modified": "2026-06-01T10:00:00Z",
                        "1.0.0": "2026-01-01T10:00:00Z",
                        "2.0.0": "2026-06-01T10:00:00Z",
                    },
                    "description": "vulnerable package demo",
                    "homepage": "https://github.com/vulnerable/vulnerable",
                    "repository": {
                        "type": "git",
                        "url": "https://github.com/vulnerable/vulnerable",
                    },
                },
            )
        # mock downloads stats
        elif "api.npmjs.org/downloads" in url_str:
            return MockResponse(200, {"downloads": 5000000})
        elif "pypistats.org/api/packages" in url_str:
            return MockResponse(200, {"data": {"last_week": 1000000}})

        return MockResponse(404, {"error": "not found"})

    async def mock_post(_self, url, json, *_args, **_kwargs):
        url_str = str(url)
        if "api.osv.dev/v1/query" in url_str:
            pkg_name = json.get("package", {}).get("name")
            version = json.get("version")
            if pkg_name == "vulnerable-pkg" and version == "1.0.0":
                return MockResponse(
                    200,
                    {
                        "vulns": [
                            {
                                "id": "GHSA-1234",
                                "summary": "prototype pollution in vulnerable-pkg",
                                "details": "prototype pollution in v1.0.0.",
                                "modified": "2026-07-10T10:00:00Z",
                                "published": "2026-07-10T10:00:00Z",
                                "aliases": ["CVE-2026-9999"],
                            }
                        ]
                    },
                )
            return MockResponse(200, {})
        return MockResponse(404, {"error": "not found"})

    import httpx

    monkeypatch.setattr(httpx.AsyncClient, "get", mock_get)
    monkeypatch.setattr(httpx.AsyncClient, "post", mock_post)


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client
