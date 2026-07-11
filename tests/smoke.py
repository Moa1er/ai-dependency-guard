"""
smoke tests — run against a live local server.

start the server first:
    uvicorn app.main:app --reload --port 8000

then run:
    python tests/smoke.py
"""

import sys
import time

import httpx

BASE = "http://localhost:8000"
PASS = 0
FAIL = 0


def report(label: str, ok: bool, detail: str = ""):
    global PASS, FAIL
    status_str = "[OK]" if ok else "[FAIL]"
    if ok:
        PASS += 1
    else:
        FAIL += 1
    suffix = f"  ({detail})" if detail else ""
    label_safe = label.replace("→", "->")
    print(f"  {status_str} {label_safe}{suffix}")


def section(title: str):
    print(f"\n{'-' * 60}")
    print(f"  {title}")
    print(f"{'-' * 60}")


def check(client, ecosystem, package, version=None, policy=None):
    """helper — POST /v1/check and return (status_code, json)."""
    payload = {"ecosystem": ecosystem, "package": package}
    if version:
        payload["version"] = version
    if policy:
        payload["policy"] = policy
    r = client.post("/v1/check", json=payload)
    return r.status_code, r.json()


def main():
    client = httpx.Client(base_url=BASE, timeout=30.0)

    # ── 1. health & readiness ────────────────────────────────
    section("1. health & readiness")

    r = client.get("/health")
    report("GET /health → 200", r.status_code == 200)

    r = client.get("/ready")
    report("GET /ready → 200", r.status_code == 200)

    r = client.get("/docs")
    report("GET /docs (swagger UI) → 200", r.status_code == 200)

    r = client.get("/openapi.json")
    report("GET /openapi.json → 200", r.status_code == 200 and "paths" in r.json())

    r = client.get("/v1/sources/status")
    d = r.json()
    report(
        "GET /v1/sources/status → operational",
        r.status_code == 200 and d.get("status") == "operational",
        f"sources={d.get('sources')}",
    )

    # ── 2. well-known safe packages — ALLOW ──────────────────
    section("2. well-known safe packages — expecting ALLOW")

    safe_packages = [
        ("npm", "lodash", None),
        ("npm", "express", None),
        ("npm", "react", None),
        ("npm", "axios", None),
        ("pypi", "requests", None),
        ("pypi", "numpy", None),
        ("pypi", "flask", None),
        ("pypi", "fastapi", None),
        ("cargo", "serde", None),
        ("nuget", "Newtonsoft.Json", None),
        ("maven", "junit:junit", None),
        ("go", "github.com/sirupsen/logrus", None),
    ]
    for eco, pkg, ver in safe_packages:
        code, d = check(client, eco, pkg, ver)
        report(
            f"{eco}/{pkg} -> {d.get('decision')}",
            code == 200 and d.get("decision") == "allow",
            f"risk={d.get('risk_score')}",
        )

    # ── 3. specific version checks ───────────────────────────
    section("3. specific version pinning")

    code, d = check(client, "npm", "express", "4.21.2")
    report(
        "npm/express@4.21.2 -> allow",
        code == 200 and d.get("decision") == "allow",
        f"risk={d.get('risk_score')}",
    )

    code, d = check(client, "pypi", "requests", "2.34.2")
    report(
        "pypi/requests@2.34.2 -> allow",
        code == 200 and d.get("decision") == "allow",
        f"risk={d.get('risk_score')}",
    )

    code, d = check(client, "cargo", "serde", "1.0.200")
    report(
        "cargo/serde@1.0.200 -> allow",
        code == 200 and d.get("decision") == "allow",
        f"risk={d.get('risk_score')}",
    )

    code, d = check(client, "nuget", "Newtonsoft.Json", "13.0.3")
    report(
        "nuget/Newtonsoft.Json@13.0.3 -> allow",
        code == 200 and d.get("decision") == "allow",
        f"risk={d.get('risk_score')}",
    )

    code, d = check(client, "maven", "junit:junit", "4.13.2")
    report(
        "maven/junit:junit@4.13.2 -> allow",
        code == 200 and d.get("decision") == "allow",
        f"risk={d.get('risk_score')}",
    )

    code, d = check(client, "go", "github.com/sirupsen/logrus", "v1.9.3")
    report(
        "go/logrus@v1.9.3 -> allow",
        code == 200 and d.get("decision") == "allow",
        f"risk={d.get('risk_score')}",
    )

    # ── 4. nonexistent packages — UNKNOWN ────────────────────
    section("4. nonexistent packages — expecting UNKNOWN")

    ghost_packages = [
        ("npm", "zzzz-pkg-does-not-exist-9999"),
        ("pypi", "zzzz-pkg-does-not-exist-9999"),
        ("npm", "aaa-bbb-ccc-ddd-eee-fff-ggg"),
        ("pypi", "xyzzy-nonexistent-lib-42"),
    ]
    for eco, pkg in ghost_packages:
        code, d = check(client, eco, pkg)
        has_not_found = any(r.get("code") == "PACKAGE_NOT_FOUND" for r in d.get("reasons", []))
        report(
            f"{eco}/{pkg} → {d.get('decision')}",
            d.get("decision") == "unknown" and has_not_found,
            f"not_found={has_not_found}",
        )

    # ── 5. nonexistent version of a real package ─────────────
    section("5. nonexistent version of real package — expecting BLOCK")

    code, d = check(client, "npm", "express", "999.999.999")
    report(
        "npm/express@999.999.999 → block",
        code == 200 and d.get("decision") == "block",
        f"risk={d.get('risk_score')}",
    )

    code, d = check(client, "pypi", "requests", "999.0.0")
    report(
        "pypi/requests@999.0.0 → block",
        code == 200 and d.get("decision") == "block",
        f"risk={d.get('risk_score')}",
    )

    # ── 6. unsupported ecosystems — 400 ──────────────────────
    section("6. unsupported ecosystems — expecting 400")

    for eco in ["rubygems", "pip", "invalid", ""]:
        code, d = check(client, eco, "some-pkg")
        report(
            f"ecosystem='{eco}' -> HTTP {code}",
            code == 400,
        )

    # ── 7. typosquatting detection ────────────────────────────
    section("7. typosquatting / suspicious names")

    # these exist on npm and should trigger typosquat flags
    typo_tests_npm = [
        ("npm", "expresss"),    # extra s
        ("npm", "lodahs"),      # transposition
        ("npm", "axois"),       # transposition of axios
    ]
    for eco, pkg in typo_tests_npm:
        code, d = check(client, eco, pkg)
        decision = d.get("decision", f"HTTP {code}")
        has_typo = any(r.get("code") == "POSSIBLE_TYPOSQUAT" for r in d.get("reasons", []))
        # either flagged as typosquat, or blocked/warned for other reasons, or unknown
        report(
            f"{eco}/{pkg} → {decision}",
            decision in ("warn", "block", "unknown") or has_typo,
            f"typo={has_typo}, risk={d.get('risk_score', 'n/a')}",
        )

    # ── 8. policy enforcement ────────────────────────────────
    section("8. policy enforcement")

    # strict policy — very low risk threshold
    strict_policy = {
        "minimum_package_age_days": 99999,  # force age check block
        "maximum_risk_score": 5,
        "approved_licenses": ["MIT"],
    }
    code, d = check(client, "npm", "express", None, strict_policy)
    report(
        "express with 10yr age policy → warn or block",
        code == 200 and d.get("decision") in ("warn", "block"),
        f"decision={d.get('decision')}, risk={d.get('risk_score')}",
    )

    # only allow MIT — flask is BSD
    mit_only_policy = {
        "minimum_package_age_days": 0,
        "maximum_risk_score": 100,
        "approved_licenses": ["MIT"],
    }
    code, d = check(client, "pypi", "flask", None, mit_only_policy)
    has_lic_flag = any(r.get("code") == "UNAPPROVED_LICENSE" for r in d.get("reasons", []))
    report(
        "flask with MIT-only policy → unapproved license flagged",
        code == 200 and has_lic_flag,
        f"decision={d.get('decision')}, lic_flag={has_lic_flag}",
    )

    # permissive policy — everything should pass
    permissive_policy = {
        "minimum_package_age_days": 0,
        "maximum_risk_score": 100,
        "approved_licenses": None,
        "block_known_vulnerabilities": False,
        "block_unapproved_licenses": False,
    }
    code, d = check(client, "npm", "express", None, permissive_policy)
    report(
        "express with permissive policy → allow",
        code == 200 and d.get("decision") == "allow",
        f"risk={d.get('risk_score')}",
    )

    # ── 9. batch check ───────────────────────────────────────
    section("9. batch check")

    # batch with mixed ecosystems
    r = client.post("/v1/check/batch", json={
        "packages": [
            {"ecosystem": "npm", "package": "express"},
            {"ecosystem": "pypi", "package": "flask"},
            {"ecosystem": "npm", "package": "react"},
        ],
    })
    d = r.json()
    results = d.get("results", [])
    report(
        "batch of 3 returns 3 results",
        r.status_code == 200 and len(results) == 3,
        f"got {len(results)}",
    )

    # batch with empty list
    r = client.post("/v1/check/batch", json={"packages": []})
    report(
        "batch with empty list → 200, 0 results",
        r.status_code == 200 and len(r.json().get("results", [])) == 0,
    )

    # batch with a nonexistent package mixed in
    r = client.post("/v1/check/batch", json={
        "packages": [
            {"ecosystem": "npm", "package": "express"},
            {"ecosystem": "npm", "package": "zzzz-does-not-exist-999"},
        ],
    })
    results = r.json().get("results", [])
    report(
        "batch with 1 real + 1 fake → 2 results, mixed decisions",
        r.status_code == 200
        and len(results) == 2
        and results[0].get("decision") == "allow"
        and results[1].get("decision") == "unknown",
        f"decisions={[r.get('decision') for r in results]}",
    )

    # ── 10. metadata endpoints ───────────────────────────────
    section("10. metadata endpoints")

    r = client.get("/v1/packages/npm/express")
    d = r.json()
    report(
        "npm/express metadata has all fields",
        r.status_code == 200
        and d.get("name") == "express"
        and d.get("license") == "MIT"
        and d.get("repository_url") is not None
        and d.get("latest_version") is not None,
        f"v={d.get('latest_version')}, license={d.get('license')}",
    )

    r = client.get("/v1/packages/pypi/flask")
    d = r.json()
    report(
        "pypi/flask metadata has all fields",
        r.status_code == 200
        and d.get("name", "").lower() == "flask"
        and d.get("license") is not None
        and d.get("latest_version") is not None,
        f"v={d.get('latest_version')}, license={d.get('license')}",
    )

    r = client.get("/v1/packages/cargo/serde")
    d = r.json()
    report(
        "cargo/serde metadata has all fields",
        r.status_code == 200
        and d.get("name", "").lower() == "serde"
        and d.get("license") is not None,
        f"license={d.get('license')}",
    )

    r = client.get("/v1/packages/nuget/Newtonsoft.Json")
    d = r.json()
    report(
        "nuget/Newtonsoft.Json metadata has all fields",
        r.status_code == 200
        and d.get("name", "").lower() == "newtonsoft.json"
        and d.get("license") is not None,
        f"license={d.get('license')}",
    )

    r = client.get("/v1/packages/maven/junit:junit")
    d = r.json()
    report(
        "maven/junit:junit metadata has all fields",
        r.status_code == 200
        and d.get("name", "").lower() == "junit:junit"
        and d.get("license") is not None,
        f"license={d.get('license')}",
    )

    r = client.get("/v1/packages/go/github.com/sirupsen/logrus")
    d = r.json()
    report(
        "go/logrus metadata has all fields",
        r.status_code == 200
        and d.get("name", "").lower() == "github.com/sirupsen/logrus",
        f"latest={d.get('latest_version')}",
    )

    r = client.get("/v1/packages/npm/zzzz-does-not-exist")
    report("nonexistent pkg metadata -> 404", r.status_code == 404)

    r = client.get("/v1/packages/rubygems/rails")
    report("unsupported ecosystem metadata -> 400", r.status_code == 400)

    # ── 11. versions endpoint ────────────────────────────────
    section("11. versions endpoint")

    r = client.get("/v1/packages/npm/express/versions")
    d = r.json()
    versions = d.get("versions", [])
    report(
        "npm/express has many versions",
        r.status_code == 200 and len(versions) > 50,
        f"{len(versions)} versions",
    )

    r = client.get("/v1/packages/pypi/requests/versions")
    d = r.json()
    versions = d.get("versions", [])
    report(
        "pypi/requests has many versions",
        r.status_code == 200 and len(versions) > 20,
        f"{len(versions)} versions",
    )

    r = client.get("/v1/packages/cargo/serde/versions")
    d = r.json()
    versions = d.get("versions", [])
    report(
        "cargo/serde has many versions",
        r.status_code == 200 and len(versions) > 10,
        f"{len(versions)} versions",
    )

    r = client.get("/v1/packages/nuget/Newtonsoft.Json/versions")
    d = r.json()
    versions = d.get("versions", [])
    report(
        "nuget/Newtonsoft.Json has many versions",
        r.status_code == 200 and len(versions) > 10,
        f"{len(versions)} versions",
    )

    r = client.get("/v1/packages/maven/junit:junit/versions")
    d = r.json()
    versions = d.get("versions", [])
    report(
        "maven/junit:junit has many versions",
        r.status_code == 200 and len(versions) > 10,
        f"{len(versions)} versions",
    )

    r = client.get("/v1/packages/go/github.com/sirupsen/logrus/versions")
    d = r.json()
    versions = d.get("versions", [])
    report(
        "go/logrus has many versions",
        r.status_code == 200 and len(versions) > 5,
        f"{len(versions)} versions",
    )

    r = client.get("/v1/packages/npm/zzzz-does-not-exist/versions")
    report("nonexistent pkg versions -> 404", r.status_code == 404)

    # ── 12. vulnerabilities endpoint ─────────────────────────
    section("12. vulnerabilities endpoint")

    # lodash has known vulns in older versions
    r = client.get("/v1/packages/npm/lodash/4.17.20/vulnerabilities")
    d = r.json()
    report(
        "npm/lodash@4.17.20 has known vulns",
        r.status_code == 200 and len(d.get("vulnerabilities", [])) > 0,
        f"{len(d.get('vulnerabilities', []))} vulns",
    )

    # latest express should be clean (or at least return 200)
    r = client.get("/v1/packages/npm/express/4.18.2/vulnerabilities")
    report(
        "npm/express@4.18.2 vulns → 200",
        r.status_code == 200,
        f"{len(r.json().get('vulnerabilities', []))} vulns",
    )

    # fake version → 404
    r = client.get("/v1/packages/npm/express/999.0.0/vulnerabilities")
    report("fake version vulns → 404", r.status_code == 404)

    # ── 13. similar-names endpoint ───────────────────────────
    section("13. similar-names / typosquatting detection")

    test_cases = [
        ("npm", "expresss", "express"),
        ("npm", "lodashs", "lodash"),
        ("pypi", "requets", "requests"),
        ("pypi", "requestss", "requests"),
    ]
    for eco, typo, expected_match in test_cases:
        r = client.get(f"/v1/packages/{eco}/{typo}/similar-names")
        d = r.json()
        similar = d.get("similar_packages", [])
        found = any(s.get("name") == expected_match for s in similar)
        report(
            f"{eco}/{typo} → finds '{expected_match}'",
            r.status_code == 200 and found,
            f"matches={[s.get('name') for s in similar]}",
        )

    # exact popular name → no false positives
    r = client.get("/v1/packages/npm/express/similar-names")
    report(
        "npm/express (exact) → no false positives",
        r.status_code == 200 and len(r.json().get("similar_packages", [])) == 0,
    )

    r = client.get("/v1/packages/pypi/requests/similar-names")
    report(
        "pypi/requests (exact) → no false positives",
        r.status_code == 200 and len(r.json().get("similar_packages", [])) == 0,
    )

    # ── 14. recommended-version endpoint ─────────────────────
    section("14. recommended-version endpoint")

    for eco, pkg in [("npm", "express"), ("npm", "lodash"), ("pypi", "requests"), ("pypi", "flask")]:
        r = client.get(f"/v1/packages/{eco}/{pkg}/recommended-version")
        d = r.json()
        report(
            f"{eco}/{pkg} recommended → {d.get('recommended_version')}",
            r.status_code == 200 and d.get("recommended_version") is not None,
            f"reason={d.get('reason', '')[:60]}",
        )

    # ── 15. policy evaluation endpoint ───────────────────────
    section("15. policy evaluation endpoint")

    # high risk score should trigger block
    r = client.post("/v1/policies/evaluate", json={
        "check_result": {
            "decision": "allow",
            "risk_score": 80,
            "package": {"ecosystem": "npm", "name": "sketchy", "version": "1.0.0", "exists": True},
            "reasons": [],
            "similar_packages": [],
            "vulnerabilities": [],
            "recommended_action": "do not install.",
            "data_freshness": {
                "registry_checked_at": "2026-07-11T10:00:00Z",
                "vulnerabilities_checked_at": "2026-07-11T10:00:00Z",
            },
        },
        "policy": {"maximum_risk_score": 60},
    })
    d = r.json()
    report(
        "risk_score=80, max=60 → block",
        r.status_code == 200 and d.get("decision") == "block",
        f"rules={[r.get('code') for r in d.get('triggered_rules', [])]}",
    )

    # clean result should stay allow
    r = client.post("/v1/policies/evaluate", json={
        "check_result": {
            "decision": "allow",
            "risk_score": 10,
            "package": {"ecosystem": "npm", "name": "express", "version": "4.18.2", "exists": True},
            "reasons": [],
            "similar_packages": [],
            "vulnerabilities": [],
            "recommended_action": "safe to install.",
            "data_freshness": {
                "registry_checked_at": "2026-07-11T10:00:00Z",
                "vulnerabilities_checked_at": "2026-07-11T10:00:00Z",
            },
        },
        "policy": {"maximum_risk_score": 60},
    })
    d = r.json()
    report(
        "risk_score=10, max=60 → allow",
        r.status_code == 200 and d.get("decision") == "allow",
    )

    # with vulnerabilities → block
    r = client.post("/v1/policies/evaluate", json={
        "check_result": {
            "decision": "allow",
            "risk_score": 50,
            "package": {"ecosystem": "npm", "name": "vuln-pkg", "version": "1.0.0", "exists": True},
            "reasons": [],
            "similar_packages": [],
            "vulnerabilities": [{"id": "GHSA-test-1234", "summary": "test vuln"}],
            "recommended_action": "upgrade.",
            "data_freshness": {
                "registry_checked_at": "2026-07-11T10:00:00Z",
                "vulnerabilities_checked_at": "2026-07-11T10:00:00Z",
            },
        },
        "policy": {"block_known_vulnerabilities": True},
    })
    d = r.json()
    report(
        "has vulns + block_known_vulns=true → block",
        r.status_code == 200 and d.get("decision") == "block",
        f"rules={[r.get('code') for r in d.get('triggered_rules', [])]}",
    )

    # ── 16. input validation / edge cases ────────────────────
    section("16. input validation & edge cases")

    # empty body
    r = client.post("/v1/check", json={})
    report("empty body → 422", r.status_code == 422)

    # missing package field
    r = client.post("/v1/check", json={"ecosystem": "npm"})
    report("missing 'package' → 422", r.status_code == 422)

    # missing ecosystem field
    r = client.post("/v1/check", json={"package": "express"})
    report("missing 'ecosystem' → 422", r.status_code == 422)

    # empty strings
    code, d = check(client, "npm", "")
    report(
        "empty package name → error",
        code in (400, 404, 422, 502),
        f"got {code}",
    )

    # special characters in package name
    code, d = check(client, "npm", "../../../etc/passwd")
    report(
        "path traversal attempt → error",
        code in (400, 404, 422, 502),
        f"got {code}",
    )

    # very long package name
    code, d = check(client, "npm", "a" * 500)
    report(
        "500-char package name → error",
        code in (400, 404, 422, 502),
        f"got {code}",
    )

    # unicode package name
    code, d = check(client, "npm", "pàckage-名前")
    report(
        "unicode package name → error",
        code in (400, 404, 422, 502),
        f"got {code}",
    )

    # ── 17. response structure validation ────────────────────
    section("17. response structure validation")

    code, d = check(client, "npm", "express")
    required_fields = ["decision", "risk_score", "package", "reasons",
                       "vulnerabilities", "recommended_action", "data_freshness"]
    all_present = all(f in d for f in required_fields)
    report(
        "CheckResponse has all required fields",
        all_present,
        f"missing={[f for f in required_fields if f not in d]}",
    )

    pkg_ref = d.get("package", {})
    pkg_fields = ["ecosystem", "name", "version", "exists"]
    all_pkg = all(f in pkg_ref for f in pkg_fields)
    report(
        "PackageRef has all required fields",
        all_pkg,
        f"missing={[f for f in pkg_fields if f not in pkg_ref]}",
    )

    freshness = d.get("data_freshness", {})
    report(
        "data_freshness has timestamps",
        "registry_checked_at" in freshness and "vulnerabilities_checked_at" in freshness,
    )

    # ── 18. performance sanity check ─────────────────────────
    section("18. performance sanity check")

    start = time.time()
    code, d = check(client, "npm", "express")
    elapsed = time.time() - start
    report(
        "single check completes in <15s",
        code == 200 and elapsed < 15,
        f"took {elapsed:.2f}s",
    )

    start = time.time()
    r = client.post("/v1/check/batch", json={
        "packages": [
            {"ecosystem": "npm", "package": "express"},
            {"ecosystem": "npm", "package": "react"},
            {"ecosystem": "pypi", "package": "flask"},
        ],
    })
    elapsed = time.time() - start
    report(
        "batch of 3 completes in <30s",
        r.status_code == 200 and elapsed < 30,
        f"took {elapsed:.2f}s",
    )

    # -- summary ----------------------------------------------
    total = PASS + FAIL
    print(f"\n{'=' * 60}")
    print(f"  results: {PASS}/{total} passed, {FAIL} failed")
    print(f"{'=' * 60}\n")

    sys.exit(1 if FAIL > 0 else 0)


if __name__ == "__main__":
    main()
