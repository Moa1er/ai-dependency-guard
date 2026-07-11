# Dependency Preflight API

The security checkpoint for third-party dependencies selected by AI coding agents, CI/CD pipelines, and developer tools. Before installing a package or adding a dependency to a repository, query this API to evaluate installation risks and enforce custom security policies.

## Key Features

- **Authoritative Data Verification**: Queries official registries (npm and PyPI) and public security sources (OSV) in real time.
- **Typosquatting Detection**: Uses Levenshtein-based similarity matching against the top popular packages to catch typosquatting attempts.
- **Repository Spoofing Check**: Compares the package name with the associated GitHub repository name to detect hijacked or spoofed source links.
- **Lifecycle Script Scanner**: Detects dangerous install hooks (`preinstall`, `postinstall`, `install`) in npm versions.
- **Custom Policy Enforcement**: Allows clients to enforce policies on vulnerabilities, unapproved licenses, minimum package age, and maximum risk scores.
- **Zero-Fake Data Guarantee**: The API never returns dummy data or guesses results; it throws clean errors on failure and reports unknowns when registry data is unavailable.

## Supported Ecosystems

- **npm** (Node.js Package Manager)
- **PyPI** (Python Package Index / pip)
- **cargo** (Rust crates.io)
- **nuget** (.NET Package Manager)
- **maven** (Java Build Tool / dependency repository)
- **go** (Golang Modules)

---

## Quick Start

### 1. Preflight Check Request

```http
POST /v1/check
Content-Type: application/json

{
  "ecosystem": "npm",
  "package": "expresss",
  "version": "1.0.0",
  "policy": {
    "block_known_vulnerabilities": true,
    "block_unapproved_licenses": true,
    "minimum_package_age_days": 30,
    "maximum_risk_score": 60
  }
}
```

### 2. Preflight Check Response

```json
{
  "decision": "block",
  "risk_score": 92,
  "package": {
    "ecosystem": "npm",
    "name": "expresss",
    "version": "1.0.0",
    "exists": true
  },
  "reasons": [
    {
      "code": "POSSIBLE_TYPOSQUAT",
      "severity": "critical",
      "message": "The package name is very similar to the popular package 'express'."
    },
    {
      "code": "RECENTLY_PUBLISHED",
      "severity": "high",
      "message": "The package was first published two days ago."
    }
  ],
  "similar_packages": [
    {
      "name": "express",
      "similarity": 0.94
    }
  ],
  "vulnerabilities": [],
  "recommended_action": "Do not install until the package identity has been manually verified.",
  "data_freshness": {
    "registry_checked_at": "2026-07-11T10:00:00Z",
    "vulnerabilities_checked_at": "2026-07-11T10:00:00Z"
  }
}
```

---

## Endpoints Reference

```text
POST /v1/check                          # analyze installation risks for a package version
POST /v1/check/batch                    # run preflight checks on multiple packages in parallel

GET  /v1/packages/{eco}/{name}           # retrieve package metadata and timestamps
GET  /v1/packages/{eco}/{name}/versions  # list all released versions and status
GET  /v1/packages/{eco}/{name}/{ver}/vulnerabilities  # get raw OSV vulnerabilities
GET  /v1/packages/{eco}/{name}/similar-names          # check similar popular packages
GET  /v1/packages/{eco}/{name}/recommended-version    # suggest a clean or recommended release

POST /v1/policies/evaluate              # evaluate past check results against custom policies
GET  /v1/sources/status                 # check health of external upstream sources
```

For authentication details, interactive testing, and parameter schemas, import the `/openapi.json` contract directly into your RapidAPI hub interface.
