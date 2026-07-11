from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field, field_validator


class DecisionType(StrEnum):
    allow = "allow"
    warn = "warn"
    block = "block"
    unknown = "unknown"


class ReasonSeverity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class Reason(BaseModel):
    code: str
    severity: ReasonSeverity
    message: str


class SimilarPackage(BaseModel):
    name: str
    similarity: float


class Vulnerability(BaseModel):
    id: str
    summary: str | None = None
    details: str | None = None
    modified: str | None = None
    published: str | None = None
    aliases: list[str] = Field(default_factory=list)


class PackageRef(BaseModel):
    ecosystem: str
    name: str
    version: str | None = None
    exists: bool = False


class DataFreshness(BaseModel):
    registry_checked_at: datetime
    vulnerabilities_checked_at: datetime


class Policy(BaseModel):
    block_known_vulnerabilities: bool = True
    block_unapproved_licenses: bool = True
    minimum_package_age_days: int = 30
    maximum_risk_score: int = 60
    approved_licenses: list[str] | None = None


class CheckRequest(BaseModel):
    ecosystem: str
    package: str
    version: str | None = None
    policy: Policy = Field(default_factory=Policy)

    @field_validator("package")
    @classmethod
    def validate_package_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("package name cannot be empty")
        if len(v) > 214:
            raise ValueError("package name is too long")
        import re
        if v.startswith("@"):
            if not re.match(r"^@[a-zA-Z0-9-_.]+/[a-zA-Z0-9-_.]+$", v):
                raise ValueError("invalid scoped package name format")
        else:
            if not re.match(r"^[a-zA-Z0-9-_.]+$", v):
                raise ValueError("package name contains invalid characters")
        if ".." in v:
            raise ValueError("package name cannot contain path traversal")
        return v


class CheckResponse(BaseModel):
    decision: DecisionType
    risk_score: int
    package: PackageRef
    reasons: list[Reason] = Field(default_factory=list)
    similar_packages: list[SimilarPackage] = Field(default_factory=list)
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    recommended_action: str
    data_freshness: DataFreshness


class BatchCheckRequest(BaseModel):
    packages: list[CheckRequest]
    policy: Policy = Field(default_factory=Policy)


class BatchCheckResponse(BaseModel):
    results: list[CheckResponse]


class PackageMetadata(BaseModel):
    name: str
    ecosystem: str
    latest_version: str | None = None
    description: str | None = None
    homepage: str | None = None
    repository_url: str | None = None
    license: str | None = None
    author: str | None = None
    first_published_at: datetime | None = None
    last_published_at: datetime | None = None
    deprecated: bool = False


class VersionInfo(BaseModel):
    version: str
    published_at: datetime | None = None
    deprecated: bool = False
    yanked: bool = False


class PackageVersionsResponse(BaseModel):
    package: str
    ecosystem: str
    versions: list[VersionInfo]


class PackageVulnerabilitiesResponse(BaseModel):
    package: str
    ecosystem: str
    version: str
    vulnerabilities: list[Vulnerability]


class SimilarNamesResponse(BaseModel):
    package: str
    ecosystem: str
    similar_packages: list[SimilarPackage]


class RecommendedVersionResponse(BaseModel):
    package: str
    ecosystem: str
    recommended_version: str | None = None
    reason: str


class TriggeredRule(BaseModel):
    code: str
    message: str


class PolicyEvaluationResponse(BaseModel):
    decision: DecisionType
    triggered_rules: list[TriggeredRule]


class PolicyEvaluationRequest(BaseModel):
    check_result: CheckResponse
    policy: Policy = Field(default_factory=Policy)


class SourcesStatusResponse(BaseModel):
    status: str
    sources: dict[str, str]
