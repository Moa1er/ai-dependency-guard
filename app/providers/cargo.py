from datetime import UTC, datetime
import httpx
from fastapi import HTTPException, status

from app.providers.base import BaseProvider
from app.schemas import PackageMetadata, VersionInfo


class CargoProvider(BaseProvider):
    @property
    def ecosystem(self) -> str:
        return "cargo"

    def normalize_name(self, name: str) -> str:
        return name.strip().lower().replace("_", "-")

    async def fetch_metadata(self, client: httpx.AsyncClient, name: str) -> PackageMetadata:
        url = f"https://crates.io/api/v1/crates/{self.normalize_name(name)}"
        headers = {"User-Agent": "ai-dependency-guard (contact@dependencyguard.dev)"}
        try:
            response = await client.get(url, headers=headers)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach crates.io registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"crate '{name}' not found in crates.io registry",
            )
        response.raise_for_status()
        raw = response.json()

        crate = raw.get("crate", {})
        versions = raw.get("versions", [])

        latest_version = crate.get("max_version") or (versions[0].get("num") if versions else None)

        first_pub = None
        latest_pub = None
        pub_dates = []

        for v in versions:
            created_str = v.get("created_at")
            if created_str:
                try:
                    dt = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
                    pub_dates.append(dt)
                    if v.get("num") == latest_version:
                        latest_pub = dt
                except ValueError:
                    pass

        if pub_dates:
            first_pub = min(pub_dates)
            if not latest_pub:
                latest_pub = max(pub_dates)

        # crates.io doesn't return license in the main crate info, but in the versions list
        license_str = None
        if versions:
            license_str = versions[0].get("license")

        return PackageMetadata(
            name=crate.get("name", name),
            ecosystem=self.ecosystem,
            latest_version=latest_version,
            description=crate.get("description"),
            homepage=crate.get("homepage"),
            repository_url=crate.get("repository"),
            license=license_str,
            author=None,
            first_published_at=first_pub,
            last_published_at=latest_pub,
            deprecated=False,
        )

    async def fetch_versions(self, client: httpx.AsyncClient, name: str) -> list[VersionInfo]:
        url = f"https://crates.io/api/v1/crates/{self.normalize_name(name)}"
        headers = {"User-Agent": "ai-dependency-guard (contact@dependencyguard.dev)"}
        try:
            response = await client.get(url, headers=headers)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach crates.io registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"crate '{name}' not found in crates.io registry",
            )
        response.raise_for_status()
        raw = response.json()

        versions_data = raw.get("versions", [])
        versions = []

        for v in versions_data:
            ver_str = v.get("num")
            if not ver_str:
                continue
            pub_at = None
            created_str = v.get("created_at")
            if created_str:
                try:
                    pub_at = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
                except ValueError:
                    pass
            yanked = v.get("yanked", False)
            versions.append(
                VersionInfo(
                    version=ver_str,
                    published_at=pub_at,
                    deprecated=yanked,
                    yanked=yanked,
                )
            )

        versions.sort(key=lambda x: x.published_at or datetime.min.replace(tzinfo=UTC))
        return versions

    async def fetch_version_details(
        self, client: httpx.AsyncClient, name: str, version: str
    ) -> dict:
        url = f"https://crates.io/api/v1/crates/{self.normalize_name(name)}"
        headers = {"User-Agent": "ai-dependency-guard (contact@dependencyguard.dev)"}
        try:
            response = await client.get(url, headers=headers)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach crates.io registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"crate '{name}' not found in crates.io registry",
            )
        response.raise_for_status()
        raw = response.json()

        for v in raw.get("versions", []):
            if v.get("num") == version:
                return v

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"version '{version}' of crate '{name}' not found",
        )
