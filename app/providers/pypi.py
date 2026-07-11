from datetime import UTC, datetime

import httpx
from fastapi import HTTPException, status

from app.providers.base import BaseProvider
from app.schemas import PackageMetadata, VersionInfo


class PypiProvider(BaseProvider):
    @property
    def ecosystem(self) -> str:
        return "pypi"

    def normalize_name(self, name: str) -> str:
        # pypi package name normalization per pep 503
        return name.strip().lower().replace("_", "-").replace(".", "-")

    async def fetch_metadata(self, client: httpx.AsyncClient, name: str) -> PackageMetadata:
        url = f"https://pypi.org/pypi/{self.normalize_name(name)}/json"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach pypi registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"package '{name}' not found in pypi registry",
            )
        response.raise_for_status()
        raw = response.json()

        info = raw.get("info", {})
        latest_version = info.get("version")

        # extract repo url from project urls
        project_urls = info.get("project_urls") or {}
        repo_url = None
        for key in ["Source", "Repository", "Source Code", "Github", "Code"]:
            if key in project_urls:
                repo_url = project_urls[key]
                break
        if not repo_url:
            repo_url = info.get("home_page")

        if repo_url and not repo_url.startswith("http") and "/" in repo_url:
            repo_url = f"https://github.com/{repo_url}"

        # parse publish dates
        releases = raw.get("releases", {})
        pub_dates = []
        latest_pub = None

        for ver_str, files in releases.items():
            if not files:
                continue
            times = []
            for f in files:
                time_str = f.get("upload_time_iso_8601")
                if time_str:
                    times.append(datetime.fromisoformat(time_str.replace("Z", "+00:00")))
            if times:
                min_time = min(times)
                pub_dates.append(min_time)
                if ver_str == latest_version:
                    latest_pub = min_time

        first_pub = min(pub_dates) if pub_dates else None
        if not latest_pub and pub_dates:
            latest_pub = max(pub_dates)

        # check deprecated indicators in description
        summary = info.get("summary") or ""
        desc = info.get("description") or ""
        deprecated = (
            info.get("yanked", False)
            or "deprecated" in summary.lower()
            or "deprecated" in desc.lower()
        )

        return PackageMetadata(
            name=info.get("name", name),
            ecosystem=self.ecosystem,
            latest_version=latest_version,
            description=summary,
            homepage=info.get("home_page"),
            repository_url=repo_url,
            license=info.get("license") or info.get("license_expression"),
            author=info.get("author"),
            first_published_at=first_pub,
            last_published_at=latest_pub,
            deprecated=deprecated,
        )

    async def fetch_versions(self, client: httpx.AsyncClient, name: str) -> list[VersionInfo]:
        url = f"https://pypi.org/pypi/{self.normalize_name(name)}/json"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach pypi registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"package '{name}' not found in pypi registry",
            )
        response.raise_for_status()
        raw = response.json()

        releases = raw.get("releases", {})
        versions = []

        for ver_str, files in releases.items():
            pub_at = None
            yanked = False
            if files:
                times = []
                for f in files:
                    time_str = f.get("upload_time_iso_8601")
                    if time_str:
                        times.append(datetime.fromisoformat(time_str.replace("Z", "+00:00")))
                    if f.get("yanked"):
                        yanked = True
                if times:
                    pub_at = min(times)

            versions.append(
                VersionInfo(version=ver_str, published_at=pub_at, deprecated=yanked, yanked=yanked)
            )

        versions.sort(key=lambda x: x.published_at or datetime.min.replace(tzinfo=UTC))
        return versions

    async def fetch_version_details(
        self, client: httpx.AsyncClient, name: str, version: str
    ) -> dict:
        url = f"https://pypi.org/pypi/{self.normalize_name(name)}/{version}/json"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach pypi registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"version '{version}' of package '{name}' not found in pypi registry",
            )
        response.raise_for_status()
        return response.json()
