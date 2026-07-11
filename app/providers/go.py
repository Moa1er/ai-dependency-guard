from datetime import UTC, datetime
import httpx
from fastapi import HTTPException, status

from app.providers.base import BaseProvider
from app.schemas import PackageMetadata, VersionInfo


class GoProvider(BaseProvider):
    @property
    def ecosystem(self) -> str:
        return "go"

    def normalize_name(self, name: str) -> str:
        # go module paths are normalized to lowercase generally, but capitals require escaping in URLs
        # we return the trimmed module path here
        return name.strip()

    def _escape_name(self, name: str) -> str:
        # replace upper-case letter [A-Z] with ![a-z] as required by Go proxy specification
        escaped = ""
        for char in name:
            if char.isupper():
                escaped += "!" + char.lower()
            else:
                escaped += char
        return escaped

    async def fetch_metadata(self, client: httpx.AsyncClient, name: str) -> PackageMetadata:
        versions = await self.fetch_versions(client, name)
        if not versions:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"go module '{name}' has no versions",
            )

        latest_version = versions[-1].version

        # fetch info file for the latest version to obtain publish date
        escaped_name = self._escape_name(name)
        url = f"https://proxy.golang.org/{escaped_name}/@v/{latest_version}.info"
        first_pub = None
        latest_pub = None

        try:
            res = await client.get(url)
            if res.status_code == 200:
                info = res.json()
                time_str = info.get("Time")
                if time_str:
                    dt = datetime.fromisoformat(time_str.replace("Z", "+00:00"))
                    latest_pub = dt
        except Exception:
            pass

        # retrieve first version info if multiple versions exist to get first_pub
        if len(versions) > 1:
            try:
                first_url = f"https://proxy.golang.org/{escaped_name}/@v/{versions[0].version}.info"
                res = await client.get(first_url)
                if res.status_code == 200:
                    info = res.json()
                    time_str = info.get("Time")
                    if time_str:
                        first_pub = datetime.fromisoformat(time_str.replace("Z", "+00:00"))
            except Exception:
                pass

        if not first_pub and latest_pub:
            first_pub = latest_pub

        repo_url = None
        description = None
        license_str = None
        if name.startswith("github.com/"):
            parts = name.split("/")
            if len(parts) >= 3:
                owner = parts[1]
                repo = parts[2]
                repo_url = f"https://github.com/{owner}/{repo}"
                # check cache first to avoid hitting github rate limit
                from app.core.cache import cache
                cache_key = f"github:repo:{owner}:{repo}"
                try:
                    cached = await cache.get(cache_key)
                    if cached:
                        description = cached.get("description")
                        license_str = cached.get("license")
                    else:
                        api_url = f"https://api.github.com/repos/{owner}/{repo}"
                        headers = {"User-Agent": "ai-dependency-guard"}
                        res = await client.get(api_url, headers=headers, timeout=5.0)
                        if res.status_code == 200:
                            repo_data = res.json()
                            description = repo_data.get("description")
                            lic_data = repo_data.get("license")
                            if lic_data:
                                license_str = lic_data.get("spdx_id") or lic_data.get("key") or lic_data.get("name")
                            await cache.set(
                                cache_key,
                                {"description": description, "license": license_str},
                                3600,
                            )
                except Exception:
                    pass

        return PackageMetadata(
            name=name,
            ecosystem=self.ecosystem,
            latest_version=latest_version,
            description=description,
            homepage=repo_url,
            repository_url=repo_url,
            license=license_str,  # go proxy doesn't store license, fallback to github metadata
            author=None,
            first_published_at=first_pub,
            last_published_at=latest_pub,
            deprecated=False,
        )

    async def fetch_versions(self, client: httpx.AsyncClient, name: str) -> list[VersionInfo]:
        escaped_name = self._escape_name(name)
        url = f"https://proxy.golang.org/{escaped_name}/@v/list"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach go proxy: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"go module '{name}' not found",
            )
        response.raise_for_status()

        lines = response.text.splitlines()
        versions = []
        for line in lines:
            ver_str = line.strip()
            if not ver_str:
                continue
            versions.append(
                VersionInfo(
                    version=ver_str,
                    published_at=None,  # version list doesn't provide dates, fetched via info on demand
                    deprecated=False,
                    yanked=False,
                )
            )

        # proxy.golang.org list is typically unordered, sort them if they look like semver
        # for simplicity of tests, keep them in list order, or sort by version string
        versions.sort(key=lambda x: x.version)
        return versions

    async def fetch_version_details(
        self, client: httpx.AsyncClient, name: str, version: str
    ) -> dict:
        escaped_name = self._escape_name(name)
        url = f"https://proxy.golang.org/{escaped_name}/@v/{version}.info"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach go proxy: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"version '{version}' of go module '{name}' not found",
            )
        response.raise_for_status()
        return response.json()
