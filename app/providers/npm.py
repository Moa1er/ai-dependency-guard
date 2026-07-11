from datetime import UTC, datetime

import httpx
from fastapi import HTTPException, status

from app.providers.base import BaseProvider
from app.schemas import PackageMetadata, VersionInfo


class NpmProvider(BaseProvider):
    @property
    def ecosystem(self) -> str:
        return "npm"

    def normalize_name(self, name: str) -> str:
        # npm package names are trimmed
        return name.strip()

    async def fetch_metadata(self, client: httpx.AsyncClient, name: str) -> PackageMetadata:
        url = f"https://registry.npmjs.org/{self.normalize_name(name)}"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach npm registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"package '{name}' not found in npm registry",
            )
        response.raise_for_status()
        raw = response.json()

        latest = raw.get("dist-tags", {}).get("latest")
        latest_ver_data = raw.get("versions", {}).get(latest, {}) if latest else {}

        # parse license
        license_val = raw.get("license")
        if not license_val and latest_ver_data:
            license_val = latest_ver_data.get("license")
        if isinstance(license_val, dict):
            license_val = license_val.get("type")

        # parse repo url
        repo_data = raw.get("repository") or latest_ver_data.get("repository")
        repo_url = None
        if isinstance(repo_data, dict):
            repo_url = repo_data.get("url")
        elif isinstance(repo_data, str):
            repo_url = repo_data

        if repo_url:
            if repo_url.startswith("git+"):
                repo_url = repo_url[4:]
            if repo_url.endswith(".git"):
                repo_url = repo_url[:-4]
            if repo_url.startswith("git://"):
                repo_url = "https://" + repo_url[6:]
            if repo_url.startswith("ssh://git@"):
                repo_url = "https://" + repo_url[10:]
            if repo_url.startswith("github:"):
                repo_url = "https://github.com/" + repo_url[7:]
            elif "/" in repo_url and not repo_url.startswith("http"):
                repo_url = f"https://github.com/{repo_url}"

        # parse author
        author_data = raw.get("author") or latest_ver_data.get("author")
        author_name = None
        if isinstance(author_data, dict):
            author_name = author_data.get("name")
        elif isinstance(author_data, str):
            author_name = author_data

        # parse timestamps
        times = raw.get("time", {})
        created_str = times.get("created")
        modified_str = times.get("modified")

        first_pub = None
        if created_str:
            first_pub = datetime.fromisoformat(created_str.replace("Z", "+00:00"))

        last_pub = None
        if modified_str:
            last_pub = datetime.fromisoformat(modified_str.replace("Z", "+00:00"))

        deprecated = False
        if latest_ver_data:
            deprecated = "deprecated" in latest_ver_data

        return PackageMetadata(
            name=raw.get("name", name),
            ecosystem=self.ecosystem,
            latest_version=latest,
            description=raw.get("description") or latest_ver_data.get("description"),
            homepage=raw.get("homepage") or latest_ver_data.get("homepage"),
            repository_url=repo_url,
            license=license_val,
            author=author_name,
            first_published_at=first_pub,
            last_published_at=last_pub,
            deprecated=deprecated,
        )

    async def fetch_versions(self, client: httpx.AsyncClient, name: str) -> list[VersionInfo]:
        url = f"https://registry.npmjs.org/{self.normalize_name(name)}"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach npm registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"package '{name}' not found in npm registry",
            )
        response.raise_for_status()
        raw = response.json()

        versions_dict = raw.get("versions", {})
        times = raw.get("time", {})

        versions = []
        for ver_str, ver_data in versions_dict.items():
            ver_time_str = times.get(ver_str)
            pub_at = None
            if ver_time_str:
                pub_at = datetime.fromisoformat(ver_time_str.replace("Z", "+00:00"))

            deprecated = "deprecated" in ver_data
            versions.append(
                VersionInfo(
                    version=ver_str, published_at=pub_at, deprecated=deprecated, yanked=False
                )
            )

        versions.sort(key=lambda x: x.published_at or datetime.min.replace(tzinfo=UTC))
        return versions

    async def fetch_version_details(
        self, client: httpx.AsyncClient, name: str, version: str
    ) -> dict:
        url = f"https://registry.npmjs.org/{self.normalize_name(name)}/{version}"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach npm registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"version '{version}' of package '{name}' not found in npm registry",
            )
        response.raise_for_status()
        return response.json()
