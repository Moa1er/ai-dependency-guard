from datetime import UTC, datetime
import httpx
from fastapi import HTTPException, status

from app.providers.base import BaseProvider
from app.schemas import PackageMetadata, VersionInfo


class NugetProvider(BaseProvider):
    @property
    def ecosystem(self) -> str:
        return "nuget"

    def normalize_name(self, name: str) -> str:
        return name.strip().lower()

    async def _fetch_registration_index(self, client: httpx.AsyncClient, name: str) -> dict:
        url = f"https://api.nuget.org/v3/registration5-semver1/{self.normalize_name(name)}/index.json"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach nuget registry: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"package '{name}' not found in nuget registry",
            )
        response.raise_for_status()
        return response.json()

    async def fetch_metadata(self, client: httpx.AsyncClient, name: str) -> PackageMetadata:
        raw = await self._fetch_registration_index(client, name)
        pages = raw.get("items", [])
        if not pages:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"package '{name}' has no catalog items",
            )

        # find the last package version entry to retrieve latest metadata
        last_page = pages[-1]
        page_items = last_page.get("items")
        if page_items is None:
            try:
                res = await client.get(last_page["@id"])
                res.raise_for_status()
                page_items = res.json().get("items", [])
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"failed to fetch nuget catalog page: {exc}",
                ) from exc

        if not page_items:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"package '{name}' has empty version list",
            )

        latest_item = page_items[-1]
        cat = latest_item.get("catalogEntry", {})
        latest_version = cat.get("version")

        # extract dates
        first_pub = None
        latest_pub = None
        pub_dates = []

        # Nuget catalog dates can be parsed
        for page in pages:
            items = page.get("items")
            if items is None:
                try:
                    res = await client.get(page["@id"])
                    res.raise_for_status()
                    items = res.json().get("items", [])
                except Exception:
                    items = []
            for item in items:
                c_entry = item.get("catalogEntry", {})
                pub_str = c_entry.get("published")
                if pub_str:
                    try:
                        dt = datetime.fromisoformat(pub_str.replace("Z", "+00:00"))
                        # exclude dummy dates like 1900-01-01 (nuget default for unlisted old versions)
                        if dt.year > 1901:
                            pub_dates.append(dt)
                            if c_entry.get("version") == latest_version:
                                latest_pub = dt
                    except ValueError:
                        pass

        if pub_dates:
            first_pub = min(pub_dates)
            if not latest_pub:
                latest_pub = max(pub_dates)

        return PackageMetadata(
            name=cat.get("id", name),
            ecosystem=self.ecosystem,
            latest_version=latest_version,
            description=cat.get("description"),
            homepage=cat.get("projectUrl"),
            repository_url=None,
            license=cat.get("licenseExpression") or cat.get("licenseUrl"),
            author=cat.get("authors"),
            first_published_at=first_pub,
            last_published_at=latest_pub,
            deprecated=False,
        )

    async def fetch_versions(self, client: httpx.AsyncClient, name: str) -> list[VersionInfo]:
        raw = await self._fetch_registration_index(client, name)
        pages = raw.get("items", [])
        versions = []

        for page in pages:
            items = page.get("items")
            if items is None:
                try:
                    res = await client.get(page["@id"])
                    res.raise_for_status()
                    items = res.json().get("items", [])
                except Exception as exc:
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=f"failed to fetch nuget catalog page: {exc}",
                    ) from exc
            for item in items:
                cat = item.get("catalogEntry", {})
                ver_str = cat.get("version")
                if not ver_str:
                    continue
                pub_at = None
                pub_str = cat.get("published")
                if pub_str:
                    try:
                        pub_at = datetime.fromisoformat(pub_str.replace("Z", "+00:00"))
                    except ValueError:
                        pass
                yanked = not item.get("listed", True)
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
        raw = await self._fetch_registration_index(client, name)
        pages = raw.get("items", [])

        for page in pages:
            items = page.get("items")
            if items is None:
                try:
                    res = await client.get(page["@id"])
                    res.raise_for_status()
                    items = res.json().get("items", [])
                except Exception:
                    items = []
            for item in items:
                cat = item.get("catalogEntry", {})
                if cat.get("version") == version:
                    return item

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"version '{version}' of nuget package '{name}' not found",
        )
