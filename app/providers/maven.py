from datetime import UTC, datetime
import xml.etree.ElementTree as ET
import httpx
from fastapi import HTTPException, status

from app.providers.base import BaseProvider
from app.schemas import PackageMetadata, VersionInfo


class MavenProvider(BaseProvider):
    @property
    def ecosystem(self) -> str:
        return "maven"

    def normalize_name(self, name: str) -> str:
        # maven names must be groupId:artifactId. Case is typically preserved but we trim whitespace.
        return name.strip()

    def _split_name(self, name: str) -> tuple[str, str]:
        parts = name.split(":")
        if len(parts) != 2:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="maven package name must be in the format 'groupId:artifactId'",
            )
        return parts[0].strip(), parts[1].strip()

    async def fetch_metadata(self, client: httpx.AsyncClient, name: str) -> PackageMetadata:
        groupId, artifactId = self._split_name(name)
        # 1. fetch all versions from search api to get latest version and dates
        url = f"https://search.maven.org/solrsearch/select?q=g:{groupId}+AND+a:{artifactId}&core=gav&rows=200&wt=json"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach maven search api: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"maven package '{name}' not found",
            )
        response.raise_for_status()
        raw = response.json()
        docs = raw.get("response", {}).get("docs", [])
        if not docs:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"maven package '{name}' has no search documents",
            )

        # sort by timestamp to find latest GAV entry
        docs_sorted = sorted(docs, key=lambda x: x.get("timestamp", 0))
        latest_doc = docs_sorted[-1]
        latest_version = latest_doc.get("v")

        # calculate first/last pub times
        pub_dates = []
        for doc in docs:
            ts = doc.get("timestamp")
            if ts:
                dt = datetime.fromtimestamp(ts / 1000.0, UTC)
                pub_dates.append(dt)

        first_pub = min(pub_dates) if pub_dates else None
        latest_pub = max(pub_dates) if pub_dates else None

        # 2. fetch POM file for latest version to extract license/description/homepage
        desc, homepage, license_str = None, None, None
        if latest_version:
            group_path = groupId.replace(".", "/")
            pom_url = f"https://repo1.maven.org/maven2/{group_path}/{artifactId}/{latest_version}/{artifactId}-{latest_version}.pom"
            try:
                pom_res = await client.get(pom_url)
                if pom_res.status_code == 200:
                    root = ET.fromstring(pom_res.text)
                    # strip namespaces for simple querying
                    for el in root.iter():
                        el.tag = el.tag.split("}")[-1]
                    desc = root.findtext(".//description")
                    homepage = root.findtext(".//url")
                    license_str = root.findtext(".//licenses/license/name")

                    # try parent POM if metadata is missing
                    parent_el = root.find(".//parent")
                    if parent_el is not None and (not license_str or not desc or not homepage):
                        p_groupId = parent_el.findtext("groupId")
                        p_artifactId = parent_el.findtext("artifactId")
                        p_version = parent_el.findtext("version")
                        if p_groupId and p_artifactId and p_version:
                            p_group_path = p_groupId.replace(".", "/")
                            p_pom_url = f"https://repo1.maven.org/maven2/{p_group_path}/{p_artifactId}/{p_version}/{p_artifactId}-{p_version}.pom"
                            try:
                                p_pom_res = await client.get(p_pom_url)
                                if p_pom_res.status_code == 200:
                                    p_root = ET.fromstring(p_pom_res.text)
                                    for el in p_root.iter():
                                        el.tag = el.tag.split("}")[-1]
                                    if not license_str:
                                        license_str = p_root.findtext(".//licenses/license/name")
                                    if not desc:
                                        desc = p_root.findtext(".//description")
                                    if not homepage:
                                        homepage = p_root.findtext(".//url")
                            except Exception:
                                pass
            except Exception:
                # fall back if pom retrieval fails
                pass

        return PackageMetadata(
            name=name,
            ecosystem=self.ecosystem,
            latest_version=latest_version,
            description=desc,
            homepage=homepage,
            repository_url=None,
            license=license_str,
            author=None,
            first_published_at=first_pub,
            last_published_at=latest_pub,
            deprecated=False,
        )

    async def fetch_versions(self, client: httpx.AsyncClient, name: str) -> list[VersionInfo]:
        groupId, artifactId = self._split_name(name)
        url = f"https://search.maven.org/solrsearch/select?q=g:{groupId}+AND+a:{artifactId}&core=gav&rows=200&wt=json"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach maven search api: {exc}",
            ) from exc

        if response.status_code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"maven package '{name}' not found",
            )
        response.raise_for_status()
        raw = response.json()
        docs = raw.get("response", {}).get("docs", [])
        if not docs:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"maven package '{name}' has no versions",
            )

        versions = []
        for doc in docs:
            ver_str = doc.get("v")
            if not ver_str:
                continue
            pub_at = None
            ts = doc.get("timestamp")
            if ts:
                pub_at = datetime.fromtimestamp(ts / 1000.0, UTC)

            versions.append(
                VersionInfo(
                    version=ver_str,
                    published_at=pub_at,
                    deprecated=False,
                    yanked=False,
                )
            )

        versions.sort(key=lambda x: x.published_at or datetime.min.replace(tzinfo=UTC))
        return versions

    async def fetch_version_details(
        self, client: httpx.AsyncClient, name: str, version: str
    ) -> dict:
        groupId, artifactId = self._split_name(name)
        url = f"https://search.maven.org/solrsearch/select?q=g:{groupId}+AND+a:{artifactId}+AND+v:{version}&core=gav&wt=json"
        try:
            response = await client.get(url)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"failed to reach maven search api: {exc}",
            ) from exc

        response.raise_for_status()
        docs = response.json().get("response", {}).get("docs", [])
        if not docs:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"version '{version}' of maven package '{name}' not found",
            )
        return docs[0]
