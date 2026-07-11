from abc import ABC, abstractmethod

import httpx

from app.schemas import PackageMetadata, VersionInfo


class BaseProvider(ABC):
    @property
    @abstractmethod
    def ecosystem(self) -> str:
        """return the ecosystem name."""
        pass

    @abstractmethod
    def normalize_name(self, name: str) -> str:
        """normalize a package name for ecosystem comparison."""
        pass

    @abstractmethod
    async def fetch_metadata(self, client: httpx.AsyncClient, name: str) -> PackageMetadata:
        """fetch all metadata for a package from registry."""
        pass

    @abstractmethod
    async def fetch_versions(self, client: httpx.AsyncClient, name: str) -> list[VersionInfo]:
        """fetch all versions for a package from registry."""
        pass

    @abstractmethod
    async def fetch_version_details(
        self, client: httpx.AsyncClient, name: str, version: str
    ) -> dict:
        """fetch specific version details from registry."""
        pass
