from app.providers.base import BaseProvider
from app.providers.npm import NpmProvider
from app.providers.pypi import PypiProvider
from app.providers.cargo import CargoProvider
from app.providers.nuget import NugetProvider
from app.providers.maven import MavenProvider
from app.providers.go import GoProvider


class ProviderRegistry:
    def __init__(self) -> None:
        self._providers: dict[str, BaseProvider] = {}

    def register(self, provider: BaseProvider) -> None:
        # registers an ecosystem provider
        self._providers[provider.ecosystem.lower()] = provider

    def get(self, ecosystem: str) -> BaseProvider | None:
        # returns the provider for the given ecosystem
        return self._providers.get(ecosystem.lower())

    def list_ecosystems(self) -> list[str]:
        # returns list of registered ecosystems
        return list(self._providers.keys())


registry = ProviderRegistry()
registry.register(NpmProvider())
registry.register(PypiProvider())
registry.register(CargoProvider())
registry.register(NugetProvider())
registry.register(MavenProvider())
registry.register(GoProvider())
