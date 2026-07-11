from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    REDIS_URL: str | None = None
    CACHE_TTL_SECONDS: int = 6 * 60 * 60  # default to 6 hours
    HTTP_TIMEOUT_SECONDS: float = 15.0
    ENABLE_ORIGIN_PROTECTION: bool = False
    ORIGIN_SECRET: str = "replace-with-a-long-random-secret"
    ORIGIN_HEADER: str = "X-Dependency-Preflight-Secret"
    LOG_LEVEL: str = "INFO"


settings = Settings()
