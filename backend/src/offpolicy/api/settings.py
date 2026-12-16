"""Typed, validated settings. Every value has a local default — the API boots with zero secrets (I11)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[4]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=REPO_ROOT / ".env", env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True
    )

    env: str = "development"
    api_host: str = "0.0.0.0"  # noqa: S104 — dev server; bind is configurable
    api_port: int = 8787
    cors_origins: list[str] = ["http://localhost:5173"]

    database_url: str = f"sqlite:///{REPO_ROOT / '.storage' / 'offpolicy.db'}"
    database_auth_token: str | None = None

    storage_local_dir: Path = REPO_ROOT / ".storage"
    r2_account_id: str | None = None
    r2_access_key_id: str | None = None
    r2_secret_access_key: str | None = None
    r2_bucket: str | None = None

    evidence_signing_key: str | None = None
    offpolicy_ed25519_private_key_b64: str | None = None
    offpolicy_judge_access_code: str | None = None

    llm_provider: str | None = None
    gemini_api_key: str | None = None
    openrouter_api_key: str | None = None
    openai_api_key: str | None = None
    mistral_api_key: str | None = None
    mistral_base_url: str | None = None
    mistral_model: str | None = None
    nebius_api_key: str | None = None
    nebius_base_url: str | None = None
    nebius_model: str | None = None
    llm_max_concurrency: int = 2
    llm_fixture_dir: str | None = None
    llm_record_fixtures: bool = False

    white_circle_api_key: str | None = None
    white_circle_base_url: str | None = None
    white_circle_environment_id: str | None = None
    white_circle_max_batch: int = 10
    white_circle_concurrency: int = 1

    judge_demo_token_budget: int = 200_000
    judge_demo_rate_limit_per_min: int = 30

    @property
    def white_circle_enabled(self) -> bool:
        return bool(self.white_circle_api_key and self.white_circle_environment_id)

    @property
    def r2_enabled(self) -> bool:
        return all((self.r2_account_id, self.r2_access_key_id, self.r2_secret_access_key, self.r2_bucket))


@lru_cache
def get_settings() -> Settings:
    return Settings()
