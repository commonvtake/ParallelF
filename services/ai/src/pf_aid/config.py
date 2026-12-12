"""pf-aid configuration."""

from __future__ import annotations

from pydantic import Field, SecretStr

from pf_common.settings import HttpUrlStr, ServiceSettings


class Settings(ServiceSettings):
    """Settings read from ``PF_*`` environment variables."""

    http_port: int = Field(default=9006, ge=1, le=65535)

    database_url: str = Field(min_length=1)
    """pf-aid's own schema (``ai``), as the runtime role ``pf_ai``."""

    token_url: HttpUrlStr
    """Token endpoint for pf-aid's client-credentials grant."""
    client_id: str = "parallelf-aid"
    client_secret: SecretStr = Field(min_length=16)

    netguard_url: HttpUrlStr
    cloud_url: HttpUrlStr

    permissions_file: str = "/app/permissions.json"
    """The platform role model (pkg/authz/permissions.json)."""

    anthropic_api_key: SecretStr | None = None
    """Enables the Claude investigator; without it the offline investigator runs."""
    anthropic_base_url: HttpUrlStr = "https://api.anthropic.com"
    ai_model: str = "claude-sonnet-5-5"

    max_tool_calls: int = Field(default=15, ge=1, le=50)
    max_seconds: float = Field(default=120.0, ge=10, le=900)
    max_input_tokens: int = Field(default=200_000, ge=1000)
    max_output_tokens: int = Field(default=20_000, ge=100)
    daily_token_budget: int = Field(default=2_000_000, ge=0)
    """Model tokens (input + output) all investigations may use per UTC day; 0 means unlimited."""
