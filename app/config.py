from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    app_env: str = "development"
    api_token: str = ""
    auth_secret: str = ""
    auth_token_ttl_seconds: int = Field(default=3600, ge=300, le=86400)
    bootstrap_admin_username: str = ""
    bootstrap_admin_password: str = ""
    report_signing_private_key_path: str = ""
    audit_dir: str = "./data/audit"
    max_upload_mb: int = Field(default=25, ge=1, le=250)
    max_files: int = Field(default=5000, ge=1, le=20000)
    max_extracted_mb: int = Field(default=100, ge=1, le=1000)
    semgrep_bin: str = "semgrep"
    semgrep_config: str = "auto"
    semgrep_timeout_seconds: int = 120
    osv_api_url: str = "https://api.osv.dev/v1/query"
    osv_timeout_seconds: int = 15
    zap_baseline_bin: str = "zap-baseline.py"
    zap_timeout_seconds: int = 300
    zap_allowed_hosts: str = "localhost,127.0.0.1"
    docker_bin: str = "docker"
    patch_test_image: str = "cybernexus-patch-runner:latest"
    patch_timeout_seconds: int = 180
    openai_api_key: str = ""
    openai_model: str = "gpt-4.1-mini"
    openai_api_base_url: str = "https://api.openai.com/v1/chat/completions"

    @property
    def allowed_hosts(self) -> set[str]:
        return {h.strip().lower() for h in self.zap_allowed_hosts.split(",") if h.strip()}

@lru_cache
def get_settings() -> Settings:
    return Settings()
