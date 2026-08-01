"""Configuration model for Apate."""

from __future__ import annotations

import os
from pathlib import Path

try:
    import tomllib
except ImportError:
    import tomli as tomllib  # type: ignore[no-redef]

from pydantic import BaseModel, Field

from .targets import AGGRESSOR_TARGETS, MONITOR_PROBE_TARGETS, WAF_TRIGGER_TARGETS


class ProbeTarget(BaseModel):
    """A URL to probe for captcha/block detection."""

    url: str
    expected_status: int = 200
    expected_content: str = ""


class GeneralConfig(BaseModel):
    """General runtime configuration."""

    inflate_duration_seconds: int = Field(default=3600, ge=1)
    max_concurrency: int = Field(default=20, ge=1)


class AggressorConfig(BaseModel):
    """HTTP aggression module configuration."""

    enabled: bool = True
    requests_per_second: float = Field(default=10.0, ge=0.1)
    targets: list[str] = Field(default_factory=lambda: list(AGGRESSOR_TARGETS))
    user_agent: str = ""


class WafTriggerConfig(BaseModel):
    """WAF trigger module configuration."""

    enabled: bool = True
    requests_per_minute: int = Field(default=20, ge=1)
    targets: list[str] = Field(default_factory=lambda: list(WAF_TRIGGER_TARGETS))
    payload_categories: list[str] = Field(
        default_factory=lambda: [
            "sqli",
            "xss",
            "path_traversal",
            "cmd_injection",
            "scanner_paths",
        ]
    )


class PortKnockerConfig(BaseModel):
    """Port knocking module configuration."""

    enabled: bool = True
    ports: list[int] = Field(
        default_factory=lambda: [
            22, 23, 25, 53, 80, 443, 445, 1433, 3306, 3389,
            5432, 6379, 8080, 8443, 9200, 11211, 27017,
        ]
    )
    target_ranges: list[str] = Field(
        default_factory=lambda: [
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
        ]
    )
    knocks_per_minute: int = Field(default=30, ge=1)
    connect_timeout_seconds: float = Field(default=2.0, ge=0.1)


class CheckerConfig(BaseModel):
    """IP reputation checker configuration."""

    enabled: bool = True
    abuseipdb_key: str = ""
    poll_interval_seconds: int = Field(default=300, ge=10)
    dnsbl_zones: list[str] = Field(
        default_factory=lambda: [
            "zen.spamhaus.org",
            "b.barracudacentral.org",
            "bl.spamcop.net",
            "dnsbl.sorbs.net",
            "all.s5h.net",
            "ubl.unsubscore.com",
        ]
    )


class MonitorConfig(BaseModel):
    """Captcha/block monitor configuration."""

    enabled: bool = True
    probe_targets: list[ProbeTarget] = Field(
        default_factory=lambda: [ProbeTarget(**t) for t in MONITOR_PROBE_TARGETS]
    )
    probe_interval_seconds: int = Field(default=60, ge=5)


class OutputConfig(BaseModel):
    """Output configuration."""

    log_file: str = "apate.log"
    report_file: str = "apate_report.json"
    json_lines: bool = False


class Config(BaseModel):
    """Top-level Apate configuration."""

    general: GeneralConfig = Field(default_factory=GeneralConfig)
    aggressor: AggressorConfig = Field(default_factory=AggressorConfig)
    waf_trigger: WafTriggerConfig = Field(default_factory=WafTriggerConfig)
    port_knocker: PortKnockerConfig = Field(default_factory=PortKnockerConfig)
    checker: CheckerConfig = Field(default_factory=CheckerConfig)
    monitor: MonitorConfig = Field(default_factory=MonitorConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)

    @classmethod
    def from_toml(cls, path: str | Path) -> Config:
        """Load configuration from a TOML file, with env var overrides.

        Env overrides:
            APATE_ABUSEIPDB_KEY → checker.abuseipdb_key
        """
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {path}")

        with open(path, "rb") as f:
            data = tomllib.load(f)

        # Apply env var overrides
        if abuseipdb_key := os.environ.get("APATE_ABUSEIPDB_KEY"):
            data.setdefault("checker", {})
            data["checker"]["abuseipdb_key"] = abuseipdb_key

        return cls(**data)
