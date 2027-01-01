"""Configuration loading, defaults, and optional API-key handling."""

from __future__ import annotations

import copy
import os
import re
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "rate_limit": {"requests_per_second": 1.0},
    "concurrency": 5,
    "retries": {"count": 1, "backoff_seconds": 1.0},
    "timeouts": {
        "tool_seconds": 240,
        "http_seconds": 20,
        "smtp_seconds": 8,
    },
    "http": {
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "spoof_user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "max_download_mb": 25,
    },
    "api_keys": {
        "hibp": "",
        "shodan": "",
        "hunter": "",
        "github": "",
        "emailrep": "",
    },
    "tools": {
        "sherlock": "sherlock",
        "maigret": "maigret",
        "holehe": "holehe",
        "h8mail": "h8mail",
        "theHarvester": "theHarvester",
        "recon-ng": "recon-ng",
        "ghunt": "ghunt",
        "mosint": "mosint",
        "emailrep": "emailrep",
        "phoneinfoga": "phoneinfoga",
        "spiderfoot": "spiderfoot",
        "exiftool": "exiftool",
        "metagoofil": "metagoofil",
        "waybackpy": "waybackpy",
        "trufflehog": "trufflehog",
        "curl": "curl",
        "strings": "strings",
    },
    "username": {
        "maigret_timeout_seconds": 20,
        "max_hits": 60,
    },
    "profile_enrichment": {
        "enabled": True,
        "fallback_http": True,
        "max_hits": 60,
        "timeout_seconds": 25,
        "wait_until": "domcontentloaded",
    },
    "smtp_verify": {
        "enabled": True,
        "port": 25,
        "probe_catch_all": True,
        "from_domain": "",
    },
    "email_tools": {
        "holehe": True,
        "h8mail": True,
        "emailrep": True,
    },
    "google_dorks": {
        "enabled": True,
        "results_per_query": 8,
        "sleep_seconds": 1.0,
    },
    "domain": {
        "use_google": True,
        "use_recon_ng": True,
        "max_domains": 3,
        "sources": "google,bing,duckduckgo",
        "harvester_limit": 100,
    },
    "ghunt": {"enabled": True},
    "sites": {
        "download": True,
        "max_urls": 25,
        "wayback_enabled": True,
        "trufflehog_enabled": True,
    },
    "breach": {
        "mosint_enabled": True,
        "spiderfoot_enabled": True,
        "spiderfoot_timeout_seconds": 600,
        "spiderfoot_modules": [
            "sfp_accounts",
            "sfp_social",
            "sfp_whois",
            "sfp_dnsresolve",
            "sfp_shodan",
            "sfp_email",
        ],
    },
    "documents": {
        "enabled": True,
        "max_domains": 3,
        "metagoofil_limit": 25,
        "metagoofil_files": 10,
        "max_docs": 20,
        "max_pages": 40,
        "max_file_mb": 25,
    },
    "reverse_image": {
        "enabled": True,
        "engines": ["google_lens", "yandex"],
        "max_avatars": 5,
        "max_results": 10,
        "timeout_seconds": 30,
    },
}

KEY_ENV_VARS = {
    "hibp": "HIBP_API_KEY",
    "shodan": "SHODAN_API_KEY",
    "hunter": "HUNTER_API_KEY",
    "github": "GITHUB_TOKEN",
    "emailrep": "EMAILREP_API_KEY",
}

_PLACEHOLDER_RE = re.compile(
    r"^(?:<.*>|your[_\-\s]|changeme|change[_\-\s]?me|replace[_\-\s]?me|insert[_\-\s]|xxx+|placeholder$|none$|null$)",
    re.IGNORECASE,
)


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Return base with override merged recursively without mutating inputs."""
    merged = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _is_missing(value: Any) -> bool:
    if value is None:
        return True
    text = str(value).strip()
    return not text or bool(_PLACEHOLDER_RE.match(text))


class Config:
    """Dot-path access over the merged YAML configuration."""

    def __init__(self, data: dict[str, Any]):
        self.data = data

    def get(self, path: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in path.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def tool(self, name: str) -> str:
        return str(self.get(f"tools.{name}", name))

    def api_key(self, name: str) -> str:
        """Env var wins; placeholder values from YAML count as missing."""
        env_name = KEY_ENV_VARS.get(name)
        if env_name and os.environ.get(env_name):
            value = os.environ[env_name].strip()
            if not _is_missing(value):
                return value
        value = self.get(f"api_keys.{name}", "")
        return "" if _is_missing(value) else str(value).strip()

    def env_with_keys(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        for name, env_name in KEY_ENV_VARS.items():
            value = self.api_key(name)
            if value:
                env[env_name] = value
        if extra:
            env.update({k: v for k, v in extra.items() if v is not None})
        return env


def load_config(path: str | Path | None = None) -> Config:
    override: dict[str, Any] = {}
    if path:
        config_path = Path(path)
        if not config_path.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ValueError("config.yaml must contain a YAML mapping")
        override = loaded
    data = deep_merge(DEFAULT_CONFIG, override)
    rps = float(data["rate_limit"]["requests_per_second"])
    if rps <= 0:
        raise ValueError("rate_limit.requests_per_second must be greater than 0")
    if int(data["concurrency"]) < 1:
        raise ValueError("concurrency must be at least 1")
    if int(data["retries"]["count"]) < 0:
        raise ValueError("retries.count cannot be negative")
    return Config(data)
