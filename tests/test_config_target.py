"""Tests for config loading, API-key placeholder handling, and target.json validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from osint.config import Config, DEFAULT_CONFIG, deep_merge, load_config
from osint.target import load_target


def test_defaults_and_nested_override_merge():
    cfg = load_config(None)
    assert cfg.tool("sherlock") == "sherlock"
    assert cfg.get("rate_limit.requests_per_second") == 1.0
    assert cfg.get("does.not.exist", "fallback") == "fallback"

    merged = deep_merge(DEFAULT_CONFIG, {"rate_limit": {"requests_per_second": 2.5}, "tools": {"sherlock": "/opt/sherlock"}})
    assert merged["rate_limit"]["requests_per_second"] == 2.5
    assert merged["rate_limit"] and "requests_per_second" in merged["rate_limit"]
    # Unrelated nested defaults survive the merge, and the base dict is not mutated.
    assert merged["concurrency"] == DEFAULT_CONFIG["concurrency"]
    assert DEFAULT_CONFIG["rate_limit"]["requests_per_second"] == 1.0


def test_load_config_from_yaml_file(tmp_path: Path):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"retries": {"count": 3}, "api_keys": {"hibp": "real-key"}}), encoding="utf-8")
    cfg = load_config(path)
    assert cfg.get("retries.count") == 3
    assert cfg.get("retries.backoff_seconds") == 1.0
    assert cfg.api_key("hibp") == "real-key"


def test_load_config_validation_errors(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.yaml")

    bad_mapping = tmp_path / "list.yaml"
    bad_mapping.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        load_config(bad_mapping)

    for body in (
        {"rate_limit": {"requests_per_second": 0}},
        {"concurrency": 0},
        {"retries": {"count": -1}},
    ):
        path = tmp_path / "bad.yaml"
        path.write_text(yaml.safe_dump(body), encoding="utf-8")
        with pytest.raises(ValueError):
            load_config(path)

    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_config(empty).tool("sherlock") == "sherlock"


@pytest.mark.parametrize(
    "placeholder",
    ["", None, "<your-hibp-api-key>", "YOUR_KEY", "changeme", "replace-me", "xxx", "placeholder", "none", "null", "  "],
)
def test_placeholder_api_keys_are_treated_as_missing(placeholder, monkeypatch):
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    cfg = Config(deep_merge(DEFAULT_CONFIG, {"api_keys": {"hibp": placeholder}}))
    assert cfg.api_key("hibp") == ""


def test_real_api_key_and_env_override(monkeypatch):
    cfg = Config(deep_merge(DEFAULT_CONFIG, {"api_keys": {"hibp": "yaml-key", "shodan": "<placeholder>"}}))
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    assert cfg.api_key("hibp") == "yaml-key"
    assert cfg.api_key("shodan") == ""

    monkeypatch.setenv("HIBP_API_KEY", "env-key")
    monkeypatch.setenv("SHODAN_API_KEY", "env-shodan")
    assert cfg.api_key("hibp") == "env-key"
    assert cfg.api_key("shodan") == "env-shodan"
    env = cfg.env_with_keys({"EXTRA": "1"})
    assert env["HIBP_API_KEY"] == "env-key" and env["EXTRA"] == "1"


def test_load_target_normalizes_and_dedupes(tmp_path: Path):
    path = tmp_path / "target.json"
    path.write_text(
        json.dumps(
            {
                "full_name": "  Ada Lovelace Example ",
                "known_emails": ["Ada@Example.com", "ada@example.com", " "],
                "known_usernames": "@ada_example",
                "known_phones": "+1 415 555 0100",
                "known_urls": ["example.com/page.html", "https://example.com/page.html"],
                "city": None,
                "employer": "Analytical Engines Ltd",
                "dob": "1990-12-10",
            }
        ),
        encoding="utf-8",
    )
    target = load_target(path)
    assert target.full_name == "Ada Lovelace Example"
    assert target.known_emails == ["ada@example.com"]
    assert target.known_usernames == ["ada_example"]
    assert target.known_phones == ["+1 415 555 0100"]
    assert target.known_urls == ["https://example.com/page.html"]
    assert target.city is None
    assert target.primary_email == "ada@example.com"
    assert target.raw["full_name"] == "  Ada Lovelace Example "


def test_load_target_rejects_invalid_inputs(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_target(tmp_path / "missing.json")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_target(bad_json)

    not_object = tmp_path / "list.json"
    not_object.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_target(not_object)

    no_actionable = tmp_path / "emptyish.json"
    no_actionable.write_text(json.dumps({"full_name": None, "city": "London", "known_emails": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="actionable"):
        load_target(no_actionable)

    bad_type = tmp_path / "badtype.json"
    bad_type.write_text(json.dumps({"known_emails": 12345}), encoding="utf-8")
    with pytest.raises(ValueError, match="known_emails"):
        load_target(bad_type)

    single_name = tmp_path / "name.json"
    single_name.write_text(json.dumps({"full_name": "Ada"}), encoding="utf-8")
    assert load_target(single_name).full_name == "Ada"
