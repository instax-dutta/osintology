"""Confidence labels and shared scoring helpers."""

from __future__ import annotations


def confidence_label(score: float) -> str:
    if score >= 0.85:
        return "high"
    if score >= 0.65:
        return "medium"
    if score >= 0.4:
        return "low"
    return "very low"


def account_confidence(
    found_by: list[str], maigret_confidence: str | None = None, name_match: bool = False
) -> tuple[float, str]:
    tools = {tool.lower() for tool in found_by}
    if "sherlock" in tools and "maigret" in tools:
        score, reason = 0.90, "Corroborated by Sherlock and Maigret"
    elif "maigret" in tools and (maigret_confidence or "").lower() == "high":
        score, reason = 0.82, "Maigret high-confidence claimed profile"
    elif "maigret" in tools and (maigret_confidence or "").lower() == "medium":
        score, reason = 0.68, "Maigret medium-confidence profile"
    elif "sherlock" in tools:
        score, reason = 0.60, "Single-tool Sherlock username hit"
    elif "maigret" in tools:
        score, reason = 0.65, "Single-tool Maigret profile hit"
    else:
        score, reason = 0.50, "Unspecified username source"
    if name_match:
        score = min(0.97, score + 0.05)
        reason += "; profile name/bio matches target identity"
    return round(score, 2), reason
