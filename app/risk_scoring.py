# risk_scoring.py
"""
ISO 27005 and NIST SP 800-30 risk scoring helpers.
"""
from __future__ import annotations
from config import NORDIC_BALTIC


def calculate_iso_risk_score(
    ttp_count: int,
    country_count: int,
    source_count: int,
    regional_focus: bool = False,
) -> float:
    """
    ISO 27005-inspired score (0–100).
    Weights: threat frequency 30 | geographic spread 25 | source diversity 20 | base 25
    """
    m = 1.2 if regional_focus else 1.0
    score = (
        min(ttp_count / 50, 1.0) * 30 * m
        + min(country_count / 20, 1.0) * 25 * m
        + min(source_count / 10, 1.0) * 20
        + 25
    )
    return round(min(score, 100), 1)


def calculate_nist_risk_score(
    ttp_count: int,
    country_count: int,
    unique_techniques: set,
    regional_focus: bool = False,
) -> float:
    """
    NIST SP 800-30-inspired score (0–100).
    Weights: likelihood 40 | impact 35 | vulnerability 25
    """
    m = 1.15 if regional_focus else 1.0
    score = (
        min(len(unique_techniques) / 30, 1.0) * 40 * m
        + min(country_count / 15, 1.0) * 35 * m
        + min(ttp_count / 40, 1.0) * 25
    )
    return round(min(score, 100), 1)


def get_risk_level(score: float) -> tuple[str, str]:
    """Returns (label, hex_color)."""
    if score >= 75:
        return "HIGH", "#ff4444"
    if score >= 50:
        return "MEDIUM", "#ffaa00"
    return "LOW", "#44ff44"


def extract_ttp_metrics(df, ttp_columns: list[str]) -> tuple[list, set, int]:
    """
    Pull flat TTP list, unique technique set, and total count from a DataFrame.
    Returns (flat_list, unique_set, total_count).
    """
    import pandas as pd
    flat: list[str] = []
    unique: set[str] = set()
    for col in ttp_columns:
        for val in df[col].dropna():
            if isinstance(val, (list, tuple, set)):
                items = [str(x) for x in val if x not in (None, "None")]
            elif str(val) != "None":
                items = [str(val)]
            else:
                items = []
            flat.extend(items)
            unique.update(items)
    return flat, unique, len(flat)


def build_risk_context(df, ttp_columns, country_columns, all_countries, selected_countries):
    """
    Compute ISO + NIST scores and supporting metadata for a given filtered DataFrame.
    Returns a dict with all risk context fields.
    """
    flat_ttps, unique_techniques, total_ttp_count = extract_ttp_metrics(df, ttp_columns)
    unique_ttps_count = len(unique_techniques)

    country_count = (
        len([c for c in all_countries if c in selected_countries])
        if selected_countries else len(all_countries)
    )
    sources_count = df["source"].nunique() if "source" in df.columns else 0
    regional_focus = bool(
        selected_countries and any(c in NORDIC_BALTIC for c in selected_countries)
    )

    iso_score  = calculate_iso_risk_score(total_ttp_count, country_count, sources_count, regional_focus)
    nist_score = calculate_nist_risk_score(total_ttp_count, country_count, unique_techniques, regional_focus)
    iso_level,  iso_color  = get_risk_level(iso_score)
    nist_level, nist_color = get_risk_level(nist_score)

    return {
        "flat_ttps": flat_ttps,
        "unique_techniques": unique_techniques,
        "unique_ttps_count": unique_ttps_count,
        "total_ttp_count": total_ttp_count,
        "country_count": country_count,
        "sources_count": sources_count,
        "regional_focus": regional_focus,
        "iso_score": iso_score,
        "nist_score": nist_score,
        "iso_level": iso_level,
        "iso_color": iso_color,
        "nist_level": nist_level,
        "nist_color": nist_color,
    }
