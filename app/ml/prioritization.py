# ml/prioritization.py
"""
Multi-factor threat prioritisation and resource allocation optimiser.
"""
from __future__ import annotations
import logging
from collections import Counter

import pandas as pd
import streamlit as st

from config import NORDIC_BALTIC

logger = logging.getLogger(__name__)


@st.cache_data(ttl=1800, show_spinner=False)
def prioritize_threats(
    rows_json: str,
    ttp_columns: tuple,
    country_columns: tuple,
    iso_score: float,
    nist_score: float,
) -> list[dict] | None:
    """
    Score and rank threats by frequency, geographic spread, recency,
    sophistication, and Nordic/Baltic impact.
    rows_json: JSON string of DataFrame rows for cache hashability.
    """
    import json
    try:
        report_data = pd.DataFrame(json.loads(rows_json))
    except Exception:
        return None

    if report_data.empty or not ttp_columns:
        return None

    try:
        threat_items: list[dict] = []
        for _, row in report_data.iterrows():
            for col in ttp_columns:
                val = row.get(col)
                if isinstance(val, (list, tuple, set)):
                    ttps = [str(x) for x in val if x not in (None, "None")]
                elif val and str(val) != "None":
                    ttps = [str(val)]
                else:
                    ttps = []

                countries = [
                    str(row.get(c)) for c in country_columns
                    if row.get(c) and str(row.get(c)) != "None"
                ]
                date = row.get("report_date", pd.Timestamp.now())

                for ttp in ttps:
                    threat_items.append({"ttp": ttp, "countries": countries, "date": date})

        if not threat_items:
            return None

        ttp_frequency = Counter(t["ttp"] for t in threat_items)
        processed: set[str] = set()
        ranked: list[dict] = []

        for item in threat_items:
            ttp = item["ttp"]
            if ttp in processed:
                continue
            processed.add(ttp)

            # Frequency score (0-30)
            freq_score = min(ttp_frequency[ttp] / len(threat_items) * 100, 30)

            # Geographic spread (0-25)
            unique_countries = len({c for t in threat_items if t["ttp"] == ttp for c in t["countries"]})
            geo_score = min(unique_countries / 10 * 25, 25)

            # Recency (0-20)
            recent_dates = [t["date"] for t in threat_items if t["ttp"] == ttp]
            try:
                days_old = (pd.Timestamp.now() - max(recent_dates)).days
            except Exception:
                days_old = 7
            recency_score = max(20 - days_old * 2, 0)

            # Sophistication (0-15)
            tl = ttp.lower()
            if any(k in tl for k in ["zero-day", "apt", "advanced", "supply chain"]):
                soph = 15
            elif any(k in tl for k in ["ransomware", "exploit", "lateral"]):
                soph = 10
            else:
                soph = 5

            # Nordic/Baltic impact (0-10)
            nordic_hits = [
                c for t in threat_items if t["ttp"] == ttp
                for c in t["countries"] if c in NORDIC_BALTIC
            ]
            nordic_score = min(len(nordic_hits) * 2, 10)

            total = freq_score + geo_score + recency_score + soph + nordic_score

            if total >= 75:
                priority, color = "CRITICAL", "#ff4444"
            elif total >= 55:
                priority, color = "HIGH", "#ffaa00"
            elif total >= 35:
                priority, color = "MEDIUM", "#ffff00"
            else:
                priority, color = "LOW", "#44ff44"

            ranked.append({
                "ttp": ttp,
                "score": round(total, 1),
                "priority": priority,
                "color": color,
                "frequency": ttp_frequency[ttp],
                "countries": unique_countries,
                "nordic_impact": len(nordic_hits) > 0,
            })

        ranked.sort(key=lambda x: x["score"], reverse=True)
        return ranked[:10]

    except Exception as exc:
        logger.warning("Threat prioritisation failed: %s", exc)
        return None


def optimize_resource_allocation(
    prioritized: list[dict],
    iso_score: float,
    nist_score: float,
) -> dict | None:
    """Derive budget allocation recommendations from prioritised threat list."""
    if not prioritized:
        return None

    categories = {
        "Phishing & Social Engineering": 0.0,
        "Malware & Ransomware": 0.0,
        "Network & Infrastructure": 0.0,
        "Data Exfiltration": 0.0,
        "Advanced Persistent Threats": 0.0,
        "Cloud & SaaS Security": 0.0,
    }
    _cat_keywords = {
        "Phishing & Social Engineering": ["phishing", "social", "credential", "spear", "smishing", "vishing"],
        "Malware & Ransomware":          ["malware", "ransomware", "trojan", "virus", "loader"],
        "Network & Infrastructure":      ["network", "infrastructure", "ddos", "lateral", "movement"],
        "Data Exfiltration":             ["exfiltration", "data", "theft", "stealing", "exfil"],
        "Advanced Persistent Threats":   ["apt", "advanced", "zero-day", "supply chain", "persistence"],
        "Cloud & SaaS Security":         ["cloud", "saas", "azure", "aws", "o365", "m365"],
    }

    for threat in prioritized:
        tl = threat["ttp"].lower()
        for cat, kws in _cat_keywords.items():
            if any(k in tl for k in kws):
                categories[cat] += threat["score"]
                break

    total = sum(categories.values())
    if total == 0:
        return None

    allocs = sorted(
        ((cat, round(sc / total * 100, 1)) for cat, sc in categories.items()),
        key=lambda x: x[1], reverse=True,
    )

    avg = (iso_score + nist_score) / 2
    if avg >= 75:
        urgency, budget_rec = "CRITICAL", "Increase security budget by 30–50%"
    elif avg >= 50:
        urgency, budget_rec = "ELEVATED", "Increase security budget by 15–30%"
    else:
        urgency, budget_rec = "STANDARD", "Maintain current security budget levels"

    return {
        "allocations": allocs,
        "urgency": urgency,
        "budget_recommendation": budget_rec,
        "top_investment_areas": [cat for cat, _ in allocs[:3]],
    }
