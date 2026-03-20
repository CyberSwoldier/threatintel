# ml/recommendations.py
"""
ML-driven security course & simulation recommendations.
Uses TF-IDF importance scoring to weight threat categories.
"""
from __future__ import annotations
import logging
from collections import Counter

import streamlit as st

logger = logging.getLogger(__name__)

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False


_CATEGORY_KEYWORDS = {
    "phishing":     ["phishing", "email", "spear", "social engineering", "credential", "smishing"],
    "malware":      ["malware", "ransomware", "trojan", "virus", "payload", "loader"],
    "exploitation": ["exploit", "vulnerability", "zero-day", "cve", "patch"],
    "lateral":      ["lateral", "movement", "privilege", "escalation", "persistence"],
    "ai":           ["ai", "deepfake", "machine learning", "automated", "generated", "llm"],
    "supply_chain": ["supply chain", "third party", "vendor", "partner"],
    "cloud":        ["cloud", "saas", "azure", "aws", "o365", "m365"],
    "mobile":       ["mobile", "smartphone", "app", "byod"],
    "data":         ["exfiltration", "data theft", "extraction", "stealing"],
}

_COURSE_MAP = {
    "phishing":     ("Phishing Defense: Multi-Vector Recognition",
                     "Executive Impersonation Campaign",
                     "AI-Generated Phishing Content Detection"),
    "malware":      ("Malware Threat Landscape",
                     "Ransomware Decision Point Scenarios",
                     "Next-Gen Fileless Malware Techniques"),
    "exploitation": ("Zero-Day Vulnerability Response Training",
                     "Patch Management Crisis Simulation",
                     "Critical CVE Briefing"),
    "lateral":      ("Insider Threat Recognition & Reporting",
                     "Network Compromise Scenarios",
                     "Advanced Persistent Threat Movement Patterns"),
    "ai":           ("AI-Powered Threat Recognition",
                     "Deepfake Executive Communications",
                     "LLM-Generated Social Engineering Attacks"),
    "supply_chain": ("Supply Chain Security Fundamentals",
                     "Vendor Compromise Response",
                     "Third-Party Risk Management Updates"),
    "cloud":        ("Cloud Security Awareness",
                     "SaaS Credential Harvesting Simulation",
                     "Multi-Cloud Misconfiguration Risks"),
    "mobile":       ("Mobile Device Security Fundamentals",
                     "BYOD Social Engineering Scenarios",
                     "Mobile Phishing & App Impersonation"),
    "data":         ("Data Classification & Handling",
                     "Insider Threat: Data Exfiltration Scenarios",
                     "Data Loss Prevention Best Practices"),
}


@st.cache_data(ttl=1800, show_spinner=False)
def recommend_courses(ttp_tuple: tuple, forecast_trend: float | None = None) -> dict:
    """
    Build course/simulation recommendations from a tuple of TTP strings.
    forecast_trend: scalar from forecasting module (positive = increasing threats).
    """
    default = {
        "priority_courses": [
            "Cybersecurity Fundamentals for All Users",
            "Email Security Best Practices",
            "Identity Protection & MFA Training",
        ],
        "priority_simulations": [
            "Baseline Phishing Assessment Campaign",
            "Social Engineering Awareness Testing",
            "Credential Security Simulations",
        ],
        "priority_zero_day": [
            "2025 Threat Landscape Overview",
            "Emerging Attack Vector Briefing",
            "Geopolitical Cyber Threat Analysis",
        ],
        "ml_confidence": 0.50,
    }

    ttp_data = [t.lower() for t in ttp_tuple]
    if not ttp_data:
        return default

    # TF-IDF importance weighting
    tfidf_boost: dict[str, float] = {}
    if ML_AVAILABLE and len(ttp_data) > 5:
        try:
            vec = TfidfVectorizer(max_features=30)
            mat = vec.fit_transform(ttp_data)
            features = vec.get_feature_names_out()
            scores_arr = mat.sum(axis=0).A1
            tfidf_boost = dict(zip(features, scores_arr))
        except Exception:
            pass

    freq = Counter(ttp_data)
    cat_scores: dict[str, float] = {cat: 0.0 for cat in _CATEGORY_KEYWORDS}

    for ttp, count in freq.most_common(20):
        for cat, kws in _CATEGORY_KEYWORDS.items():
            if any(k in ttp for k in kws):
                importance = 1.0 + sum(tfidf_boost.get(k, 0.0) for k in kws)
                cat_scores[cat] += count * importance

    top_cats = sorted(cat_scores.items(), key=lambda x: x[1], reverse=True)

    modifier = "Advanced" if forecast_trend and forecast_trend > 0 else "Foundational"
    urgency  = "Priority" if forecast_trend and forecast_trend > 5 else "Standard"

    courses, simulations, zero_day = [], [], []
    for cat, score in top_cats[:4]:
        if score <= 0:
            continue
        c, s, z = _COURSE_MAP.get(cat, ("", "", ""))
        if c:
            courses.append(f"{modifier} {c}" if cat not in ("exploitation", "supply_chain") else c)
        if s:
            simulations.append(f"{urgency}: {s}")
        if z:
            zero_day.append(z)

    confidence = 0.90 if (ML_AVAILABLE and len(ttp_data) > 5) else 0.65

    return {
        "priority_courses":     courses or default["priority_courses"],
        "priority_simulations": simulations or default["priority_simulations"],
        "priority_zero_day":    zero_day or default["priority_zero_day"],
        "ml_confidence":        confidence,
    }
