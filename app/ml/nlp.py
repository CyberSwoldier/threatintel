# ml/nlp.py
"""
NLP-based intelligence extraction from TTP descriptions.
Uses TF-IDF with bigrams for richer keyword extraction.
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


@st.cache_data(ttl=1800, show_spinner=False)
def extract_intelligence(ttp_tuple: tuple) -> dict | None:
    """
    TF-IDF keyword extraction from a tuple of TTP description strings.
    Returns categorised intelligence dict or None.
    """
    if not ML_AVAILABLE:
        return None
    ttp_data = list(ttp_tuple)
    if not ttp_data:
        return None

    try:
        vectorizer = TfidfVectorizer(
            max_features=40,
            stop_words="english",
            ngram_range=(1, 2),
            min_df=1,
        )
        matrix = vectorizer.fit_transform(ttp_data)
        features = vectorizer.get_feature_names_out()
        scores = matrix.sum(axis=0).A1

        keyword_scores = sorted(zip(features, scores), key=lambda x: x[1], reverse=True)

        attack_vectors, targets, techniques, malware_families = [], [], [], []
        for kw, sc in keyword_scores[:20]:
            kw_l = kw.lower()
            if any(t in kw_l for t in ["phishing", "malware", "ransomware", "exploit", "ddos", "smishing"]):
                attack_vectors.append((kw, sc))
            elif any(t in kw_l for t in ["server", "network", "database", "cloud", "system", "email"]):
                targets.append((kw, sc))
            elif any(t in kw_l for t in ["lateral", "privilege", "persistence", "execution", "bypass"]):
                techniques.append((kw, sc))
            elif any(t in kw_l for t in ["trojan", "backdoor", "rat", "loader", "stealer"]):
                malware_families.append((kw, sc))

        text_counter = Counter(ttp_data)
        emerging = [t for t, c in text_counter.most_common(30) if 2 <= c <= 5]

        return {
            "top_keywords": keyword_scores[:10],
            "attack_vectors": attack_vectors[:5],
            "targets": targets[:5],
            "techniques": techniques[:5],
            "malware_families": malware_families[:3],
            "emerging_patterns": emerging[:5],
            "total_terms_analyzed": len(ttp_data),
        }
    except Exception as exc:
        logger.warning("NLP extraction failed: %s", exc)
        return None
