# ml/anomaly.py
"""
Anomaly detection using Isolation Forest on TF-IDF embeddings.

Improvement over original: features are derived from actual TF-IDF
semantic representation of TTP text, not hand-crafted 5-dim vectors.
"""
from __future__ import annotations
import logging

import numpy as np
import streamlit as st

logger = logging.getLogger(__name__)

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.preprocessing import normalize
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False


@st.cache_data(ttl=1800, show_spinner=False)
def detect_anomalies(ttp_tuple: tuple, contamination: float = 0.05) -> tuple[np.ndarray | None, np.ndarray | None]:
    """
    Run Isolation Forest on TF-IDF embeddings of TTP strings.
    ttp_tuple: tuple of TTP text strings (hashable for caching).
    Returns (anomaly_scores, anomaly_indices).
    """
    if not ML_AVAILABLE:
        return None, None

    ttp_data = list(ttp_tuple)
    if len(ttp_data) < 10:
        return None, None

    try:
        vectorizer = TfidfVectorizer(max_features=100, stop_words="english", min_df=1)
        X_sparse = vectorizer.fit_transform(ttp_data)
        X = normalize(X_sparse.toarray())   # dense + L2 normalise

        iso = IsolationForest(contamination=contamination, random_state=42, n_jobs=-1)
        labels = iso.fit_predict(X)
        scores = iso.score_samples(X)
        anomaly_indices = np.where(labels == -1)[0]
        return scores, anomaly_indices

    except Exception as exc:
        logger.warning("Anomaly detection failed: %s", exc)
        return None, None
