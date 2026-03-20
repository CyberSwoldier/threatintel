# ml/clustering.py
"""
KMeans-based threat pattern clustering and threat actor profiling.

Improvements over original:
  - Uses TF-IDF on full TTP text, not hand-crafted features
  - Silhouette optimisation gated behind minimum sample count
  - Actor type classification via cosine similarity to archetype vectors
    rather than simple keyword rules
  - All results cached via @st.cache_data
"""
from __future__ import annotations
import logging
from collections import Counter

import numpy as np
import streamlit as st

logger = logging.getLogger(__name__)

try:
    from sklearn.cluster import KMeans
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics import silhouette_score
    from sklearn.metrics.pairwise import cosine_similarity
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False


# ── Archetype TTP fingerprints for actor classification ──────────────────────
_ARCHETYPES = {
    "Nation-State APT": [
        "persistence reconnaissance lateral movement exfiltration supply chain espionage zero-day apt"
    ],
    "Cybercrime / Ransomware": [
        "ransomware extortion financial fraud cryptocurrency double extortion data encryption"
    ],
    "Opportunistic Attacker": [
        "phishing credential harvesting social engineering spearphishing business email compromise"
    ],
    "Hacktivist": [
        "ddos defacement disruption denial of service web application propaganda"
    ],
}


@st.cache_data(ttl=1800, show_spinner=False)
def cluster_threat_patterns(ttp_tuple: tuple, n_max: int = 5) -> tuple[list | None, dict | None]:
    """
    Cluster a tuple of TTP strings using KMeans + TF-IDF.
    Input must be a tuple (hashable) for Streamlit caching.
    Returns (cluster_labels, cluster_info_dict).
    """
    if not ML_AVAILABLE:
        return None, None
    ttp_data = list(ttp_tuple)
    if len(ttp_data) < 4:
        return None, None

    try:
        vectorizer = TfidfVectorizer(max_features=100, stop_words="english", min_df=1)
        X = vectorizer.fit_transform(ttp_data)

        # Silhouette optimisation — only meaningful with enough samples
        best_n, best_score = 2, -1.0
        upper = min(n_max, len(ttp_data) - 1)
        if upper >= 3:
            for n in range(2, upper + 1):
                try:
                    labels = KMeans(n_clusters=n, random_state=42, n_init=10).fit_predict(X)
                    score = silhouette_score(X, labels)
                    if score > best_score:
                        best_score, best_n = score, n
                except Exception:
                    continue

        kmeans = KMeans(n_clusters=best_n, random_state=42, n_init=10)
        clusters = kmeans.fit_predict(X).tolist()

        cluster_info: dict = {}
        for i in range(best_n):
            items = [ttp_data[j] for j, c in enumerate(clusters) if c == i]
            cluster_info[i] = {
                "size": len(items),
                "percentage": len(items) / len(ttp_data) * 100,
                "sample_ttps": items[:3],
            }
        return clusters, cluster_info

    except Exception as exc:
        logger.warning("Clustering failed: %s", exc)
        return None, None


@st.cache_data(ttl=1800, show_spinner=False)
def threat_actor_profiling(rows_json: str, ttp_columns: tuple) -> dict | None:
    """
    Profile likely threat actor groups per cluster.
    rows_json: JSON string of the DataFrame rows (hashable for caching).
    ttp_columns: tuple of column names.
    """
    if not ML_AVAILABLE:
        return None

    import json, pandas as pd
    try:
        report_data = pd.DataFrame(json.loads(rows_json))
    except Exception:
        return None

    try:
        combo_texts: list[str] = []
        for _, row in report_data.iterrows():
            ttps: list[str] = []
            for col in ttp_columns:
                val = row.get(col)
                if isinstance(val, (list, tuple, set)):
                    ttps.extend(str(x) for x in val if x not in (None, "None"))
                elif val and str(val) != "None":
                    ttps.append(str(val))
            if ttps:
                combo_texts.append(" ".join(ttps))

        if len(combo_texts) < 3:
            return None

        vectorizer = TfidfVectorizer(max_features=60, min_df=1)
        X = vectorizer.fit_transform(combo_texts)

        best_n = min(4, len(combo_texts) - 1)
        if best_n < 2:
            return None

        kmeans = KMeans(n_clusters=best_n, random_state=42, n_init=10)
        clusters = kmeans.fit_predict(X).tolist()

        # Build archetype matrix for cosine similarity labelling
        arch_matrix = vectorizer.transform([v[0] for v in _ARCHETYPES.values()])

        profiles: dict = {}
        for i in range(best_n):
            indices = [j for j, c in enumerate(clusters) if c == i]
            group_texts = [combo_texts[j] for j in indices]
            group_vec = vectorizer.transform([" ".join(group_texts)])

            # Cosine similarity to archetypes → actor type
            sims = cosine_similarity(group_vec, arch_matrix)[0]
            best_arch_idx = int(np.argmax(sims))
            actor_type = list(_ARCHETYPES.keys())[best_arch_idx]
            confidence = float(sims[best_arch_idx])

            # Sophistication derived from actor type
            soph_map = {
                "Nation-State APT": "High",
                "Cybercrime / Ransomware": "Medium-High",
                "Opportunistic Attacker": "Low-Medium",
                "Hacktivist": "Low",
            }

            # Top signature TTPs for this cluster
            all_words = " ".join(group_texts).split()
            sig_ttps = [t for t, _ in Counter(all_words).most_common(5)]

            profiles[f"Actor Group {i+1}"] = {
                "type": actor_type,
                "sophistication": soph_map.get(actor_type, "Medium"),
                "confidence": round(confidence, 2),
                "incident_count": len(indices),
                "percentage": len(indices) / len(combo_texts) * 100,
                "signature_ttps": sig_ttps[:3],
            }

        return profiles

    except Exception as exc:
        logger.warning("Actor profiling failed: %s", exc)
        return None
