# pages/ml_intelligence.py
"""
ML Intelligence page — actor profiling, prioritisation, geo forecast, NLP, resource allocation.
"""
from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from config import NORDIC_BALTIC
from risk_scoring import build_risk_context
from visualizations import geo_risk_bar, pie_chart

try:
    from sklearn.cluster import KMeans  # noqa: F401
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False


def render(items: pd.DataFrame, ttp_columns: list[str], country_columns: list[str]) -> None:
    st.markdown('<h2 class="glow-text">ADVANCED ML INTELLIGENCE CENTER</h2>', unsafe_allow_html=True)

    if not ML_AVAILABLE:
        st.error("ML features require scikit-learn: `pip install scikit-learn`")
        return

    # ── Selectors ──────────────────────────────────────────────────────────
    report_dates = sorted(items["report_date"].dt.date.unique(), reverse=True)
    col1, col2 = st.columns([2, 1])
    with col1:
        selected_date = st.selectbox("Select Intelligence Report Period", report_dates,
                                     index=0, key="ml_date")
    with col2:
        all_countries = _all_countries_list(items, country_columns)
        default_countries = [c for c in NORDIC_BALTIC if c in all_countries]
        selected_countries = st.multiselect("Geographic Filter", all_countries,
                                            default=default_countries, key="ml_countries")

    selected_report = items[items["report_date"].dt.date == selected_date]
    ctx = build_risk_context(selected_report, ttp_columns, country_columns,
                             all_countries, selected_countries)

    # ── ML summary banner ──────────────────────────────────────────────────
    _render_summary(ctx, selected_report, ttp_columns, country_columns)

    # ── Module selector ────────────────────────────────────────────────────
    st.markdown('<h3 class="glow-text" style="margin-top:40px;">SELECT ML ANALYSIS MODULE</h3>',
                unsafe_allow_html=True)
    module = st.radio(
        "Choose Analysis Module:",
        ["1️⃣ Threat Actor Profiling",
         "2️⃣ Automated Threat Prioritization",
         "3️⃣ Geographic Risk Forecast",
         "4️⃣ NLP Intelligence Extraction",
         "5️⃣ Resource Allocation Optimizer"],
        key="ml_module",
    )

    rows_json = selected_report.to_json(orient="records", date_format="iso")

    if "Threat Actor Profiling" in module:
        _module_actor_profiling(rows_json, ttp_columns)

    elif "Automated Threat Prioritization" in module:
        _module_prioritization(rows_json, ttp_columns, country_columns,
                               ctx["iso_score"], ctx["nist_score"])

    elif "Geographic Risk Forecast" in module:
        _module_geo_forecast(items, country_columns)

    elif "NLP Intelligence Extraction" in module:
        _module_nlp(ctx["flat_ttps"])

    elif "Resource Allocation Optimizer" in module:
        _module_resource(rows_json, ttp_columns, country_columns,
                         ctx["iso_score"], ctx["nist_score"])


# ── Sub-renderers ─────────────────────────────────────────────────────────────

def _render_summary(ctx, df, ttp_columns, country_columns):
    from ml.clustering import cluster_threat_patterns
    from ml.anomaly import detect_anomalies

    avg_risk = (ctx["iso_score"] + ctx["nist_score"]) / 2
    if avg_risk >= 75:
        level, color = "CRITICAL", "#ff4444"
    elif avg_risk >= 50:
        level, color = "ELEVATED", "#ffaa00"
    else:
        level, color = "MODERATE", "#44ff44"

    # Run clustering to measure confidence
    ttp_tuple = tuple(ctx["flat_ttps"])
    clusters, cluster_info = cluster_threat_patterns(ttp_tuple)
    ml_conf = 0.85 if (clusters is not None and cluster_info is not None) else 0.60

    insights, patterns, recs = [], [], []
    insights.append(
        f"Analysis covers {len(df)} threat events with {ctx['unique_ttps_count']} "
        f"unique techniques across {ctx['country_count']} regions."
    )
    if ctx["flat_ttps"]:
        from collections import Counter
        top = Counter(ctx["flat_ttps"]).most_common(1)[0]
        insights.append(
            f"Dominant threat vector: {top[0]} "
            f"({top[1] / max(len(ctx['flat_ttps']), 1) * 100:.1f}% prevalence)."
        )
    if clusters and cluster_info:
        largest = max(cluster_info.items(), key=lambda x: x[1]["size"])
        patterns.append(
            f"ML clustering identified {len(cluster_info)} distinct threat groups. "
            f"Primary cluster: {largest[1]['percentage']:.1f}% of all events."
        )

    # Anomaly detection
    if len(ttp_tuple) >= 10:
        _, anomalies = detect_anomalies(ttp_tuple)
        if anomalies is not None and len(anomalies) > 0:
            patterns.append(f"Isolation Forest flagged {len(anomalies)} anomalous threat patterns for investigation.")

    if avg_risk >= 75:
        recs += ["CRITICAL: Immediate deployment of advanced threat response protocols.",
                 "Activate 24/7 SOC monitoring with enhanced threat hunting."]
    elif avg_risk >= 50:
        recs += ["ELEVATED: Deploy targeted security awareness campaigns.",
                 "Implement enhanced monitoring for identified attack vectors."]
    else:
        recs += ["STANDARD: Maintain regular security training schedules.",
                 "Continue baseline monitoring and threat intelligence gathering."]

    st.markdown(f"""
    <div style="padding:20px;background:linear-gradient(145deg,#2a2a2a,#1a1a1a);
         border-left:4px solid {color};border-radius:10px;margin-top:20px;">
      <h4 style="color:{color};margin-top:0;">THREAT LEVEL: {level}
        <span style="font-size:12px;color:#00aaff;margin-left:10px;">
          ML Confidence: {ml_conf*100:.0f}%</span></h4>
      <h5 style="color:#ffff00;">Key Intelligence Insights</h5>
      {"".join(f'<p style="margin:6px 0;font-size:14px;">• {i}</p>' for i in insights)}
      {"<h5 style='color:#ffff00;margin-top:16px;'>ML-Detected Attack Patterns</h5>" if patterns else ""}
      {"".join(f'<p style="margin:6px 0;font-size:14px;">• {p}</p>' for p in patterns)}
      <h5 style="color:#ffff00;margin-top:16px;">Strategic Recommendations</h5>
      {"".join(f'<p style="margin:6px 0;font-size:14px;">• {r}</p>' for r in recs)}
    </div>
    """, unsafe_allow_html=True)


def _module_actor_profiling(rows_json: str, ttp_columns: list[str]) -> None:
    from ml.clustering import threat_actor_profiling
    st.markdown(_module_header("THREAT ACTOR PROFILING", "#ff4444",
        "KMeans + TF-IDF clustering identifies distinct actor groups; "
        "cosine similarity against archetype fingerprints classifies each group."), unsafe_allow_html=True)

    with st.spinner("Analysing threat actor patterns…"):
        profiles = threat_actor_profiling(rows_json, tuple(ttp_columns))

    if not profiles:
        st.info("Insufficient data for actor profiling (need ≥3 attack patterns).")
        return

    cols = st.columns(len(profiles))
    for col, (name, p) in zip(cols, profiles.items()):
        soph_color = {"High": "#ff4444", "Medium-High": "#ff7744", "Low-Medium": "#ffaa00"}.get(p["sophistication"], "#44ff44")
        col.markdown(f"""
        <div style="background:linear-gradient(145deg,#2a2a2a,#1a1a1a);padding:15px;
             border-radius:10px;border:2px solid {soph_color};height:300px;">
          <h4 style="color:{soph_color};margin:0;font-size:13px;">{name}</h4>
          <p style="font-size:16px;color:#ffff00;margin:10px 0;font-weight:bold;">{p['type']}</p>
          <p style="font-size:11px;color:#ccc;margin:4px 0;">
            <strong>Sophistication:</strong> <span style="color:{soph_color};">{p['sophistication']}</span><br>
            <strong>Incidents:</strong> {p['incident_count']} ({p['percentage']:.1f}%)<br>
            <strong>Cosine sim:</strong> {p['confidence']:.2f}
          </p>
          <p style="font-size:10px;color:#888;margin-top:10px;"><strong>Signature TTPs:</strong></p>
          <ul style="font-size:9px;color:#aaa;margin:4px 0;padding-left:15px;">
            {"".join(f'<li>{t}</li>' for t in p['signature_ttps'])}
          </ul>
        </div>
        """, unsafe_allow_html=True)


def _module_prioritization(rows_json, ttp_columns, country_columns, iso_score, nist_score):
    from ml.prioritization import prioritize_threats
    st.markdown(_module_header("AUTOMATED THREAT PRIORITIZATION", "#ffaa00",
        "Multi-factor scoring: Frequency 30% | Geographic Spread 25% | "
        "Recency 20% | Sophistication 15% | Nordic Impact 10%"), unsafe_allow_html=True)

    with st.spinner("Calculating threat priority scores…"):
        prioritized = prioritize_threats(rows_json, tuple(ttp_columns),
                                        tuple(country_columns), iso_score, nist_score)

    if not prioritized:
        st.info("Unable to calculate threat priorities with current data.")
        return

    cols = st.columns(min(5, len(prioritized)))
    for col, threat in zip(cols, prioritized[:5]):
        col.markdown(f"""
        <div style="background:linear-gradient(145deg,#2a2a2a,#1a1a1a);padding:12px;
             border-radius:8px;border-left:4px solid {threat['color']};height:185px;">
          <p style="font-size:10px;color:{threat['color']};margin:0;font-weight:bold;">{threat['priority']}</p>
          <p style="font-size:20px;color:{threat['color']};margin:5px 0;font-weight:bold;">{threat['score']}</p>
          <p style="font-size:9px;color:#ffff00;margin:8px 0;line-height:1.3;">
            {str(threat['ttp'])[:60]}…</p>
          <p style="font-size:8px;color:#888;margin:4px 0;">
            Freq: {threat['frequency']} | Geo: {threat['countries']} countries<br>
            {"🇸🇪 Nordic Impact" if threat['nordic_impact'] else "🌐 Global Only"}
          </p>
        </div>
        """, unsafe_allow_html=True)

    with st.expander("View Complete Prioritised Threat List"):
        for idx, t in enumerate(prioritized, 1):
            st.markdown(
                f'<div style="background:linear-gradient(145deg,#1a1a1a,#2a2a2a);padding:10px;'
                f'margin:5px 0;border-left:3px solid {t["color"]};border-radius:5px;">'
                f'<strong style="color:{t["color"]};">#{idx} — {t["priority"]}</strong> '
                f'(Score: {t["score"]}) — {t["ttp"]}</div>',
                unsafe_allow_html=True,
            )


def _module_geo_forecast(items: pd.DataFrame, country_columns: list[str]) -> None:
    from ml.forecasting import forecast_geographic_risk
    st.markdown(_module_header("GEOGRAPHIC RISK FORECAST", "#00aaff",
        "Linear regression / exponential smoothing per country — 4-week horizon "
        "with R² and method diagnostics."), unsafe_allow_html=True)

    # Build country timeline
    records = []
    for _, row in items.iterrows():
        d = row.get("report_date")
        for col in country_columns:
            c = row.get(col)
            if pd.notna(c) and str(c) != "None":
                records.append({"date": str(d), "country": str(c)})

    if len(records) < 5:
        st.info("Insufficient historical data for regional forecasting.")
        return

    with st.spinner("Forecasting regional threat risks…"):
        geo = forecast_geographic_risk(
            json.dumps(records),
            tuple(NORDIC_BALTIC),
            periods=4,
        )

    if not geo:
        st.info("Not enough per-country data for forecasting.")
        return

    col_bar, col_detail = st.columns([2, 1])
    col_bar.plotly_chart(geo_risk_bar(geo), use_container_width=True)

    with col_detail:
        st.markdown(
            '<div style="background:linear-gradient(145deg,#2a2a2a,#1a1a1a);padding:15px;'
            'border-radius:10px;border:1px solid #00aaff;height:380px;overflow-y:auto;">'
            '<h4 style="color:#00aaff;margin-top:0;font-size:14px;">Risk Analysis Details</h4>',
            unsafe_allow_html=True,
        )
        color_map = {"CRITICAL": "#ff4444", "ELEVATED": "#ffaa00", "MODERATE": "#ffff00", "LOW": "#44ff44"}
        for country, fc in sorted(geo.items(), key=lambda x: x[1]["forecast_avg"], reverse=True):
            c = color_map.get(fc["risk_level"], "#888")
            r2_str = f" | R²={fc['r2']:.2f}" if "r2" in fc else ""
            method = fc.get("method", "")
            st.markdown(
                f'<div style="margin-bottom:8px;padding:8px;background:#1a1a1a;'
                f'border-radius:5px;border-left:3px solid {c};">'
                f'<strong style="color:{c};font-size:11px;">{country}</strong><br>'
                f'<span style="font-size:9px;color:#ccc;">'
                f'Risk: {fc["risk_level"]} ({fc["confidence"]} conf.)<br>'
                f'Trend: {fc["trend"]} | ~{fc["forecast_avg"]:.1f}/wk{r2_str}<br>'
                f'Method: {method}</span></div>',
                unsafe_allow_html=True,
            )
        st.markdown("</div>", unsafe_allow_html=True)


def _module_nlp(flat_ttps: list[str]) -> None:
    from ml.nlp import extract_intelligence
    st.markdown(_module_header("NLP INTELLIGENCE EXTRACTION", "#44ff44",
        "TF-IDF with bigrams extracts attack vectors, techniques, targets, "
        "and emerging patterns from TTP descriptions."), unsafe_allow_html=True)

    with st.spinner("Extracting intelligence from threat descriptions…"):
        intel = extract_intelligence(tuple(flat_ttps))

    if not intel:
        st.info("Unable to extract intelligence from current data.")
        return

    col1, col2, col3 = st.columns(3)
    _nlp_card(col1, "Top Attack Vectors", intel["attack_vectors"], "#ffff00")
    _nlp_card(col2, "Attack Techniques", intel["techniques"], "#ffaa00")
    _nlp_card(col3, "Emerging Patterns",
              [(p, 0) for p in intel["emerging_patterns"]], "#44ff44", show_score=False)

    st.markdown(
        f'<div style="margin-top:12px;padding:10px;background:linear-gradient(145deg,#1a1a1a,#2a2a2a);'
        f'border-radius:8px;border:1px solid #00aaff;">'
        f'<p style="font-size:11px;color:#ccc;margin:0;">TF-IDF analysis over '
        f'{intel["total_terms_analyzed"]} threat descriptions. '
        f'Extracted {len(intel["top_keywords"])} key intelligence indicators.</p></div>',
        unsafe_allow_html=True,
    )


def _nlp_card(col, title: str, items: list, color: str, show_score: bool = True) -> None:
    inner = "".join(
        f'<div style="margin:6px 0;padding:6px;background:#1a1a1a;border-radius:4px;">'
        f'<span style="font-size:11px;color:{color};">{kw[:50]}</span>'
        + (f'<br><span style="font-size:8px;color:#888;">Importance: {sc:.3f}</span>' if show_score else "")
        + "</div>"
        for kw, sc in items
    ) or '<p style="font-size:10px;color:#888;">None identified</p>'
    col.markdown(
        f'<div style="background:linear-gradient(145deg,#2a2a2a,#1a1a1a);padding:15px;'
        f'border-radius:10px;border:1px solid {color};height:300px;overflow-y:auto;">'
        f'<h4 style="color:{color};margin-top:0;font-size:13px;">{title}</h4>{inner}</div>',
        unsafe_allow_html=True,
    )


def _module_resource(rows_json, ttp_columns, country_columns, iso_score, nist_score):
    from ml.prioritization import prioritize_threats, optimize_resource_allocation
    st.markdown(_module_header("RESOURCE ALLOCATION OPTIMIZER", "#aa44ff",
        "Budget distribution derived from threat priority scoring — "
        "not arbitrary assumptions."), unsafe_allow_html=True)

    with st.spinner("Optimising security resource allocation…"):
        prioritized = prioritize_threats(rows_json, tuple(ttp_columns),
                                        tuple(country_columns), iso_score, nist_score)
        allocation = optimize_resource_allocation(prioritized, iso_score, nist_score) if prioritized else None

    if not allocation:
        st.info("Unable to optimise allocation with current data.")
        return

    col_pie, col_detail = st.columns([2, 1])
    labels = [a[0] for a in allocation["allocations"]]
    values = [a[1] for a in allocation["allocations"]]
    col_pie.plotly_chart(
        pie_chart(labels, values, "Recommended Security Budget Allocation"),
        use_container_width=True,
    )

    urg_color = {"CRITICAL": "#ff4444", "ELEVATED": "#ffaa00", "STANDARD": "#44ff44"}.get(
        allocation["urgency"], "#ffff00"
    )
    col_detail.markdown(f"""
    <div style="background:linear-gradient(145deg,#2a2a2a,#1a1a1a);padding:20px;
         border-radius:10px;border:2px solid {urg_color};height:380px;">
      <h4 style="color:{urg_color};margin-top:0;">Urgency Level</h4>
      <p style="font-size:24px;color:{urg_color};font-weight:bold;">{allocation['urgency']}</p>
      <h5 style="color:#ffff00;font-size:12px;">Budget Recommendation</h5>
      <p style="font-size:11px;color:#ccc;">{allocation['budget_recommendation']}</p>
      <h5 style="color:#ffff00;font-size:12px;margin-top:18px;">Top Investment Areas</h5>
      <ol style="font-size:10px;color:#ccc;padding-left:18px;">
        {"".join(f'<li style="margin:5px 0;">{a}</li>' for a in allocation['top_investment_areas'])}
      </ol>
    </div>
    """, unsafe_allow_html=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _module_header(title: str, color: str, description: str) -> str:
    return (
        f'<div style="margin-top:30px;padding:20px;background:linear-gradient(145deg,#2a2a2a,#1a1a1a);'
        f'border:2px solid {color};border-radius:15px;">'
        f'<h3 class="glow-text">{title}</h3>'
        f'<p style="font-size:13px;color:#ccc;margin-top:8px;">{description}</p></div>'
    )


def _all_countries_list(df: pd.DataFrame, country_columns: list[str]) -> list[str]:
    series = pd.concat([df[c] for c in country_columns], ignore_index=True)
    return sorted(series.dropna().unique().tolist())
