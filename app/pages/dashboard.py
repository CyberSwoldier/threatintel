# pages/dashboard.py
"""
Dashboard page — weekly overview with globe, TTP bar, country bar, heatmap.
"""
from __future__ import annotations

import pandas as pd
import streamlit as st

from config import NORDIC_BALTIC
from risk_scoring import build_risk_context
from visualizations import (
    globe_chart, hbar_chart, heatmap_chart, risk_gauge, vbar_chart
)


def _all_countries(df: pd.DataFrame, country_columns: list[str]) -> list[str]:
    series = pd.concat([df[c] for c in country_columns], ignore_index=True)
    return sorted(series.dropna().unique().tolist())


def render(items: pd.DataFrame, ttp_columns: list[str], country_columns: list[str]) -> None:
    st.markdown('<h2 class="glow-text">WEEKLY THREAT INTELLIGENCE OVERVIEW</h2>', unsafe_allow_html=True)

    # ── Selectors ──────────────────────────────────────────────────────────
    report_dates = sorted(items["report_date"].dt.date.unique(), reverse=True)
    selected_date = st.selectbox("Select Intelligence Report Period", report_dates, index=0)
    selected_report = items[items["report_date"].dt.date == selected_date]

    all_countries = _all_countries(selected_report, country_columns)
    default_countries = [c for c in NORDIC_BALTIC if c in all_countries]
    selected_countries = st.multiselect("Geographic Filter", all_countries, default=default_countries)

    # ── Risk context ───────────────────────────────────────────────────────
    ctx = build_risk_context(selected_report, ttp_columns, country_columns, all_countries, selected_countries)

    # ── Sidebar gauges ─────────────────────────────────────────────────────
    with st.sidebar:
        st.plotly_chart(risk_gauge(ctx["iso_score"], "ISO 27005"), use_container_width=True)
        st.markdown(
            f'<div style="padding:8px;border:1px solid {ctx["iso_color"]};border-radius:6px;margin-bottom:12px;">'
            f'<p style="margin:0;font-size:12px;"><strong>Risk Level:</strong> '
            f'<span style="color:{ctx["iso_color"]};">{ctx["iso_level"]}</span></p></div>',
            unsafe_allow_html=True,
        )
        st.plotly_chart(risk_gauge(ctx["nist_score"], "NIST SP 800-30"), use_container_width=True)

    # ── KPI cards ──────────────────────────────────────────────────────────
    col1, col2, col3, col4 = st.columns(4)
    _kpi(col1, str(ctx["unique_ttps_count"]), "MITRE TTPs", "#ffff00")
    _kpi(col2, str(ctx["sources_count"]),     "Intel Sources", "#ffff00")
    _kpi(col3, f"{ctx['iso_score']:.0f}",     "ISO Risk Score", ctx["iso_color"])
    _kpi(col4, f"{ctx['nist_score']:.0f}",    "NIST Risk Score", ctx["nist_color"])

    # ── Build melted frame ─────────────────────────────────────────────────
    if not (country_columns and ttp_columns):
        return

    melted = _melt_frame(selected_report, ttp_columns, country_columns, selected_countries)
    if melted.empty:
        st.info("No threat data for the selected filters.")
        return

    # ── Globe + TTP bar ────────────────────────────────────────────────────
    col_globe, col_ttp = st.columns([1, 1.5])

    highlighted = (
        melted["country"].unique().tolist() if selected_countries
        else _all_countries(selected_report, country_columns)
    )
    col_globe.plotly_chart(globe_chart(highlighted), use_container_width=True)

    ttp_counts = melted.groupby("TTP").size().reset_index(name="count").sort_values("count", ascending=False).head(10)
    col_ttp.plotly_chart(
        hbar_chart(ttp_counts, "count", "TTP", "Top Human-Targeted Techniques"),
        use_container_width=True,
    )

    # ── Country bar ────────────────────────────────────────────────────────
    st.markdown('<h3 class="glow-text">Geographic Threat Distribution</h3>', unsafe_allow_html=True)
    country_counts = melted.groupby("country").size().reset_index(name="count").sort_values("count", ascending=False)
    st.plotly_chart(vbar_chart(country_counts, "country", "count"), use_container_width=True)

    # ── Heatmap ────────────────────────────────────────────────────────────
    st.markdown('<h3 class="glow-text">Threat Technique Heatmap</h3>', unsafe_allow_html=True)
    heat_data = melted.groupby(["country", "TTP"]).size().reset_index(name="count")
    st.plotly_chart(
        heatmap_chart(heat_data, "country", "TTP", "MITRE Techniques × Geographic Distribution", height=600),
        use_container_width=True,
    )


# ── Helpers ───────────────────────────────────────────────────────────────────

def _kpi(col, value: str, label: str, color: str) -> None:
    col.markdown(
        f'<div class="metric-container">'
        f'<h3 style="margin:0;color:{color};">{value}</h3>'
        f'<p style="margin:5px 0 0 0;color:#cccccc;">{label}</p>'
        f'</div>',
        unsafe_allow_html=True,
    )


def _melt_frame(
    df: pd.DataFrame,
    ttp_columns: list[str],
    country_columns: list[str],
    selected_countries: list[str],
) -> pd.DataFrame:
    melted = df.melt(id_vars=country_columns, value_vars=ttp_columns,
                     var_name="ttp_col", value_name="TTP")
    if melted["TTP"].apply(lambda x: isinstance(x, (list, tuple, set))).any():
        melted = melted.explode("TTP")
    melted = melted.dropna(subset=["TTP"])
    melted = melted[melted["TTP"] != "None"]
    melted = melted.melt(id_vars=["TTP"], value_vars=country_columns,
                         var_name="country_col", value_name="country")
    melted = melted.dropna(subset=["country"])
    melted = melted[melted["country"] != "None"]
    if selected_countries:
        melted = melted[melted["country"].isin(selected_countries)]
    return melted
