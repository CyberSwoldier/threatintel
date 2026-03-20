# pages/trends.py
"""
Trends page — timeline chart, per-attack forecasts, course recommendations.
"""
from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from config import NORDIC_BALTIC
from visualizations import individual_forecast_chart, trend_line_chart

try:
    from sklearn.linear_model import LinearRegression  # noqa: F401
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False


def render(items: pd.DataFrame, ttp_columns: list[str], country_columns: list[str]) -> None:
    st.markdown('<h2 class="glow-text">THREAT INTELLIGENCE TRENDS</h2>', unsafe_allow_html=True)

    # ── Selectors ──────────────────────────────────────────────────────────
    report_dates = sorted(items["report_date"].dt.date.unique())
    col1, col2 = st.columns([2, 1])
    with col1:
        selected_dates = st.multiselect(
            "Select Analysis Periods",
            options=report_dates,
            default=report_dates[-4:] if len(report_dates) >= 4 else report_dates,
        )
    with col2:
        all_countries = sorted(
            pd.concat([items[c] for c in country_columns], ignore_index=True).dropna().unique().tolist()
        )
        selected_country = st.selectbox("Geographic Focus", ["All Regions"] + all_countries)

    if not selected_dates:
        st.warning("Please select at least one analysis period.")
        return

    # ── Filter ─────────────────────────────────────────────────────────────
    trend_data = items[items["report_date"].dt.date.isin(selected_dates)]
    if selected_country != "All Regions":
        trend_data = trend_data[
            trend_data[country_columns].apply(lambda row: selected_country in row.values, axis=1)
        ]

    if trend_data.empty or not ttp_columns or not country_columns:
        st.info("No data for the selected filters.")
        return

    # ── Melt ───────────────────────────────────────────────────────────────
    melted = _melt(trend_data, ttp_columns, country_columns, selected_country)
    if melted.empty:
        st.info("No TTP data after applying filters.")
        return

    ttp_counts = melted.groupby(["report_date", "TTP"]).size().reset_index(name="count")
    top_ttps = melted.groupby("TTP").size().sort_values(ascending=False).head(8).index.tolist()

    # ── Overall forecast ───────────────────────────────────────────────────
    st.markdown('<h3 class="glow-text">Technique Evolution Timeline with ML Forecast</h3>',
                unsafe_allow_html=True)

    forecast_df, forecast_trend, diagnostics = None, None, {}
    if ML_AVAILABLE:
        from ml.forecasting import forecast_overall
        daily = melted.groupby("report_date").size().reset_index(name="count")
        daily_json = daily.assign(report_date=daily["report_date"].astype(str)).to_json(orient="records")
        with st.spinner("Generating overall ML forecast…"):
            forecast_df, forecast_trend, diagnostics = forecast_overall(daily_json, periods=4)

    st.plotly_chart(trend_line_chart(ttp_counts, top_ttps, forecast_df), use_container_width=True)

    if forecast_df is not None and forecast_trend is not None:
        direction = "increasing" if forecast_trend > 0 else "decreasing" if forecast_trend < 0 else "stable"
        t_color = "#ff4444" if forecast_trend > 0 else "#44ff44" if forecast_trend < 0 else "#ffff00"
        method = diagnostics.get("method", "ML")
        r2 = diagnostics.get("r2", 0.0)
        rmse = diagnostics.get("rmse", 0.0)
        st.markdown(f"""
        <div style="padding:18px;background:linear-gradient(145deg,#2a2a2a,#1a1a1a);
             border:2px solid {t_color};border-radius:10px;margin:20px 0;">
          <h4 style="color:{t_color};margin-top:0;">Overall ML Forecast Analysis</h4>
          <p style="font-size:14px;">Threat activity is
            <span style="color:{t_color};">{direction}</span> over the next 4 weeks
            ({method}).
          </p>
          <p style="font-size:12px;color:#ccc;">
            R²={r2:.3f} | RMSE={rmse:.2f} |
            Avg predicted: {forecast_df['count'].mean():.1f} events/week |
            Trend coefficient: {forecast_trend:+.2f}
          </p>
        </div>
        """, unsafe_allow_html=True)

    # ── Per-attack forecasts ───────────────────────────────────────────────
    st.markdown("""
    <div style="margin-top:50px;padding:20px;background:linear-gradient(145deg,#1a1a1a,#2a2a2a);
         border:2px solid #00aaff;border-radius:15px;margin-bottom:20px;">
      <h3 class="glow-text">INDIVIDUAL ATTACK TYPE FORECASTS</h3>
      <p style="font-size:13px;color:#ccc;margin-top:8px;">
        Linear regression / exponential smoothing per attack vector with R², RMSE diagnostics,
        and security implications.
      </p>
    </div>
    """, unsafe_allow_html=True)

    if ML_AVAILABLE:
        from ml.forecasting import forecast_by_attack_type
        melted_json = (
            melted[["report_date", "TTP"]]
            .assign(report_date=melted["report_date"].astype(str))
            .to_json(orient="records")
        )
        with st.spinner("Generating individual attack type forecasts…"):
            attack_forecasts = forecast_by_attack_type(melted_json, periods=4, top_n=6)

        if attack_forecasts:
            tab_names = [t[:35] + "…" if len(t) > 35 else t for t in attack_forecasts]
            tabs = st.tabs(tab_names)
            for tab, (ttp, fd) in zip(tabs, attack_forecasts.items()):
                with tab:
                    _render_attack_tab(ttp, fd)
        else:
            st.warning("Insufficient data for individual attack forecasts (need ≥2 data points per TTP).")
    else:
        st.error("ML forecasting requires scikit-learn: `pip install scikit-learn`")

    # ── Course recommendations ─────────────────────────────────────────────
    st.markdown('<h3 class="glow-text" style="margin-top:50px;">ML-Driven Suggestions for Course Development</h3>',
                unsafe_allow_html=True)

    if ML_AVAILABLE:
        from ml.recommendations import recommend_courses
        flat_ttps = tuple(melted["TTP"].dropna().unique().tolist())
        with st.spinner("Analysing threat patterns for course recommendations…"):
            recs = recommend_courses(flat_ttps, forecast_trend)

        _render_recommendations(recs)
    else:
        st.error("ML recommendations require scikit-learn.")


# ── Sub-renderers ─────────────────────────────────────────────────────────────

def _render_attack_tab(ttp: str, fd: dict) -> None:
    st.markdown(f"<h4 style='color:#ffff00;'>{ttp}</h4>", unsafe_allow_html=True)
    st.plotly_chart(individual_forecast_chart(ttp, fd), use_container_width=True)

    t_color = "#ff4444" if fd["trend"] > 0 else "#44ff44" if fd["trend"] < 0 else "#ffff00"
    ch_color = "#ff4444" if fd["change_percentage"] > 0 else "#44ff44"

    c1, c2, c3 = st.columns(3)
    _stat_card(c1, "Trend Direction", fd["trend_direction"].upper(),
               f"Change: {fd['trend']:+.1f} events", t_color)
    _stat_card(c2, "Avg Forecast", f"{fd['avg_forecast']:.1f}",
               f"events/week | Method: {fd['method']}", "#ffaa00")
    _stat_card(c3, "Change Rate", f"{fd['change_percentage']:+.1f}%",
               f"vs historical avg | R²={fd['r2']:.3f}", ch_color)

    if fd["trend"] > 0:
        alert, note = "🔴 HIGH PRIORITY", (
            f"<strong style='color:#ff4444;'>Immediate action required</strong> — "
            f"upward trend ({fd['change_percentage']:+.1f}%). "
            "Deploy enhanced monitoring and targeted awareness training."
        )
    elif fd["trend"] < 0:
        alert, note = "🟢 POSITIVE TREND", (
            f"<strong style='color:#44ff44;'>Defensive measures effective</strong> — "
            f"declining ({fd['change_percentage']:.1f}%). "
            "Maintain current protocols; monitor for resurgence."
        )
    else:
        alert, note = "🟡 STABLE PATTERN", (
            "<strong style='color:#ffff00;'>Consistent threat level</strong> — "
            "continue baseline protocols; watch for sudden shifts."
        )

    st.markdown(f"""
    <div style="margin-top:18px;padding:18px;background:linear-gradient(145deg,#1a1a1a,#2a2a2a);
         border-left:4px solid {t_color};border-radius:8px;">
      <h5 style="color:#ffff00;margin-top:0;">{alert} — Security Implications</h5>
      <p style="font-size:13px;color:#ccc;line-height:1.6;">{note}</p>
      <p style="font-size:11px;color:#888;margin-top:12px;font-style:italic;">
        Prediction: {fd['avg_forecast']:.1f} avg weekly occurrences (next 4 weeks, 95% CI)
      </p>
    </div>
    """, unsafe_allow_html=True)


def _stat_card(col, title: str, value: str, sub: str, color: str) -> None:
    col.markdown(f"""
    <div style="background:linear-gradient(145deg,#2a2a2a,#1a1a1a);padding:15px;
         border-radius:8px;border:2px solid {color};">
      <h4 style="color:{color};margin:0;font-size:14px;">{title}</h4>
      <p style="font-size:24px;margin:10px 0 0;color:{color};font-weight:bold;">{value}</p>
      <p style="font-size:10px;color:#ccc;margin:4px 0 0;">{sub}</p>
    </div>
    """, unsafe_allow_html=True)


def _render_recommendations(recs: dict) -> None:
    c1, c2, c3 = st.columns(3)
    _rec_card(c1, f"Priority Courses <span style='font-size:10px;color:#00aaff;'>{recs['ml_confidence']*100:.0f}% conf.</span>",
              recs["priority_courses"], "#ffff00")
    _rec_card(c2, "Priority Simulations", recs["priority_simulations"], "#ffaa00")
    _rec_card(c3, "Zero-Day Classes",     recs["priority_zero_day"],    "#44ff44")


def _rec_card(col, title: str, items: list, color: str) -> None:
    inner = "".join(f'<p style="font-size:11px;color:#ccc;margin:6px 0;">{i+1}. {c}</p>'
                    for i, c in enumerate(items[:6]))
    col.markdown(
        f'<div style="background:linear-gradient(145deg,#2a2a2a,#1a1a1a);padding:15px;'
        f'border-radius:10px;border:1px solid {color};height:350px;overflow-y:auto;">'
        f'<h4 style="color:{color};margin-top:0;">{title}</h4>{inner}</div>',
        unsafe_allow_html=True,
    )


# ── Helpers ───────────────────────────────────────────────────────────────────

def _melt(df: pd.DataFrame, ttp_columns, country_columns, selected_country: str) -> pd.DataFrame:
    melted = df.melt(
        id_vars=list(country_columns) + ["report_date"],
        value_vars=ttp_columns, var_name="ttp_col", value_name="TTP",
    )
    if melted["TTP"].apply(lambda x: isinstance(x, (list, tuple, set))).any():
        melted = melted.explode("TTP")
    melted = melted.dropna(subset=["TTP"])
    melted = melted[melted["TTP"] != "None"]
    melted = melted.melt(
        id_vars=["report_date", "TTP"], value_vars=list(country_columns),
        var_name="country_col", value_name="country",
    )
    melted = melted.dropna(subset=["country"])
    melted = melted[melted["country"] != "None"]
    if selected_country != "All Regions":
        melted = melted[melted["country"] == selected_country]
    return melted
