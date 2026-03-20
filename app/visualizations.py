# visualizations.py
"""
Plotly chart helpers.  Every function returns a go.Figure — never calls st.* directly.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import pycountry


# ── Theme ──────────────────────────────────────────────────────────────────────

PALETTE = ["#ffff00", "#ffaa00", "#ff4444", "#44ff44", "#00aaff", "#aa44ff", "#ff8844", "#44ffaa"]

def _theme(**overrides) -> dict:
    base = dict(
        paper_bgcolor="#0a0a0a",
        plot_bgcolor="#1a1a1a",
        font=dict(color="#ffffff", family="Courier New"),
        colorway=PALETTE,
        margin=dict(l=0, r=0, t=40, b=20),
    )
    base.update(overrides)
    return base


# ── Risk gauge ─────────────────────────────────────────────────────────────────

def risk_gauge(score: float, framework: str) -> go.Figure:
    from risk_scoring import get_risk_level
    _, color = get_risk_level(score)
    fig = go.Figure(go.Indicator(
        mode="gauge+number+delta",
        value=score,
        domain={"x": [0, 1], "y": [0, 1]},
        title={"text": f"{framework} Risk Score", "font": {"color": "#ffff00", "size": 16}},
        delta={"reference": 50,
               "increasing": {"color": "#ff4444"},
               "decreasing": {"color": "#44ff44"}},
        gauge={
            "axis": {"range": [None, 100], "tickcolor": "#ffff00"},
            "bar": {"color": color, "thickness": 0.8},
            "bgcolor": "#2a2a2a",
            "borderwidth": 2,
            "bordercolor": "#ffff00",
            "steps": [
                {"range": [0, 50],  "color": "rgba(68,255,68,0.2)"},
                {"range": [50, 75], "color": "rgba(255,170,0,0.2)"},
                {"range": [75, 100],"color": "rgba(255,68,68,0.2)"},
            ],
            "threshold": {"line": {"color": "#ffffff", "width": 4},
                          "thickness": 0.75, "value": score},
        },
    ))
    fig.update_layout(**_theme(height=300, font=dict(color="#ffffff", size=12, family="Courier New")))
    return fig


# ── Globe ──────────────────────────────────────────────────────────────────────

def _country_to_iso3(name: str) -> str | None:
    try:
        return pycountry.countries.lookup(name).alpha_3
    except LookupError:
        return None


def globe_chart(highlighted_countries: list[str]) -> go.Figure:
    iso_highlighted = {_country_to_iso3(c) for c in highlighted_countries if _country_to_iso3(c)}
    all_iso = [c.alpha_3 for c in pycountry.countries]
    z = [1 if code in iso_highlighted else 0 for code in all_iso]

    fig = go.Figure(go.Choropleth(
        locations=all_iso, z=z,
        colorscale=[[0, "#1a1a1a"], [1, "#ffff00"]],
        showscale=False,
        marker_line_color="#ffff00",
        marker_line_width=1,
    ))
    fig.update_geos(
        projection_type="orthographic",
        showcoastlines=True, coastlinecolor="#ffff00",
        showland=True, landcolor="#2a2a2a",
        showocean=True, oceancolor="#0a0a0a",
        showframe=False, bgcolor="#0a0a0a",
    )
    fig.update_layout(**_theme(
        title={"text": "Global Threat Distribution", "y": 0.95, "x": 0.5, "xanchor": "center"},
        height=400,
    ))
    return fig


# ── Horizontal bar ─────────────────────────────────────────────────────────────

def hbar_chart(
    df: pd.DataFrame,
    x_col: str,
    y_col: str,
    title: str,
    height: int = 400,
    truncate_y: int = 45,
) -> go.Figure:
    labels = df[y_col].apply(lambda v: str(v)[:truncate_y] + "…" if len(str(v)) > truncate_y else str(v))
    fig = go.Figure(go.Bar(
        x=df[x_col], y=labels,
        orientation="h",
        text=df[x_col], textposition="auto",
        marker=dict(
            color=df[x_col],
            colorscale=[[0, "#ffaa00"], [1, "#ffff00"]],
            line=dict(color="#ffff00", width=1),
        ),
    ))
    fig.update_layout(**_theme(
        title={"text": title, "y": 0.95, "x": 0.5, "xanchor": "center"},
        height=height,
        yaxis=dict(automargin=True, tickfont=dict(size=10)),
    ))
    return fig


# ── Vertical bar ──────────────────────────────────────────────────────────────

def vbar_chart(df: pd.DataFrame, x_col: str, y_col: str, title: str = "", height: int = 400) -> go.Figure:
    fig = go.Figure(go.Bar(
        x=df[x_col], y=df[y_col],
        text=df[y_col], textposition="auto",
        marker=dict(
            color=df[y_col],
            colorscale=[[0, "#ffaa00"], [1, "#ffff00"]],
            line=dict(color="#ffff00", width=1),
        ),
    ))
    fig.update_layout(**_theme(
        height=height,
        xaxis=dict(tickangle=45, tickfont=dict(size=10)),
        yaxis=dict(title=dict(text="Threat Events", font=dict(color="#ffff00"))),
    ))
    return fig


# ── Heatmap ───────────────────────────────────────────────────────────────────

def heatmap_chart(
    df: pd.DataFrame,
    x_col: str,
    y_col: str,
    title: str,
    height: int = 500,
) -> go.Figure:
    pivot = df.pivot(index=y_col, columns=x_col, values="count").fillna(0)
    z = pivot.values
    text = np.where(z > 0, z.astype(int), "")

    fig = go.Figure(go.Heatmap(
        z=z, x=list(pivot.columns), y=list(pivot.index),
        colorscale=[[0, "#1a1a1a"], [0.5, "#ffaa00"], [1, "#ffff00"]],
        text=text, texttemplate="%{text}",
        textfont={"size": 10, "color": "#ffffff"},
        hovertemplate=f"{x_col}: %{{x}}<br>{y_col}: %{{y}}<br>Count: %{{z}}<extra></extra>",
        showscale=True, xgap=2, ygap=2,
    ))
    fig.update_layout(**_theme(
        title={"text": title, "y": 0.95, "x": 0.5, "xanchor": "center"},
        height=height,
        xaxis={"showgrid": False, "tickangle": 45},
        yaxis={"showgrid": False},
    ))
    return fig


# ── Trend line ────────────────────────────────────────────────────────────────

def trend_line_chart(
    ttp_counts: pd.DataFrame,
    top_ttps: list[str],
    forecast_df: pd.DataFrame | None = None,
    height: int = 500,
) -> go.Figure:
    fig = go.Figure()
    for i, ttp in enumerate(top_ttps):
        subset = ttp_counts[ttp_counts["TTP"] == ttp].sort_values("report_date")
        color = PALETTE[i % len(PALETTE)]
        fig.add_trace(go.Scatter(
            x=subset["report_date"], y=subset["count"],
            mode="lines+markers", name=ttp,
            line=dict(color=color, width=3),
            marker=dict(size=8, color=color, line=dict(color="#ffffff", width=1)),
        ))

    if forecast_df is not None and not forecast_df.empty:
        fig.add_trace(go.Scatter(
            x=forecast_df["report_date"], y=forecast_df["count"],
            mode="lines+markers", name="ML Forecast",
            line=dict(color="#00aaff", width=3, dash="dash"),
            marker=dict(size=10, color="#00aaff", symbol="diamond"),
        ))
        fig.add_trace(go.Scatter(
            x=pd.concat([forecast_df["report_date"], forecast_df["report_date"][::-1]]),
            y=pd.concat([forecast_df["upper_bound"], forecast_df["lower_bound"][::-1]]),
            fill="toself", fillcolor="rgba(0,170,255,0.2)",
            line=dict(color="rgba(255,255,255,0)"),
            name="95% CI", showlegend=True,
        ))

    fig.update_layout(**_theme(
        height=height,
        xaxis=dict(title=dict(text="Report Period", font=dict(color="#ffff00"))),
        yaxis=dict(title=dict(text="Threat Occurrences", font=dict(color="#ffff00")), rangemode="tozero"),
        legend=dict(bgcolor="rgba(42,42,42,0.8)", bordercolor="#ffff00", borderwidth=1),
    ))
    return fig


# ── Individual attack forecast ────────────────────────────────────────────────

def individual_forecast_chart(ttp: str, forecast_data: dict, height: int = 400) -> go.Figure:
    hist = forecast_data["historical"]
    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=hist["report_date"], y=hist["count"],
        mode="lines+markers", name="Historical",
        line=dict(color="#ffff00", width=3),
        marker=dict(size=8, color="#ffff00", line=dict(color="#ffffff", width=1)),
    ))
    fig.add_trace(go.Scatter(
        x=forecast_data["forecast_dates"], y=forecast_data["forecast_values"],
        mode="lines+markers", name="ML Forecast",
        line=dict(color="#00aaff", width=3, dash="dash"),
        marker=dict(size=10, color="#00aaff", symbol="diamond"),
    ))
    fig.add_trace(go.Scatter(
        x=pd.concat([pd.Series(forecast_data["forecast_dates"]),
                     pd.Series(forecast_data["forecast_dates"][::-1])]),
        y=pd.concat([pd.Series(forecast_data["confidence_upper"]),
                     pd.Series(forecast_data["confidence_lower"][::-1])]),
        fill="toself", fillcolor="rgba(0,170,255,0.2)",
        line=dict(color="rgba(255,255,255,0)"),
        name="95% CI", showlegend=True,
    ))
    fig.update_layout(**_theme(
        height=height,
        xaxis=dict(title=dict(text="Date", font=dict(color="#ffff00", size=12))),
        yaxis=dict(title=dict(text="Occurrences", font=dict(color="#ffff00", size=12)), rangemode="tozero"),
        legend=dict(bgcolor="rgba(42,42,42,0.9)", bordercolor="#ffff00", borderwidth=1),
    ))
    return fig


# ── Pie / donut ───────────────────────────────────────────────────────────────

def pie_chart(labels: list, values: list, title: str, height: int = 400) -> go.Figure:
    fig = go.Figure(go.Pie(
        labels=labels, values=values,
        marker=dict(colors=PALETTE, line=dict(color="#ffffff", width=2)),
        textinfo="label+percent", textfont=dict(size=11),
        hovertemplate="<b>%{label}</b><br>Allocation: %{value:.1f}%<extra></extra>",
    ))
    fig.update_layout(**_theme(
        height=height,
        title={"text": title, "y": 0.98, "x": 0.5, "xanchor": "center"},
    ))
    return fig


# ── Geographic risk bar ───────────────────────────────────────────────────────

def geo_risk_bar(geo_forecasts: dict, height: int = 400) -> go.Figure:
    _risk_map = {"CRITICAL": (4, "#ff4444"), "ELEVATED": (3, "#ffaa00"),
                 "MODERATE": (2, "#ffff00"), "LOW": (1, "#44ff44")}
    countries, scores, colors, labels = [], [], [], []
    for country, fc in geo_forecasts.items():
        s, c = _risk_map.get(fc["risk_level"], (1, "#888888"))
        countries.append(country)
        scores.append(s)
        colors.append(c)
        labels.append(fc["risk_level"])

    fig = go.Figure(go.Bar(
        y=countries, x=scores, orientation="h",
        marker=dict(color=colors, line=dict(color="#ffffff", width=1)),
        text=labels, textposition="auto",
        hovertemplate="<b>%{y}</b><br>Risk: %{text}<br>Score: %{x}<extra></extra>",
    ))
    fig.update_layout(**_theme(
        height=height,
        title={"text": "Regional Risk Forecast (Next 4 Weeks)", "y": 0.98, "x": 0.5, "xanchor": "center"},
        xaxis=dict(title=dict(text="Risk Level", font=dict(color="#ffff00")), range=[0, 5]),
        yaxis=dict(automargin=True),
    ))
    return fig
