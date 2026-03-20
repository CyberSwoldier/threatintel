# ml/forecasting.py
"""
Time-series forecasting for threat trends.

Replaces polynomial regression (which overfit on 4-8 data points) with:
  - Simple Exponential Smoothing (statsmodels) when available — calibrated
    uncertainty intervals, handles small samples gracefully.
  - Linear regression fallback (scikit-learn) — honest and stable on small N.

Both return confidence intervals and model diagnostics (R², RMSE).
"""
from __future__ import annotations
import logging
from typing import Optional

import numpy as np
import pandas as pd
import streamlit as st

logger = logging.getLogger(__name__)

try:
    from sklearn.linear_model import LinearRegression
    from sklearn.metrics import mean_squared_error, r2_score
    SKLEARN_OK = True
except ImportError:
    SKLEARN_OK = False

try:
    from statsmodels.tsa.holtwinters import SimpleExpSmoothing
    STATSMODELS_OK = True
except ImportError:
    STATSMODELS_OK = False


def _linear_forecast(dates: pd.Series, counts: np.ndarray, periods: int) -> dict:
    """Linear regression forecast. Always available if scikit-learn is installed."""
    days = (dates - dates.min()).dt.days.values.reshape(-1, 1)
    model = LinearRegression()
    model.fit(days, counts)
    preds = model.predict(days)

    residuals = counts - preds
    std_err = float(np.std(residuals)) if len(residuals) > 1 else float(np.std(counts)) * 0.3
    r2 = float(r2_score(counts, preds))
    rmse = float(np.sqrt(mean_squared_error(counts, preds)))

    last_day = int(days[-1][0])
    future_days = np.array([[last_day + 7 * (i + 1)] for i in range(periods)])
    forecast_vals = np.maximum(model.predict(future_days), 0)
    last_date = dates.max()
    forecast_dates = pd.date_range(start=last_date + pd.Timedelta(days=7), periods=periods, freq="7D")

    trend = float(forecast_vals[-1] - counts[-1])

    return {
        "method": "Linear Regression",
        "forecast_dates": forecast_dates,
        "forecast_values": forecast_vals,
        "lower_bound": np.maximum(forecast_vals - 1.96 * std_err, 0),
        "upper_bound": forecast_vals + 1.96 * std_err,
        "trend": trend,
        "r2": r2,
        "rmse": rmse,
        "std_err": std_err,
    }


def _exp_smoothing_forecast(counts: np.ndarray, dates: pd.Series, periods: int) -> dict | None:
    """Simple Exponential Smoothing via statsmodels."""
    if not STATSMODELS_OK or len(counts) < 3:
        return None
    try:
        model = SimpleExpSmoothing(counts, initialization_method="estimated")
        fit = model.fit(optimized=True, use_brute=True)
        forecast_vals = np.maximum(fit.forecast(periods), 0)
        last_date = dates.max()
        forecast_dates = pd.date_range(start=last_date + pd.Timedelta(days=7), periods=periods, freq="7D")
        residuals = counts - fit.fittedvalues
        std_err = float(np.std(residuals))
        trend = float(forecast_vals[-1] - counts[-1])

        # R² against simple mean baseline
        ss_res = float(np.sum(residuals ** 2))
        ss_tot = float(np.sum((counts - counts.mean()) ** 2))
        r2 = 1 - ss_res / ss_tot if ss_tot > 0 else 0.0
        rmse = float(np.sqrt(np.mean(residuals ** 2)))

        return {
            "method": "Exponential Smoothing",
            "forecast_dates": forecast_dates,
            "forecast_values": forecast_vals,
            "lower_bound": np.maximum(forecast_vals - 1.96 * std_err, 0),
            "upper_bound": forecast_vals + 1.96 * std_err,
            "trend": trend,
            "r2": r2,
            "rmse": rmse,
            "std_err": std_err,
        }
    except Exception as exc:
        logger.warning("Exponential smoothing failed: %s", exc)
        return None


@st.cache_data(ttl=1800, show_spinner=False)
def forecast_overall(date_count_json: str, periods: int = 4) -> tuple[pd.DataFrame | None, float | None, dict]:
    """
    Overall threat volume forecast.
    date_count_json: JSON of {report_date, count} records (hashable for caching).
    Returns (forecast_df, trend_scalar, diagnostics_dict).
    """
    import json
    try:
        data = pd.DataFrame(json.loads(date_count_json))
        data["report_date"] = pd.to_datetime(data["report_date"])
        data = data.sort_values("report_date")
    except Exception:
        return None, None, {}

    if len(data) < 2:
        return None, None, {}

    counts = data["count"].values.astype(float)
    dates = data["report_date"]

    # Prefer exponential smoothing; fall back to linear
    result = _exp_smoothing_forecast(counts, dates, periods)
    if result is None:
        if not SKLEARN_OK:
            return None, None, {}
        result = _linear_forecast(dates, counts, periods)

    forecast_df = pd.DataFrame({
        "report_date": result["forecast_dates"],
        "count": result["forecast_values"],
        "lower_bound": result["lower_bound"],
        "upper_bound": result["upper_bound"],
        "type": "forecast",
    })
    diagnostics = {k: result[k] for k in ("method", "r2", "rmse", "std_err")}
    return forecast_df, result["trend"], diagnostics


@st.cache_data(ttl=1800, show_spinner=False)
def forecast_by_attack_type(
    melted_json: str,
    periods: int = 4,
    top_n: int = 6,
) -> dict | None:
    """
    Individual forecasts per TTP.
    melted_json: JSON of melted DataFrame with report_date + TTP columns.
    """
    import json
    if not SKLEARN_OK:
        return None
    try:
        melted = pd.DataFrame(json.loads(melted_json))
        melted["report_date"] = pd.to_datetime(melted["report_date"])
    except Exception:
        return None

    if melted.empty or "TTP" not in melted.columns:
        return None

    top_ttps = (
        melted.groupby("TTP").size()
        .sort_values(ascending=False)
        .head(top_n)
        .index.tolist()
    )

    results: dict = {}
    for ttp in top_ttps:
        sub = melted[melted["TTP"] == ttp]
        counts_df = sub.groupby("report_date").size().reset_index(name="count").sort_values("report_date")
        if len(counts_df) < 2:
            continue

        counts = counts_df["count"].values.astype(float)
        dates = counts_df["report_date"]

        res = _exp_smoothing_forecast(counts, dates, periods) or _linear_forecast(dates, counts, periods)

        avg_hist = float(counts.mean())
        avg_fc   = float(res["forecast_values"].mean())
        change_pct = ((avg_fc - avg_hist) / avg_hist * 100) if avg_hist > 0 else 0.0

        results[ttp] = {
            "historical": counts_df[["report_date", "count"]],
            "forecast_dates":    res["forecast_dates"],
            "forecast_values":   res["forecast_values"],
            "confidence_lower":  res["lower_bound"],
            "confidence_upper":  res["upper_bound"],
            "trend":             res["trend"],
            "trend_direction":   "increasing" if res["trend"] > 0 else "decreasing" if res["trend"] < 0 else "stable",
            "avg_forecast":      avg_fc,
            "avg_historical":    avg_hist,
            "change_percentage": change_pct,
            "method":            res["method"],
            "r2":                res["r2"],
            "rmse":              res["rmse"],
        }

    return results or None


@st.cache_data(ttl=1800, show_spinner=False)
def forecast_geographic_risk(
    country_timeline_json: str,
    nordic_countries: tuple,
    periods: int = 4,
) -> dict | None:
    """
    Per-country risk forecast for Nordic/Baltic region.
    """
    import json
    if not SKLEARN_OK:
        return None
    try:
        df = pd.DataFrame(json.loads(country_timeline_json))
        df["date"] = pd.to_datetime(df["date"])
    except Exception:
        return None

    if df.empty or len(df) < 5:
        return None

    country_counts = df.groupby(["date", "country"]).size().reset_index(name="count")
    regional_avg_weekly = float(country_counts.groupby("date")["count"].mean().mean())

    results: dict = {}
    for country in nordic_countries:
        sub = country_counts[country_counts["country"] == country].copy()
        if len(sub) < 2:
            results[country] = {
                "forecast_avg": regional_avg_weekly * 0.5,
                "historical_avg": 0,
                "trend": "unknown",
                "risk_level": "MODERATE",
                "confidence": "Low (no data)",
                "historical_count": 0,
            }
            continue

        counts = sub["count"].values.astype(float)
        dates  = sub["date"]
        res = _exp_smoothing_forecast(counts, dates, periods) or _linear_forecast(dates, counts, periods)

        avg_fc   = float(res["forecast_values"].mean())
        avg_hist = float(counts.mean())

        if avg_fc > avg_hist * 1.3:
            risk = "CRITICAL"
        elif avg_fc > avg_hist:
            risk = "ELEVATED"
        elif avg_fc > avg_hist * 0.7:
            risk = "MODERATE"
        else:
            risk = "LOW"

        confidence = "High" if len(sub) >= 4 else "Medium" if len(sub) >= 2 else "Low"

        results[country] = {
            "forecast_avg":    avg_fc,
            "historical_avg":  avg_hist,
            "trend":           "increasing" if res["trend"] > 0 else "decreasing",
            "risk_level":      risk,
            "confidence":      confidence,
            "historical_count": len(sub),
            "r2":              res["r2"],
            "method":          res["method"],
        }

    return results or None
