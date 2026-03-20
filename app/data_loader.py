# data_loader.py
"""
Data loading, GitHub sync, and integrated threat-intel runner.

Key responsibilities:
  - fetch_reports()       : pull XLSX files from GitHub into local cache
  - load_reports()        : parse all cached XLSX files into a DataFrame
  - upload_report()       : push a new XLSX back to GitHub (via API)
  - run_pipeline_and_push(): full end-to-end: poll feeds → build XLSX → push to GitHub
                             This replaces the need to run threat_intel.py separately.
"""
from __future__ import annotations

import base64
import glob
import io
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import requests
import streamlit as st

from config import API_URL, GITHUB_TOKEN, GITHUB_USER, GITHUB_REPO, GITHUB_BRANCH, REPORTS_FOLDER, FEEDS

logger = logging.getLogger(__name__)

# ── HTTP helpers ──────────────────────────────────────────────────────────────

def _github_headers() -> dict:
    h = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        h["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    return h


# ── GitHub fetch ──────────────────────────────────────────────────────────────

@st.cache_data(ttl=1800, show_spinner=False)
def fetch_reports(local_folder: str = REPORTS_FOLDER) -> list[str]:
    """
    List the GitHub reports folder and download any XLSX files not yet cached locally.
    Returns list of local file paths.
    """
    os.makedirs(local_folder, exist_ok=True)
    try:
        r = requests.get(API_URL, headers=_github_headers(), timeout=15)
        r.raise_for_status()
        files = r.json()
    except Exception as exc:
        st.warning(f"Could not reach GitHub to check for new reports: {exc}")
        # Fall back to whatever is cached locally
        return glob.glob(f"{local_folder}/ttp_reports_*.xlsx")

    downloaded: list[str] = []
    for file in files:
        name: str = file.get("name", "")
        download_url: str = file.get("download_url", "")
        if not (name.startswith("ttp_reports_") and name.endswith(".xlsx")):
            continue
        local_path = os.path.join(local_folder, name)
        if not os.path.exists(local_path):
            try:
                fr = requests.get(download_url, headers=_github_headers(), timeout=30)
                fr.raise_for_status()
                with open(local_path, "wb") as fh:
                    fh.write(fr.content)
                logger.info("Downloaded %s", name)
            except Exception as exc:
                st.warning(f"Failed to download {name}: {exc}")
                continue
        downloaded.append(local_path)

    # Include any pre-existing local files not on GitHub
    for local in glob.glob(f"{local_folder}/ttp_reports_*.xlsx"):
        if local not in downloaded:
            downloaded.append(local)

    return downloaded


# ── Local report loading ──────────────────────────────────────────────────────

@st.cache_data(ttl=1800, show_spinner=False)
def load_reports(folder: str = REPORTS_FOLDER) -> pd.DataFrame:
    """
    Read all cached XLSX report files and merge into a single DataFrame.
    Raises RuntimeError if no valid data is found (caller handles UI).
    """
    files = glob.glob(f"{folder}/ttp_reports_*.xlsx")
    if not files:
        raise RuntimeError("No report files found locally. Run the pipeline or check GitHub.")

    all_data: list[pd.DataFrame] = []
    for f in files:
        try:
            xls = pd.ExcelFile(f)
            sheet = "Human_Attacks" if "Human_Attacks" in xls.sheet_names else xls.sheet_names[0]
            df = pd.read_excel(xls, sheet_name=sheet)
            date_str = Path(f).stem.replace("ttp_reports_", "")
            df["report_date"] = pd.to_datetime(date_str, format="%d%m%y", errors="coerce")
            all_data.append(df)
        except Exception as exc:
            logger.warning("Could not read %s: %s", f, exc)

    if not all_data:
        raise RuntimeError("All report files were unreadable.")

    combined = pd.concat(all_data, ignore_index=True)
    combined = combined.dropna(subset=["report_date"])
    if combined.empty:
        raise RuntimeError("No valid rows after parsing dates.")
    return combined


# ── GitHub upload ─────────────────────────────────────────────────────────────

def upload_report_to_github(local_path: str) -> bool:
    """
    Upload a local XLSX file to the GitHub reports folder via the Contents API.
    Creates the file if absent, updates (replaces) if it already exists.
    Returns True on success.
    """
    if not GITHUB_TOKEN:
        st.error(
            "GITHUB_TOKEN environment variable is not set. "
            "Set it to allow the dashboard to push reports automatically."
        )
        return False

    filename = Path(local_path).name
    api_url = (
        f"https://api.github.com/repos/{GITHUB_USER}/{GITHUB_REPO}"
        f"/contents/{REPORTS_FOLDER}/{filename}"
    )

    with open(local_path, "rb") as fh:
        content_b64 = base64.b64encode(fh.read()).decode()

    # Check if file already exists (need its SHA to update)
    sha: str | None = None
    try:
        check = requests.get(api_url, headers=_github_headers(), timeout=10)
        if check.status_code == 200:
            sha = check.json().get("sha")
    except Exception:
        pass

    payload: dict = {
        "message": f"Auto-upload: {filename}",
        "content": content_b64,
        "branch": GITHUB_BRANCH,
    }
    if sha:
        payload["sha"] = sha

    try:
        resp = requests.put(api_url, headers=_github_headers(),
                            data=json.dumps(payload), timeout=30)
        resp.raise_for_status()
        logger.info("Uploaded %s to GitHub", filename)
        return True
    except Exception as exc:
        st.error(f"GitHub upload failed: {exc}")
        return False


# ── Integrated pipeline ───────────────────────────────────────────────────────

def run_pipeline_and_push(
    days: int = 1,
    push_to_github: bool = True,
    status_placeholder=None,
) -> str | None:
    """
    Full pipeline: poll feeds → classify → build XLSX → push to GitHub.
    This replaces running threat_intel.py as a separate script.

    Imports threat_intel lazily so the dashboard works even without it on PATH.
    Returns the local path of the generated XLSX, or None on failure.
    """

    def _status(msg: str) -> None:
        logger.info(msg)
        if status_placeholder is not None:
            status_placeholder.info(msg)

    _status("🔄 Importing pipeline modules…")
    try:
        from threat_intel import GeoIPResolver, poll_all_feeds, merge_listlike, pad_lists
    except ImportError as exc:
        st.error(
            f"Could not import threat_intel.py: {exc}\n"
            "Make sure threat_intel.py is in the same directory as the app."
        )
        return None

    from openpyxl.styles import Alignment
    from openpyxl.utils import get_column_letter

    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    _status(f"📡 Polling {len(FEEDS)} feeds (since {since.date()})…")

    geoip = GeoIPResolver()
    articles = poll_all_feeds(FEEDS, since, geoip)
    _status(f"✅ Collected {len(articles)} articles. Deduplicating…")

    if not articles:
        st.warning("No articles found in the polling window.")
        return None

    df = pd.DataFrame(articles)

    for col in ("affected_countries", "threat_actors", "ttp_desc"):
        if col not in df.columns:
            df[col] = [[] for _ in range(len(df))]

    df = df.groupby(["url", "title"], as_index=False).agg({
        "published_utc": "first",
        "source": "first",
        "ttp_desc": lambda x: merge_listlike(x),
        "threat_actors": lambda x: merge_listlike(x),
        "affected_countries": lambda x: merge_listlike(x),
    })

    def _expand(df: pd.DataFrame, col: str, prefix: str) -> pd.DataFrame:
        padded, n = pad_lists(df[col].tolist())
        if n == 0:
            padded = [[""] for _ in range(len(df))]
            n = 1
        sub = pd.DataFrame(padded, columns=[f"{prefix}_{i+1}" for i in range(n)])
        return pd.concat([df.drop(columns=[col]), sub], axis=1)

    df = _expand(df, "affected_countries", "country")
    df = _expand(df, "ttp_desc", "ttp_desc")
    df = _expand(df, "threat_actors", "actor")

    ttp_cols = [c for c in df.columns if c.startswith("ttp_desc_")]
    human_mask = df[ttp_cols].apply(
        lambda row: any("Phishing" in str(x) or "Spearphishing" in str(x) for x in row), axis=1
    )
    human_df   = df[human_mask].reset_index(drop=True)
    general_df = df[~human_mask].reset_index(drop=True)

    os.makedirs(REPORTS_FOLDER, exist_ok=True)
    filename = f"ttp_reports_{datetime.now().strftime('%d%m%y')}.xlsx"
    local_path = os.path.join(REPORTS_FOLDER, filename)

    _status(f"💾 Writing {len(df)} articles to {filename}…")
    with pd.ExcelWriter(local_path, engine="openpyxl") as writer:
        human_df.to_excel(writer, sheet_name="Human_Attacks", index=False)
        general_df.to_excel(writer, sheet_name="General_Attacks", index=False)
        for sheet in writer.sheets.values():
            for col in sheet.columns:
                max_len = max(len(str(cell.value)) if cell.value else 0 for cell in col)
                sheet.column_dimensions[get_column_letter(col[0].column)].width = min(max_len + 2, 80)
                for cell in col:
                    cell.alignment = Alignment(wrap_text=True, vertical="top")

    if push_to_github:
        _status("☁️  Pushing to GitHub…")
        success = upload_report_to_github(local_path)
        if success:
            _status(f"✅ Pipeline complete. {filename} uploaded to GitHub.")
        else:
            _status(f"⚠️  {filename} saved locally but GitHub upload failed.")
    else:
        _status(f"✅ Pipeline complete. {filename} saved locally (no GitHub push).")

    # Invalidate Streamlit's data cache so the new report loads immediately
    fetch_reports.clear()
    load_reports.clear()

    return local_path
