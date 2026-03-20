#!/usr/bin/env python3
# main.py
"""
Nimblr Threat Intelligence Dashboard — entry point.

Run with:
    streamlit run main.py
"""
from __future__ import annotations
import sys, os
# Ensure app/ is on the path when running from repo root
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "app"))

import streamlit as st

st.set_page_config(
    page_title="Nimblr Threat Intelligence",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Global CSS (no version-specific class names) ──────────────────────────────
st.markdown("""
<style>
  .glow-text {
      color: #ffff00;
      text-shadow: 0 0 8px rgba(255,255,0,.5);
      font-family: 'Courier New', monospace;
  }
  .metric-container {
      background: linear-gradient(145deg,#1a1a1a,#2a2a2a);
      border: 1px solid #ffff00;
      border-radius: 10px;
      padding: 20px;
      box-shadow: 0 0 12px rgba(255,255,0,.15);
      margin: 10px 0;
  }
  .stButton > button {
      background: linear-gradient(45deg,#ffff00,#cccc00);
      color: #000;
      border: none;
      border-radius: 5px;
      font-weight: bold;
  }
  .stButton > button:hover {
      box-shadow: 0 0 16px rgba(255,255,0,.8);
      transform: translateY(-2px);
  }
</style>
""", unsafe_allow_html=True)

# ── Hero header ───────────────────────────────────────────────────────────────
st.markdown("""
<div style="text-align:center;padding:20px;
     background:linear-gradient(90deg,#111,#222);
     border-radius:10px;margin-bottom:24px;
     border:2px solid #ffff00;
     box-shadow:0 0 18px rgba(255,255,0,.25);">
  <h1 class="glow-text">THREAT INTELLIGENCE REPORT</h1>
</div>
""", unsafe_allow_html=True)

# ── Sidebar navigation ────────────────────────────────────────────────────────
st.sidebar.markdown("""
<div style="text-align:center;padding:12px;
     background:linear-gradient(45deg,#ffff00,#cccc00);
     border-radius:8px;margin-bottom:18px;">
  <h3 style="color:#000;margin:0;">NAVIGATION</h3>
</div>
""", unsafe_allow_html=True)

page = st.sidebar.radio(
    "Select Intelligence Module:",
    ["Dashboard", "ML Intelligence", "Trends", "⚙️ Run Pipeline", "About"],
    label_visibility="collapsed",
)

# ── Load data (cached) ────────────────────────────────────────────────────────
from data_loader import fetch_reports, load_reports
from config import REPORTS_FOLDER

# Always attempt to sync from GitHub on first load
with st.spinner("Syncing reports from GitHub…"):
    fetch_reports(REPORTS_FOLDER)

try:
    items = load_reports(REPORTS_FOLDER)
    ttp_columns     = [c for c in items.columns if c.lower().startswith("ttp_desc")]
    country_columns = [c for c in items.columns if c.lower().startswith("country_")]
    data_ok = True
except RuntimeError as err:
    data_ok = False
    if page not in ("⚙️ Run Pipeline", "About"):
        st.error(str(err))
        st.info("Go to **⚙️ Run Pipeline** in the sidebar to generate your first report.")

# ── Pages ─────────────────────────────────────────────────────────────────────

if page == "About":
    _render_about()

elif page == "⚙️ Run Pipeline":
    _render_pipeline()

elif not data_ok:
    pass   # error already shown above

elif page == "Dashboard":
    from pages.dashboard import render
    render(items, ttp_columns, country_columns)

elif page == "ML Intelligence":
    from pages.ml_intelligence import render
    render(items, ttp_columns, country_columns)

elif page == "Trends":
    from pages.trends import render
    render(items, ttp_columns, country_columns)

# ── Footer ────────────────────────────────────────────────────────────────────
try:
    from sklearn.cluster import KMeans  # noqa: F401
    ml_status = "ML Active ✅"
except ImportError:
    ml_status = "ML Inactive — pip install scikit-learn"

st.markdown(f"""
<div style="margin-top:50px;padding:10px;text-align:center;
     background:linear-gradient(90deg,#ffff00,#cccc00);
     border-radius:5px;font-weight:bold;color:#000;">
  {ml_status} | Powered by MITRE ATT&CK |
  Developed by <a href="https://www.linkedin.com/in/ricardopinto110993/"
  target="_blank" style="color:#000;">Ricardo Mendes Pinto</a>
</div>
""", unsafe_allow_html=True)


# ── Page renderers (defined here to keep imports clean) ───────────────────────

def _render_pipeline() -> None:
    st.markdown('<h2 class="glow-text">⚙️ THREAT INTELLIGENCE PIPELINE</h2>', unsafe_allow_html=True)
    st.markdown("""
    <div style="padding:18px;background:linear-gradient(145deg,#1a1a1a,#2a2a2a);
         border:2px solid #00aaff;border-radius:12px;margin-bottom:24px;">
      <p style="font-size:14px;color:#ccc;margin:0;">
        Run the full pipeline directly from the dashboard — no need to run
        <code>threat_intel.py</code> separately.
        The pipeline polls all configured feeds, classifies TTPs, builds the XLSX report,
        and pushes it to your GitHub repo automatically.
      </p>
    </div>
    """, unsafe_allow_html=True)

    col1, col2 = st.columns(2)
    with col1:
        poll_days = st.slider("Poll window (days back)", min_value=1, max_value=7, value=1)
    with col2:
        push_github = st.checkbox("Push to GitHub after run", value=True)
        if push_github:
            from config import GITHUB_TOKEN
            if not GITHUB_TOKEN:
                st.warning("⚠️ GITHUB_TOKEN env var not set — push will fail.")

    if st.button("▶  Run Pipeline Now", use_container_width=True):
        status_box = st.empty()
        from data_loader import run_pipeline_and_push
        result_path = run_pipeline_and_push(
            days=poll_days,
            push_to_github=push_github,
            status_placeholder=status_box,
        )
        if result_path:
            st.success(f"✅ Pipeline complete! Report saved to `{result_path}`.")
            st.balloons()
        else:
            st.error("Pipeline failed — check logs above.")

    # ── Scheduler section ──────────────────────────────────────────────────
    st.markdown("---")
    st.markdown('<h3 class="glow-text">Automated Scheduling</h3>', unsafe_allow_html=True)
    st.markdown("""
    To run the pipeline automatically without keeping the dashboard open,
    use the standalone **`daily_runner.py`** script with a cron job or systemd timer:

    ```bash
    # Daily at 07:00 — save locally and push to GitHub
    0 7 * * * /usr/bin/python3 /path/to/daily_runner.py \\
        --days 1 --email you@example.com \\
        --countries "Sweden,Finland,Estonia,Latvia,Lithuania,Norway,Denmark"
    ```

    Or keep it running continuously:
    ```bash
    python daily_runner.py --loop --days 1
    ```

    The dashboard will pick up new reports automatically on the next page refresh.
    """)


def _render_about() -> None:
    try:
        from sklearn.cluster import KMeans  # noqa
        ml_badge = '<span style="color:#44ff44;">Active</span>'
    except ImportError:
        ml_badge = '<span style="color:#ff4444;">Inactive — install scikit-learn</span>'

    st.markdown(f"""
    <div style="padding:30px;background:linear-gradient(145deg,#1a1a1a,#2a2a2a);
         border:2px solid #ffff00;border-radius:15px;margin:20px 0;">
      <h2 class="glow-text">ML-Powered Threat Intelligence Platform</h2>

      <h3 style="color:#ffff00;margin-top:28px;">Machine Learning Pipeline</h3>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:16px;">
        <div style="background:#222;padding:14px;border-radius:8px;border-left:4px solid #00aaff;">
          <h4 style="color:#00aaff;">KMeans + Cosine Similarity</h4>
          <p style="font-size:13px;">TF-IDF clustering on full TTP text; actor types assigned via
          cosine similarity to archetype fingerprints rather than keyword rules.</p>
        </div>
        <div style="background:#222;padding:14px;border-radius:8px;border-left:4px solid #00aaff;">
          <h4 style="color:#00aaff;">Isolation Forest</h4>
          <p style="font-size:13px;">Anomaly detection on normalised TF-IDF embeddings
          (not hand-crafted 5-dim vectors).</p>
        </div>
        <div style="background:#222;padding:14px;border-radius:8px;border-left:4px solid #00aaff;">
          <h4 style="color:#00aaff;">Exponential Smoothing / Linear Regression</h4>
          <p style="font-size:13px;">Replaces polynomial regression which overfit on small datasets.
          Reports R² and RMSE per forecast.</p>
        </div>
        <div style="background:#222;padding:14px;border-radius:8px;border-left:4px solid #00aaff;">
          <h4 style="color:#00aaff;">TF-IDF with Bigrams</h4>
          <p style="font-size:13px;">Course recommendations weighted by actual TF-IDF importance scores,
          not arbitrary keyword counts.</p>
        </div>
      </div>

      <h3 style="color:#ffff00;margin-top:28px;">Risk Assessment Frameworks</h3>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:16px;">
        <div style="background:#222;padding:14px;border-radius:8px;border-left:4px solid #ffff00;">
          <h4 style="color:#ffff00;">ISO 27005</h4>
          <p style="font-size:13px;">Threat frequency · geographic spread · source diversity</p>
        </div>
        <div style="background:#222;padding:14px;border-radius:8px;border-left:4px solid #ffaa00;">
          <h4 style="color:#ffaa00;">NIST SP 800-30</h4>
          <p style="font-size:13px;">Likelihood · impact · vulnerability based on technique diversity</p>
        </div>
      </div>

      <h3 style="color:#ffff00;margin-top:28px;">Technical Stack</h3>
      <p style="font-size:14px;line-height:1.8;color:#ccc;">
        <strong>ML Libraries:</strong> scikit-learn · statsmodels (optional)<br>
        <strong>Data:</strong> pandas · numpy<br>
        <strong>Visualisation:</strong> plotly · streamlit<br>
        <strong>Feeds:</strong> feedparser · BeautifulSoup · requests<br>
        <strong>ML Status:</strong> {ml_badge}
      </p>

      <div style="margin-top:36px;padding:18px;
           background:linear-gradient(45deg,#ffff00,#cccc00);border-radius:8px;">
        <p style="color:#000;font-weight:bold;text-align:center;margin:0;">
          Developed by
          <a href="https://www.linkedin.com/in/ricardopinto110993/"
             target="_blank" style="color:#000;">Ricardo Mendes Pinto</a>
        </p>
      </div>
    </div>
    """, unsafe_allow_html=True)
