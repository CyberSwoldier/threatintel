# Nimblr Threat Intelligence Dashboard

ML-powered Streamlit dashboard for Nordic/Baltic cybersecurity threat intelligence.

---

## Quick Start

```bash
pip install -r requirements.txt

# Modular version (recommended)
streamlit run app/main.py

# Single-file version
streamlit run nimblr_dashboard_monolith.py
```

Set your GitHub token so the dashboard can push reports:
```bash
export GITHUB_TOKEN=ghp_your_token_here
```

---

## Two Versions

| | Monolith | Modular |
|---|---|---|
| File | `nimblr_dashboard_monolith.py` | `app/main.py` |
| Structure | Single file | 10 modules across `app/`, `app/ml/`, `app/pages/` |
| Use case | Quick deploy / Streamlit Cloud | Development / team projects |

Both versions are feature-identical.

---

## Built-In Pipeline  (no external script needed)

Go to **⚙️ Run Pipeline** in the sidebar. The dashboard will:
1. Poll all configured RSS/Atom feeds concurrently
2. Classify TTPs via MITRE ATT&CK regex patterns
3. Detect affected countries (spaCy NER + alias tables + GeoIP)
4. Build the XLSX report (Human_Attacks / General_Attacks sheets)
5. Push it to your GitHub repo automatically

> Set `GITHUB_TOKEN` env var for the push to work.

### Automated Scheduling (unattended)

Use `daily_runner.py` from the companion threat-intel scripts:

```bash
# Cron — daily at 07:00
0 7 * * * python3 /path/to/daily_runner.py \
    --days 1 --email you@example.com \
    --countries "Sweden,Finland,Estonia,Latvia,Lithuania,Norway,Denmark"

# Loop mode (stays alive)
python daily_runner.py --loop --days 1
```

---

## ML Improvements vs Original

| Area | Before | After |
|---|---|---|
| Caching | None — recomputes on every click | `@st.cache_data(ttl=1800)` on all ML + data functions |
| Forecasting | Polynomial regression (overfit on small N) | Exponential Smoothing + Linear fallback; reports R² & RMSE |
| Isolation Forest | 5 hand-crafted features | TF-IDF embeddings (normalised L2) |
| Actor classification | Keyword `if/else` rules | Cosine similarity vs archetype fingerprints |
| `ml_confidence` | Hardcoded 0.85 / 0.60 | Computed from clustering result |
| TF-IDF | Unigrams only | Bigrams (ngram_range=(1,2)) |
| CSS | Version-specific Streamlit class names | `.streamlit/config.toml` theme + stable class names |
| GitHub API | Unauthenticated (60 req/hr limit) | Bearer token via `GITHUB_TOKEN` env var |
| Nordic list | Included Vietnam | Correct list: SE NO DK FI IS EE LV LT PL |
| `load_reports` | Called `st.stop()` directly | Raises `RuntimeError` (caller handles UI) |
| Threat actors | Single actor per article | All matched actors → `actor_1..N` columns |

---

## Environment Variables

| Variable | Purpose |
|---|---|
| `GITHUB_TOKEN` | GitHub Personal Access Token for API reads & pushes |
| `SMTP_HOST` | SMTP server for daily_runner.py email digests |
| `SMTP_PORT` | SMTP port (default 587) |
| `SMTP_USER` | SMTP sender address |
| `SMTP_PASS` | SMTP password / app token |

---

## Modular Structure

```
app/
├── main.py              # Streamlit entry point
├── config.py            # Constants, FEEDS, GitHub settings
├── data_loader.py       # GitHub sync, XLSX loading, pipeline runner
├── risk_scoring.py      # ISO 27005 + NIST SP 800-30
├── visualizations.py    # All Plotly chart functions
├── ml/
│   ├── clustering.py    # KMeans + cosine similarity actor typing
│   ├── anomaly.py       # Isolation Forest on TF-IDF embeddings
│   ├── forecasting.py   # Exp smoothing + linear regression
│   ├── nlp.py           # TF-IDF bigram intelligence extraction
│   ├── prioritization.py# Multi-factor threat scoring + budget optimizer
│   └── recommendations.py # TF-IDF-weighted course recommendations
└── pages/
    ├── dashboard.py     # Weekly overview page
    ├── ml_intelligence.py # ML modules page
    └── trends.py        # Trends + forecasts + course recs page
.streamlit/
└── config.toml          # Dark theme (no version-specific CSS class names)
```

---

Developed by [Ricardo Mendes Pinto](https://www.linkedin.com/in/ricardopinto110993/)
