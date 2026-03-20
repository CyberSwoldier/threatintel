# config.py
"""
Central configuration — constants, GitHub settings, and feed list.
Edit this file to add new feeds, change the GitHub repo, or tune defaults.
"""
from __future__ import annotations
import os

# ── GitHub ─────────────────────────────────────────────────────────────────
GITHUB_USER   = "CyberSwoldier"
GITHUB_REPO   = "Threat-Intelligence-NIMBLR"
GITHUB_BRANCH = "main"
REPORTS_FOLDER = "reports"
GITHUB_TOKEN  = os.getenv("GITHUB_TOKEN", "")   # set env var to avoid rate limits

API_URL = (
    f"https://api.github.com/repos/{GITHUB_USER}/{GITHUB_REPO}"
    f"/contents/{REPORTS_FOLDER}?ref={GITHUB_BRANCH}"
)

# ── Risk scoring ───────────────────────────────────────────────────────────
NORDIC_BALTIC = [
    "Sweden", "Norway", "Denmark", "Finland", "Iceland",
    "Estonia", "Latvia", "Lithuania", "Poland",
]

# ── Runner defaults ─────────────────────────────────────────────────────────
RUNNER_POLL_DAYS    = 1       # how many days back to poll each run
RUNNER_LOOP_HOURS   = 24      # interval in loop mode
STATE_TTL_DAYS      = 30      # prune state entries older than this
STATE_FILE          = "ttp_state.json"

# ── Feed list ──────────────────────────────────────────────────────────────
FEEDS = [
    # ── Tier 1: High-volume daily news ──────────────────────────────────────
    "https://www.bleepingcomputer.com/feed/",
    "https://thehackernews.com/feeds/posts/default?alt=rss",
    "https://cybersecuritynews.com/feed/",
    "https://thecyberexpress.com/feed/",
    "https://securityaffairs.com/feed",
    "https://www.darkreading.com/rss.xml",
    "https://www.infosecurity-magazine.com/rss/news/",
    "https://www.securityweek.com/feed/",
    "https://www.cybersecuritydive.com/feeds/news/",
    "https://cybernews.com/feed/",
    "https://www.hackread.com/feed/",
    "https://www.bitdefender.com/en-us/blog/feed/",
    "https://www.helpnetsecurity.com/feed/",
    "https://www.scmagazine.com/feed",
    "https://www.theregister.com/security/headlines.atom",
    "https://arstechnica.com/security/feed/",
    "https://www.wired.com/feed/category/security/latest/rss",
    "https://www.zdnet.com/topic/security/rss.xml",
    "https://www.computerweekly.com/rss/IT-security.xml",
    "https://www.cyberscoop.com/feed/",
    "https://www.recordedfuture.com/feed",
    "https://cybernews.com/feed/",
    # ── Tier 2: Vendor threat research ──────────────────────────────────────
    "https://blog.talosintelligence.com/feeds/posts/default",
    "https://unit42.paloaltonetworks.com/feed/",
    "https://www.crowdstrike.com/blog/feed/",
    "https://www.microsoft.com/en-us/security/blog/feed/",
    "https://security.googleblog.com/feeds/posts/default",
    "https://aws.amazon.com/blogs/security/feed/",
    "https://www.mandiant.com/resources/blog/rss.xml",
    "https://www.proofpoint.com/us/blog/rss.xml",
    "https://securelist.com/feed/",
    "https://www.malwarebytes.com/blog/feed/",
    "https://www.sentinelone.com/blog/feed/",
    "https://www.elastic.co/security-labs/rss/feed.xml",
    "https://research.checkpoint.com/feed/",
    "https://www.trendmicro.com/en_us/research.rss",
    "https://www.fortinet.com/blog/threat-research.rss",
    "https://decoded.avast.io/feed/",
    "https://www.welivesecurity.com/feed/",
    "https://www.sophos.com/en-us/press-office/rssfeed.aspx",
    "https://blog.qualys.com/feed",
    "https://www.rapid7.com/blog/feed/",
    "https://www.tenable.com/blog/feed",
    "https://redcanary.com/blog/feed/",
    "https://www.huntress.com/blog/rss.xml",
    # ── Tier 3: Community / independent ─────────────────────────────────────
    "https://krebsonsecurity.com/feed/",
    "https://www.schneier.com/feed/atom/",
    "https://grahamcluley.com/feed/",
    "https://isc.sans.edu/rssfeed_full.xml",
    "https://www.reddit.com/r/netsec/new.rss",
    "https://www.reddit.com/r/cybersecurity/new.rss",
    "https://www.reddit.com/r/Malware/new.rss",
    "https://thecyberwire.com/feeds/rss.xml",
    "https://www.databreaches.net/feed/",
    # ── Tier 4: Government / CERT / National agencies ────────────────────────
    "https://www.cisa.gov/news-events/alerts.rss",
    "https://www.cisa.gov/news-events/cybersecurity-advisories/rss.xml",
    "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml",
    "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_Cyber.xml",
    "https://www.enisa.europa.eu/publications/rss-feeds",
    "https://www.cert.se/feed.rss",
    "https://www.ncsc.fi/en/rss.xml",
    "https://www.cert.dk/feed/rss",
    "https://www.cert.ee/feed",
    "https://www.cert.lv/en/feed",
    "https://www.cert.lt/en/feed/",
    "https://www.cert.be/en/feed/rss",
    "https://www.ncsc.ie/feed",
    "https://www.cyber.plc.gov.pl/rss/en/rss.xml",
    # ── Tier 5: Vulnerability / CVE tracking ────────────────────────────────
    "https://nvd.nist.gov/feeds/xml/cve/misc/nvd-rss.xml",
    "https://www.exploit-db.com/rss.xml",
    "https://vuldb.com/?rss.recent",
    "https://portswigger.net/daily-swig/feed/rss",
    # ── Tier 6: Dark web / breach intel ─────────────────────────────────────
    "https://dailydarkweb.net/feed/",
    # ── Tier 7: Nordic / regional ───────────────────────────────────────────
    "https://sakerhetskollen.se/aktuella-brott/rss",
    "https://inuit.se/blogg/rss.xml",
    "https://www.truesec.com/hub/feed",
    "https://www.f-secure.com/en/business/resources/rss",
]
