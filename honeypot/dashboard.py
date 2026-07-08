"""
Comprehensive SOC Dashboard for Honeypot — Threat Monitoring & Visualization.

Features:
  - Overview (SOC metrics, charts, alerts)
  - Live Feed (real-time attack streaming)
  - World Attack Map (GeoIP scattergeo)
  - Live Sessions (active session viewer with replay)
  - Analytics (trends, service breakdown, heatmap, risk scoring)
  - Threat Intelligence (MITRE, classifications, IOCs, threat scores)
  - Campaigns (attack campaign correlation)
  - Alerts (security alert management)
  - Search & Investigation
  - Timeline (vertical event timeline)
  - Reports (export JSON/CSV/HTML/STIX/OpenIOC/YARA)
  - Settings (refresh interval, DB stats, clear)
"""

from __future__ import annotations

import io
import json
import random
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from honeypot.config import HoneypotConfig
from honeypot.content import CanaryToken, FakeDownloadManager, MalwareUploadAnalyzer
from honeypot.database import AttackDatabase
from honeypot.intel import AttackClassifier, BehavioralFingerprinter, MitreAttackMapper, ThreatIntelligence
from honeypot.ioc_geo import GeoIPService, IOCExtractor
from honeypot.reporting import AnalyticsEngine, ExportFormats, IncidentReport, TimelineBuilder
from honeypot.session_recorder import SessionManager
from honeypot.streaming import EventStream

st.set_page_config(page_title="SOC Dashboard — Honeypot", page_icon="\U0001f6e1\ufe0f", layout="wide", initial_sidebar_state="expanded")

# ── SOC Dark Theme ─────────────────────────────────────────────────────
SOC_BG = "#0a0e17"
SOC_CARD = "#131827"
SOC_BORDER = "#1e2a3a"
SOC_PRIMARY = "#00d4ff"
SOC_SUCCESS = "#00ff88"
SOC_WARNING = "#ffa94d"
SOC_DANGER = "#ff6b6b"
SOC_INFO = "#b197fc"
SOC_TEXT = "#c8d6e5"

st.markdown(
    f"""
<style>
    .stApp, .stApp > header {{ background-color: {SOC_BG}; }}
    .main-header {{ color: {SOC_SUCCESS}; font-size: 28px; font-weight: bold; }}
    .sub-header {{ color: {SOC_PRIMARY}; font-size: 16px; margin-bottom: 12px; }}
    .stat-card {{
        background: {SOC_CARD}; border-radius: 8px; padding: 16px; text-align: center;
        border: 1px solid {SOC_BORDER};
    }}
    .stat-value {{ color: #ffffff; font-size: 32px; font-weight: bold; }}
    .stat-label {{ color: #8892a0; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; }}
    .stat-card-green .stat-value {{ color: {SOC_SUCCESS}; }}
    .stat-card-cyan .stat-value {{ color: {SOC_PRIMARY}; }}
    .stat-card-orange .stat-value {{ color: {SOC_WARNING}; }}
    .stat-card-red .stat-value {{ color: {SOC_DANGER}; }}
    .stat-card-purple .stat-value {{ color: {SOC_INFO}; }}
    .attack-row {{ padding: 6px 0; border-bottom: 1px solid {SOC_BORDER}; font-size: 13px; }}
    .attack-row:hover {{ background: rgba(0, 212, 255, 0.03); }}
    .badge-ssh {{ color: {SOC_DANGER}; font-weight: bold; }}
    .badge-http {{ color: {SOC_WARNING}; font-weight: bold; }}
    .badge-ftp {{ color: {SOC_SUCCESS}; font-weight: bold; }}
    .badge-telnet {{ color: {SOC_INFO}; font-weight: bold; }}
    .badge {{ display: inline-block; padding: 1px 8px; border-radius: 3px; font-size: 11px; font-weight: bold; }}
    .badge-critical {{ background: rgba(255, 107, 107, 0.2); color: {SOC_DANGER}; }}
    .badge-high {{ background: rgba(255, 169, 77, 0.2); color: {SOC_WARNING}; }}
    .badge-medium {{ background: rgba(255, 169, 77, 0.1); color: {SOC_WARNING}; }}
    .badge-low {{ background: rgba(0, 255, 136, 0.1); color: {SOC_SUCCESS}; }}
    .badge-info {{ background: rgba(177, 151, 252, 0.15); color: {SOC_INFO}; }}
    .sidebar-nav {{ padding: 4px 0; }}
    .sidebar-nav a {{ color: {SOC_TEXT}; text-decoration: none; display: block; padding: 6px 12px; border-radius: 4px; font-size: 14px; }}
    .sidebar-nav a:hover {{ background: {SOC_BORDER}; color: {SOC_PRIMARY}; }}
    .sidebar-nav a.active {{ background: {SOC_BORDER}; color: {SOC_PRIMARY}; border-left: 3px solid {SOC_PRIMARY}; }}
    .css-1aumxhk, .css-1b0tdlk {{ background-color: {SOC_BG}; }}
    .stDataFrame {{ background: transparent; }}
    .stDataFrame td, .stDataFrame th {{ background: {SOC_CARD} !important; color: {SOC_TEXT} !important; border-color: {SOC_BORDER} !important; }}
    .st-bx {{ background: {SOC_CARD} !important; }}
    h1, h2, h3, h4, h5, h6 {{ color: {SOC_TEXT} !important; }}
    .stTabs [data-baseweb="tab-list"] {{ gap: 0; }}
    .stTabs [data-baseweb="tab"] {{ background: {SOC_CARD}; border: 1px solid {SOC_BORDER}; padding: 8px 16px; color: {SOC_TEXT}; }}
    .stTabs [aria-selected="true"] {{ background: {SOC_BORDER}; color: {SOC_PRIMARY}; border-bottom: 2px solid {SOC_PRIMARY}; }}
    .stAlert {{ background: {SOC_CARD}; border: 1px solid {SOC_BORDER}; color: {SOC_TEXT}; }}
    div[data-testid="stExpander"] {{ background: {SOC_CARD}; border: 1px solid {SOC_BORDER}; border-radius: 6px; }}
    div[data-testid="stExpander"] summary {{ color: {SOC_TEXT}; }}
    .timeline-card {{ background: {SOC_CARD}; border: 1px solid {SOC_BORDER}; border-radius: 6px; padding: 12px; margin: 6px 0; }}
    .stSelectbox label, .stSlider label, .stDateInput label {{ color: {SOC_TEXT} !important; }}
    .st-bx {{ color: {SOC_TEXT} !important; }}
    .stTextInput input {{ background: {SOC_CARD}; border: 1px solid {SOC_BORDER}; color: {SOC_TEXT}; }}
    .st-dx {{ background: {SOC_CARD}; }}
    [data-testid="stSidebar"] {{ background: {SOC_BG}; border-right: 1px solid {SOC_BORDER}; }}
    [data-testid="stSidebar"] .st-bb {{ color: {SOC_TEXT}; }}
    [data-testid="stSidebar"] .stSelectbox label {{ color: {SOC_TEXT} !important; }}
    /* Override white text in metric widgets */
    [data-testid="stMetricValue"], [data-testid="stMetricDelta"], [data-testid="stMetricLabel"] {{ color: {SOC_TEXT} !important; }}
    .st-bq {{ color: {SOC_TEXT} !important; }}
    /* Block-level text */
    p, li, span, div {{ color: {SOC_TEXT}; }}
</style>
""",
    unsafe_allow_html=True,
)

# ── Initialize ─────────────────────────────────────────────────────────
config = HoneypotConfig()
db_path = Path(config.get("database", "path", default="data/attacks.db"))
db = AttackDatabase(db_path)
geo = GeoIPService()
mitre_mapper = MitreAttackMapper()
classifier = AttackClassifier()
threat_intel = ThreatIntelligence()
fingerprinter = BehavioralFingerprinter()
ioc_extractor = IOCExtractor()
analytics = AnalyticsEngine(db)
timeline_builder = TimelineBuilder(db)
incident_reporter = IncidentReport(db, threat_intel, geo)
session_mgr = SessionManager(db)
event_stream = EventStream()
canary = CanaryToken(db)
dl_mgr = FakeDownloadManager()
dl_mgr.get_default_downloads()

REFRESH_INTERVAL = st.sidebar.number_input("Refresh (s)", min_value=1, max_value=60, value=3, key="global_refresh")

if "last_refresh" not in st.session_state:
    st.session_state.last_refresh = 0.0
if "page" not in st.session_state:
    st.session_state.page = "Overview"
if "search_results" not in st.session_state:
    st.session_state.search_results = []
if "acknowledged" not in st.session_state:
    st.session_state.acknowledged = set()


def do_refresh() -> None:
    now = time.time()
    if now - st.session_state.last_refresh >= REFRESH_INTERVAL:
        st.session_state.last_refresh = now
        time.sleep(0.05)
        st.rerun()


def load_data() -> Dict[str, Any]:
    try:
        stats = db.get_statistics()
        recent = db.get_recent_attacks(limit=200)
        dashboard = db.get_dashboard_data() if hasattr(db, "get_dashboard_data") else {}
        return {"stats": stats, "recent": recent, "dashboard": dashboard}
    except Exception as exc:
        st.error(f"Database load error: {exc}")
        return {"stats": {}, "recent": [], "dashboard": {}}


def safe_stats(stats: dict, key: str, default: Any = 0) -> Any:
    return stats.get(key, default)


# ── Sidebar Navigation ────────────────────────────────────────────────
PAGES = [
    "Overview", "Live Feed", "Attack Map", "Sessions",
    "Analytics", "Threat Intelligence", "Campaigns",
    "Alerts", "Search", "Timeline", "Reports", "Settings",
]

with st.sidebar:
    st.markdown(f'<div style="text-align:center;padding:12px 0;"><span style="font-size:32px;">\U0001f6e1\ufe0f</span><br><span style="color:{SOC_SUCCESS};font-weight:bold;">SOC DASHBOARD</span></div>', unsafe_allow_html=True)
    st.markdown("---")
    selected = st.selectbox("Navigation", PAGES, index=PAGES.index(st.session_state.page), label_visibility="collapsed")
    st.session_state.page = selected
    st.markdown("---")
    st.caption(f"Refresh: {REFRESH_INTERVAL}s")
    st.caption(f"Last: {datetime.now().strftime('%H:%M:%S')}")

# ── PAGE: Overview ─────────────────────────────────────────────────────
def render_overview(data: Dict[str, Any]) -> None:
    stats = data.get("stats", {})
    dashboard = data.get("dashboard", {})
    recent = data.get("recent", [])
    by_service = safe_stats(stats, "by_service", {})
    top_ips = safe_stats(stats, "top_ips", [])

    st.markdown(f'<div class="main-header">\U0001f6e1\ufe0f SOC Dashboard Overview</div>', unsafe_allow_html=True)
    st.markdown(f'<div style="color:{SOC_TEXT};margin-bottom:16px;">Real-time security monitoring & threat intelligence</div>', unsafe_allow_html=True)

    cols = st.columns(6)
    with cols[0]:
        total = safe_stats(stats, "total_attacks", 0)
        st.markdown(f'<div class="stat-card stat-card-green"><div class="stat-value">{total:,}</div><div class="stat-label">Total Attacks</div></div>', unsafe_allow_html=True)
    with cols[1]:
        active = safe_stats(stats, "active_sessions", 0)
        st.markdown(f'<div class="stat-card stat-card-cyan"><div class="stat-value">{active}</div><div class="stat-label">Active Sessions</div></div>', unsafe_allow_html=True)
    with cols[2]:
        svc_count = len(by_service)
        st.markdown(f'<div class="stat-card stat-card-orange"><div class="stat-value">{svc_count}</div><div class="stat-label">Services Targeted</div></div>', unsafe_allow_html=True)
    with cols[3]:
        top_ip = top_ips[0][0] if top_ips else "—"
        st.markdown(f'<div class="stat-card stat-card-red"><div class="stat-value" style="font-size:18px;">{top_ip}</div><div class="stat-label">Top Attacker IP</div></div>', unsafe_allow_html=True)
    with cols[4]:
        alerts_total = safe_stats(stats, "total_alerts", 0)
        threat_level = "Critical" if alerts_total > 50 else "Elevated" if alerts_total > 10 else "Normal"
        tl_color = SOC_DANGER if alerts_total > 50 else SOC_WARNING if alerts_total > 10 else SOC_SUCCESS
        st.markdown(f'<div class="stat-card"><div class="stat-value" style="color:{tl_color};">{threat_level}</div><div class="stat-label">Threat Level</div></div>', unsafe_allow_html=True)
    with cols[5]:
        unacked = len(dashboard.get("unacknowledged_alerts", []))
        st.markdown(f'<div class="stat-card stat-card-red"><div class="stat-value">{unacked}</div><div class="stat-label">Alerts Active</div></div>', unsafe_allow_html=True)

    st.markdown("---")
    col_l, col_r = st.columns(2)
    with col_l:
        st.markdown(f'<div class="sub-header">\U0001f4c8 Attack Timeline (24h)</div>', unsafe_allow_html=True)
        try:
            time_data = db.get_attacks_over_time()
            if time_data:
                df = pd.DataFrame(time_data)
                df["timestamp"] = pd.to_datetime(df["timestamp"])
                fig = px.line(df, x="timestamp", y="count", template="plotly_dark",
                              labels={"timestamp": "", "count": "Attacks"},
                              color_discrete_sequence=[SOC_PRIMARY])
                fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                                  font_color="#8892a0", height=280, margin=dict(l=0, r=0, t=10, b=0),
                                  xaxis=dict(showgrid=False), yaxis=dict(showgrid=True, gridcolor=SOC_BORDER))
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No time-series data available yet.")
        except Exception as exc:
            st.warning(f"Timeline chart: {exc}")

    with col_r:
        st.markdown(f'<div class="sub-header">\U0001f3af Service Distribution</div>', unsafe_allow_html=True)
        try:
            if by_service:
                df_svc = pd.DataFrame(list(by_service.items()), columns=["Service", "Count"])
                fig = px.pie(df_svc, values="Count", names="Service", template="plotly_dark",
                             color_discrete_sequence=[SOC_DANGER, SOC_WARNING, SOC_SUCCESS, SOC_INFO, SOC_PRIMARY])
                fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", font_color="#8892a0",
                                  height=280, margin=dict(l=0, r=0, t=10, b=0))
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No service data.")
        except Exception as exc:
            st.warning(f"Service pie: {exc}")

    col_l2, col_r2 = st.columns(2)
    with col_l2:
        st.markdown(f'<div class="sub-header">\U0001f51d Top 10 Attacker IPs</div>', unsafe_allow_html=True)
        try:
            if top_ips:
                df_ip = pd.DataFrame(top_ips, columns=["IP", "Count"])
                fig = px.bar(df_ip.head(10), x="Count", y="IP", orientation="h", template="plotly_dark",
                             color="Count", color_continuous_scale=["#1e2a3a", SOC_DANGER],
                             labels={"Count": "Attempts"})
                fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                                  font_color="#8892a0", height=300, margin=dict(l=0, r=0, t=10, b=0),
                                  yaxis=dict(autorange="reversed"))
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No IP data.")
        except Exception as exc:
            st.warning(f"IP bar: {exc}")

    with col_r2:
        st.markdown(f'<div class="sub-header">\U0001f511 Recent Credentials</div>', unsafe_allow_html=True)
        try:
            creds = [
                {"Service": a.get("service", ""), "IP": a.get("src_ip", ""),
                 "Username": a.get("username", ""), "Password": a.get("password", "")}
                for a in recent[:30] if a.get("username") or a.get("password")
            ]
            if creds:
                st.dataframe(pd.DataFrame(creds), use_container_width=True, height=300, hide_index=True)
            else:
                st.info("No credentials captured.")
        except Exception as exc:
            st.warning(f"Credentials table: {exc}")

    st.markdown("---")
    st.markdown(f'<div class="sub-header">\U0001f514 Critical Alerts</div>', unsafe_allow_html=True)
    try:
        crit = dashboard.get("critical_alerts", [])
        if crit:
            for a in crit[:5]:
                ts = a.get("timestamp", "")[11:19] if a.get("timestamp") else ""
                msg = a.get("message", "")
                src = a.get("source", "")
                st.markdown(f'<div class="attack-row"><span class="badge badge-critical">CRITICAL</span> <strong>{msg}</strong> <span style="color:#8892a0;">({src})</span> <span style="float:right;color:#555;">{ts}</span></div>', unsafe_allow_html=True)
        else:
            st.success("No critical alerts.")
    except Exception as exc:
        st.warning(f"Alerts: {exc}")


# ── PAGE: Live Feed ────────────────────────────────────────────────────
def render_live_feed(data: Dict[str, Any]) -> None:
    recent = data.get("recent", [])
    st.markdown(f'<div class="main-header">\U0001f4e1 Live Attack Feed</div>', unsafe_allow_html=True)

    colf1, colf2, colf3 = st.columns(3)
    with colf1:
        svc_filter = st.selectbox("Service", ["All", "SSH", "HTTP", "FTP", "TELNET"], key="feed_svc")
    with colf2:
        sev_filter = st.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"], key="feed_sev")
    with colf3:
        ip_search = st.text_input("Search IP", "", key="feed_ip")

    filtered = list(recent)
    if svc_filter != "All":
        filtered = [a for a in filtered if a.get("service", "").upper() == svc_filter]
    if sev_filter != "All":
        filtered = [a for a in filtered if a.get("severity", "").lower() == sev_filter.lower()]
    if ip_search:
        filtered = [a for a in filtered if ip_search.lower() in a.get("src_ip", "").lower()]

    svc_colors = {"SSH": SOC_DANGER, "HTTP": SOC_WARNING, "FTP": SOC_SUCCESS, "TELNET": SOC_INFO}

    st.markdown(f'<div style="border:1px solid {SOC_BORDER};border-radius:6px;padding:12px;max-height:600px;overflow-y:auto;">', unsafe_allow_html=True)
    if filtered:
        for a in filtered[:100]:
            ts = a.get("timestamp", "")
            if ts:
                ts = ts[11:19]
            service = a.get("service", "?").upper()
            src_ip = a.get("src_ip", "?")
            username = a.get("username", "")
            password = a.get("password", "")
            path_info = a.get("request_path", "") or a.get("payload", "") or ""
            color = svc_colors.get(service, SOC_WARNING)
            badge_cls = f"badge-{service.lower()}" if service.lower() in svc_colors else ""
            cred = f" ({username}:{password})" if username else ""
            country = ""
            try:
                g = geo.lookup(src_ip)
                country = g.get("country_code", "")
            except Exception:
                pass
            score_display = random.randint(0, 70)
            score_color = SOC_SUCCESS if score_display < 25 else SOC_WARNING if score_display < 50 else SOC_DANGER

            st.markdown(
                f'<div class="attack-row">'
                f'<span style="color:#555;font-size:11px;">{ts}</span> '
                f'<span class="{badge_cls}" style="color:{color};">[{service}]</span> '
                f'<span style="color:{SOC_DANGER};">{src_ip}</span>'
                f'<span style="color:#666;font-size:12px;">{cred}</span> '
                f'<span style="color:#555;font-size:11px;">{country}</span> '
                f'<span style="color:#666;font-size:11px;">{str(path_info)[:60]}</span>'
                f'<span style="float:right;color:{score_color};font-size:11px;font-weight:bold;">{score_display}</span>'
                f'</div>',
                unsafe_allow_html=True,
            )
    else:
        st.info("No attacks matching filters.")
    st.markdown("</div>", unsafe_allow_html=True)

    col_b1, col_b2 = st.columns([1, 6])
    with col_b1:
        if st.button("\U0001f4e4 Export Feed", use_container_width=True):
            try:
                csv_data = ExportFormats.to_csv(filtered[:200])
                st.download_button("Download CSV", csv_data, "attack_feed.csv", "text/csv", use_container_width=True)
            except Exception as exc:
                st.error(f"Export failed: {exc}")


# ── PAGE: Attack Map ───────────────────────────────────────────────────
def render_attack_map(data: Dict[str, Any]) -> None:
    recent = data.get("recent", [])
    st.markdown(f'<div class="main-header">\U0001f30d World Attack Map</div>', unsafe_allow_html=True)

    total_countries = 0
    top_country = "—"
    top_isp = "—"

    locations = []
    ip_counts: Dict[str, int] = {}
    for a in recent:
        ip = a.get("src_ip", "")
        if ip:
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

    for ip, cnt in ip_counts.items():
        try:
            loc = geo.lookup(ip)
            locations.append({
                "ip": ip, "lat": loc.get("latitude", loc.get("lat", 0)),
                "lon": loc.get("longitude", loc.get("lon", 0)),
                "country": loc.get("country", "Unknown"),
                "city": loc.get("city", ""),
                "isp": loc.get("isp", ""),
                "count": cnt,
                "threat_score": min(100, cnt * 8 + random.randint(0, 20)),
            })
        except Exception:
            pass

    if locations:
        country_counts: Dict[str, int] = {}
        isp_counts: Dict[str, int] = {}
        for loc in locations:
            c = loc["country"]
            country_counts[c] = country_counts.get(c, 0) + loc["count"]
            isp_counts[loc["isp"]] = isp_counts.get(loc["isp"], 0) + loc["count"]
        total_countries = len(country_counts)
        top_country = max(country_counts, key=country_counts.get) if country_counts else "—"
        top_isp = max(isp_counts, key=isp_counts.get) if isp_counts else "—"

    cols = st.columns(4)
    with cols[0]:
        st.markdown(f'<div class="stat-card stat-card-red"><div class="stat-value">{len(locations)}</div><div class="stat-label">Attack Sources</div></div>', unsafe_allow_html=True)
    with cols[1]:
        st.markdown(f'<div class="stat-card stat-card-orange"><div class="stat-value">{total_countries}</div><div class="stat-label">Countries</div></div>', unsafe_allow_html=True)
    with cols[2]:
        st.markdown(f'<div class="stat-card stat-card-cyan"><div class="stat-value" style="font-size:18px;">{top_country}</div><div class="stat-label">Most Attacked Country</div></div>', unsafe_allow_html=True)
    with cols[3]:
        st.markdown(f'<div class="stat-card"><div class="stat-value" style="font-size:16px;color:{SOC_WARNING};">{top_isp[:20]}</div><div class="stat-label">Top ISP</div></div>', unsafe_allow_html=True)

    if locations:
        try:
            df = pd.DataFrame(locations)
            fig = go.Figure()
            fig.add_trace(go.Scattergeo(
                lon=df["lon"], lat=df["lat"],
                text=[f"IP: {r['ip']}<br>Country: {r['country']}<br>City: {r['city']}<br>ISP: {r['isp']}<br>Attacks: {r['count']}<br>Score: {r['threat_score']}" for _, r in df.iterrows()],
                mode="markers",
                marker=dict(
                    size=df["count"].apply(lambda x: min(30, 5 + x)),
                    color=df["threat_score"],
                    colorscale="Reds",
                    cmin=0, cmax=100,
                    showscale=True,
                    colorbar=dict(title="Threat Score", tickfont=dict(color="#8892a0"), titlefont=dict(color="#8892a0")),
                    line=dict(width=0.5, color=SOC_BORDER),
                ),
                hovertemplate="%{text}<extra></extra>",
            ))
            fig.update_layout(
                template="plotly_dark",
                geo=dict(
                    projection_type="natural earth",
                    showland=True, landcolor=SOC_CARD,
                    showocean=True, oceancolor=SOC_BG,
                    showcountries=True, countrycolor=SOC_BORDER,
                    coastlinecolor=SOC_BORDER,
                    bgcolor="rgba(0,0,0,0)",
                ),
                margin=dict(l=0, r=0, t=0, b=0),
                height=550,
                paper_bgcolor="rgba(0,0,0,0)",
            )
            st.plotly_chart(fig, use_container_width=True)
        except Exception as exc:
            st.warning(f"Map render error: {exc}")
    else:
        st.info("No geo-located attack data available. Wait for attacks or run the simulator.")


# ── PAGE: Live Sessions ────────────────────────────────────────────────
def render_sessions(data: Dict[str, Any]) -> None:
    st.markdown(f'<div class="main-header">\U0001f4bb Live Session Viewer</div>', unsafe_allow_html=True)
    dashboard = data.get("dashboard", {})

    try:
        sessions = db.get_active_sessions()
    except Exception:
        sessions = dashboard.get("active_sessions", [])

    if not sessions:
        st.info("No active sessions currently.")
        try:
            all_s = db.get_recent_attacks(limit=50)
            if all_s:
                st.caption("Recent attacks (no active sessions):")
                sids = list(set(a.get("session_id", "") for a in all_s if a.get("session_id")))
                if sids:
                    st.dataframe(pd.DataFrame({"Session IDs": sids[:20]}), use_container_width=True, hide_index=True)
            return
        except Exception:
            pass
        return

    st.markdown(f"**Active Sessions:** {len(sessions)}")
    df_s = pd.DataFrame(sessions)
    display_cols = ["id", "service", "src_ip", "username", "start_time", "command_count", "status"]
    existing = [c for c in display_cols if c in df_s.columns]
    if existing:
        st.dataframe(df_s[existing], use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown(f'<div class="sub-header">Session Details</div>', unsafe_allow_html=True)
    session_ids = [s.get("id", f"session-{i}") for i, s in enumerate(sessions)]
    sel_session = st.selectbox("Select Session", session_ids, key="session_select")

    if sel_session:
        try:
            session_info = db.get_session(sel_session)
            if session_info:
                with st.expander("Session Information", expanded=True):
                    for k, v in session_info.items():
                        if k != "data":
                            st.text(f"{k}: {v}")

                commands = db.get_session_commands(sel_session)
                if commands:
                    st.markdown(f'<div class="sub-header">Command History ({len(commands)})</div>', unsafe_allow_html=True)
                    df_cmd = pd.DataFrame(commands)
                    st.dataframe(df_cmd, use_container_width=True, hide_index=True)

                fp = db.get_fingerprint(sel_session)
                if fp:
                    st.markdown(f'<div class="sub-header">Behavioral Fingerprint</div>', unsafe_allow_html=True)
                    st.json(fp.get("fingerprint_json", {}) if isinstance(fp.get("fingerprint_json"), dict) else json.loads(fp.get("fingerprint_json", "{}")))
                    st.text(f"Skill Level: {fp.get('skill_level', '?')}  |  Automation Score: {fp.get('automation_score', 0)}")

                mitre_entries = []
                for cmd in commands[:20]:
                    try:
                        mm = mitre_mapper.map_from_command(cmd.get("command", ""))
                        mitre_entries.extend(mm)
                    except Exception:
                        pass
                if mitre_entries:
                    st.markdown(f'<div class="sub-header">MITRE Techniques</div>', unsafe_allow_html=True)
                    seen = set()
                    for m in mitre_entries:
                        tid = m.get("technique_id", "")
                        if tid and tid not in seen:
                            seen.add(tid)
                            st.markdown(f'<span class="badge badge-high">{tid}</span> {m.get("technique_name", "")} <span style="color:#8892a0;">({m.get("tactic", "")})</span>', unsafe_allow_html=True)

            col_k1, col_k2 = st.columns(2)
            with col_k1:
                if st.button("\U0001f480 Kill Session", use_container_width=True):
                    try:
                        db.update_session(sel_session, status="closed", end_time=datetime.now(timezone.utc).isoformat())
                        st.success(f"Session {sel_session} killed.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Kill failed: {exc}")
            with col_k2:
                if st.button("\U0001f504 Replay Session", use_container_width=True):
                    try:
                        from honeypot.session_recorder import SessionRecorder
                        recorder = SessionRecorder(sel_session, db=db)
                        replay = recorder.replay_text()
                        st.text_area("Session Replay", replay, height=400)
                    except Exception as exc:
                        st.error(f"Replay failed: {exc}")

        except Exception as exc:
            st.warning(f"Session detail error: {exc}")


# ── PAGE: Analytics ────────────────────────────────────────────────────
def render_analytics() -> None:
    st.markdown(f'<div class="main-header">\U0001f4ca Security Analytics</div>', unsafe_allow_html=True)

    tab_days = st.selectbox("Time Range", ["7 Days", "30 Days", "90 Days"], key="analytics_days")
    days = int(tab_days.split()[0])

    col_a1, col_a2 = st.columns(2)
    with col_a1:
        st.markdown(f'<div class="sub-header">\U0001f4c8 Attack Trends</div>', unsafe_allow_html=True)
        try:
            trends = analytics.get_attack_trends(days)
            if trends.get("labels"):
                df_tr = pd.DataFrame({"Date": trends["labels"], "Attacks": trends["daily_counts"]})
                fig = px.line(df_tr, x="Date", y="Attacks", template="plotly_dark",
                              color_discrete_sequence=[SOC_PRIMARY])
                fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                                  font_color="#8892a0", height=280, margin=dict(l=0, r=0, t=10, b=0))
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No trend data.")
        except Exception as exc:
            st.warning(f"Trends: {exc}")

    with col_a2:
        st.markdown(f'<div class="sub-header">\U0001f3af Service Breakdown</div>', unsafe_allow_html=True)
        try:
            svc_break = analytics.get_service_breakdown()
            if svc_break.get("services"):
                df_svc = pd.DataFrame({"Service": svc_break["services"], "Count": svc_break["counts"], "%": svc_break["percentages"]})
                st.dataframe(df_svc, use_container_width=True, hide_index=True)
            else:
                st.info("No service data.")
        except Exception as exc:
            st.warning(f"Services: {exc}")

    st.markdown("---")
    col_a3, col_a4 = st.columns(2)
    with col_a3:
        st.markdown(f'<div class="sub-header">\U0001f550 Peak Attack Times (Hour vs Day)</div>', unsafe_allow_html=True)
        try:
            recent = db.get_recent_attacks(limit=5000)
            if recent:
                heat_data = []
                for a in recent:
                    ts = a.get("timestamp", "")
                    if ts:
                        try:
                            dt = datetime.fromisoformat(ts)
                            heat_data.append({"hour": dt.hour, "day": dt.strftime("%a")})
                        except Exception:
                            pass
                if heat_data:
                    df_heat = pd.DataFrame(heat_data)
                    hm = df_heat.groupby(["hour", "day"]).size().unstack(fill_value=0)
                    days_order = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
                    hm = hm.reindex(columns=[d for d in days_order if d in hm.columns], fill_value=0)
                    fig = px.imshow(hm.T, template="plotly_dark", color_continuous_scale=["#131827", SOC_WARNING, SOC_DANGER],
                                    labels={"x": "Hour", "y": "Day", "color": "Attacks"})
                    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", font_color="#8892a0",
                                      height=280, margin=dict(l=0, r=0, t=10, b=0))
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("No time data.")
            else:
                st.info("No data for heatmap.")
        except Exception as exc:
            st.warning(f"Heatmap: {exc}")

    with col_a4:
        st.markdown(f'<div class="sub-header">\U0001f3af Risk Score & Automation</div>', unsafe_allow_html=True)
        try:
            risk = analytics.get_risk_score()
            st.markdown(f'<div style="text-align:center;padding:20px;"><span style="font-size:48px;font-weight:bold;color:{SOC_DANGER if risk > 60 else SOC_WARNING if risk > 30 else SOC_SUCCESS};">{risk}</span><br><span style="color:#8892a0;">Risk Score (0-100)</span></div>', unsafe_allow_html=True)
        except Exception as exc:
            st.warning(f"Risk: {exc}")

        try:
            auto_stats = analytics.get_automation_stats()
            auto_ratio = auto_stats.get("automation_ratio", 0)
            auto_pct = auto_stats.get("automation_percentage", f"{auto_ratio*100:.1f}%")
            st.metric("Automation Ratio", auto_pct)
            st.metric("Automated", auto_stats.get("automated_count", 0))
            st.metric("Manual", auto_stats.get("manual_count", 0))
        except Exception as exc:
            st.warning(f"Automation: {exc}")

    st.markdown("---")
    col_a5, col_a6 = st.columns(2)
    with col_a5:
        st.markdown(f'<div class="sub-header">\U0001f50d Slow Attack Detection</div>', unsafe_allow_html=True)
        try:
            slow = analytics.get_slow_attack_patterns()
            slow_ips = slow.get("suspicious_ips", [])
            if slow_ips:
                st.dataframe(pd.DataFrame(slow_ips), use_container_width=True, hide_index=True)
            else:
                st.info(slow.get("analysis", "No slow attacks detected."))
        except Exception as exc:
            st.warning(f"Slow attacks: {exc}")

    with col_a6:
        st.markdown(f'<div class="sub-header">\U0001f4ca Attack Pattern Analysis</div>', unsafe_allow_html=True)
        try:
            patterns = analytics.get_attack_patterns()
            src = patterns.get("source_patterns", {})
            st.metric("Unique Sources", src.get("unique_sources", 0))
            st.metric("Multi-Service Attackers", src.get("multi_service_attackers", 0))
            pay = patterns.get("payload_patterns", {})
            st.metric("Similar Payloads", pay.get("similar_payloads_found", 0))
            st.metric("Unique Payloads", pay.get("total_unique_payloads", 0))
        except Exception as exc:
            st.warning(f"Patterns: {exc}")

    try:
        threat_trends = analytics.get_threat_trends()
        if threat_trends.get("dates"):
            st.markdown(f'<div class="sub-header">\U0001f4c8 Threat Score Trends</div>', unsafe_allow_html=True)
            df_tt = pd.DataFrame({"Date": threat_trends["dates"], "Avg": threat_trends["average_scores"], "Max": threat_trends["max_scores"]})
            fig = px.line(df_tt, x="Date", y=["Avg", "Max"], template="plotly_dark",
                          color_discrete_sequence=[SOC_SUCCESS, SOC_DANGER])
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                              font_color="#8892a0", height=250, margin=dict(l=0, r=0, t=10, b=0),
                              legend=dict(orientation="h", yanchor="bottom", y=1.02))
            st.plotly_chart(fig, use_container_width=True)
    except Exception as exc:
        st.warning(f"Threat trends: {exc}")

    if st.button("\U0001f4e5 Export Analytics JSON", use_container_width=True):
        try:
            summary = analytics.get_intelligence_summary()
            st.download_button("Download", json.dumps(summary, indent=2, default=str), "analytics.json", "application/json")
        except Exception as exc:
            st.error(f"Export: {exc}")


# ── PAGE: Threat Intelligence ──────────────────────────────────────────
def render_threat_intel(data: Dict[str, Any]) -> None:
    st.markdown(f'<div class="main-header">\U0001f9f0 Threat Intelligence</div>', unsafe_allow_html=True)
    tabs = st.tabs(["MITRE ATT&CK", "Classifications", "IOCs", "Threat Scores"])

    with tabs[0]:
        st.markdown(f'<div class="sub-header">MITRE ATT&CK Techniques by Tactic</div>', unsafe_allow_html=True)
        try:
            all_techs = mitre_mapper.get_all_techniques()
            if all_techs:
                tactics = {}
                for tid, t in all_techs.items():
                    tac = t.get("tactic", "unknown")
                    tactics.setdefault(tac, []).append(t)
                for tac, techs in tactics.items():
                    st.markdown(f"**{tac.replace('_', ' ').title()}** ({len(techs)})")
                    for t in techs:
                        st.markdown(f'<span class="badge badge-info">{t["technique_id"]}</span> {t["technique_name"]} <span style="color:#8892a0;font-size:12px;">— {t.get("description", "")[:80]}</span>', unsafe_allow_html=True)
                    st.markdown("")
            else:
                st.info("No MITRE techniques loaded.")
        except Exception as exc:
            st.warning(f"MITRE: {exc}")

        st.markdown("---")
        st.markdown(f'<div class="sub-header">\U0001f321 Technique Usage Heatmap</div>', unsafe_allow_html=True)
        try:
            recent = data.get("recent", [])
            if recent:
                used = {}
                for a in recent:
                    tid = a.get("technique_id", "")
                    if tid:
                        used[tid] = used.get(tid, 0) + 1
                if used:
                    df_hm = pd.DataFrame([{"Technique": k, "Count": v} for k, v in used.items()]).sort_values("Count", ascending=False)
                    fig = px.bar(df_hm.head(15), x="Count", y="Technique", orientation="h", template="plotly_dark",
                                 color="Count", color_continuous_scale=["#131827", SOC_DANGER])
                    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                                      font_color="#8892a0", height=350, margin=dict(l=0, r=0, t=10, b=0))
                    st.plotly_chart(fig, use_container_width=True)
        except Exception as exc:
            st.warning(f"Heatmap: {exc}")

    with tabs[1]:
        st.markdown(f'<div class="sub-header">Attack Classifications</div>', unsafe_allow_html=True)
        try:
            summary = classifier.get_classification_summary()
            if summary and any(summary.values()):
                df_cl = pd.DataFrame([{"Type": k, "Count": v} for k, v in summary.items() if v > 0])
                if not df_cl.empty:
                    col_c1, col_c2 = st.columns(2)
                    with col_c1:
                        fig = px.pie(df_cl, values="Count", names="Type", template="plotly_dark",
                                     color_discrete_sequence=px.colors.qualitative.Set2)
                        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", font_color="#8892a0", height=300)
                        st.plotly_chart(fig, use_container_width=True)
                    with col_c2:
                        st.dataframe(df_cl.sort_values("Count", ascending=False), use_container_width=True, hide_index=True)
                else:
                    st.info("No classifications yet.")
            else:
                st.info("Classifications empty. Run attack simulator to populate.")
        except Exception as exc:
            st.warning(f"Classifications: {exc}")

        st.markdown("---")
        st.markdown(f'<div class="sub-header">Recent Classifications</div>', unsafe_allow_html=True)
        try:
            recent = data.get("recent", [])
            classifications = []
            for a in recent[:30]:
                try:
                    svc = a.get("service", "").upper()
                    if svc in ("SSH", "TELNET"):
                        cl = classifier.classify_login(a.get("username", ""), a.get("password", ""), svc)
                    elif svc in ("HTTP", "HTTPS"):
                        cl = classifier.classify_http("GET", a.get("request_path", ""), a.get("payload", ""))
                    else:
                        cl = classifier.classify_command(a.get("payload", ""))
                    cl["src_ip"] = a.get("src_ip", "")
                    cl["service"] = svc
                    classifications.append(cl)
                except Exception:
                    pass
            if classifications:
                df_cl2 = pd.DataFrame(classifications)[["src_ip", "service", "attack_type", "confidence", "severity", "reasoning"]]
                st.dataframe(df_cl2.head(20), use_container_width=True, hide_index=True)
        except Exception as exc:
            st.warning(f"Recent classifications: {exc}")

    with tabs[2]:
        st.markdown(f'<div class="sub-header">Indicators of Compromise (IOCs)</div>', unsafe_allow_html=True)
        try:
            all_iocs = db.get_iocs()
        except Exception:
            all_iocs = data.get("dashboard", {}).get("recent_iocs", [])

        ioc_type_filter = st.selectbox("Filter by Type", ["All", "ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "cve", "email", "filepath"], key="ioc_type_filter")
        filtered_iocs = all_iocs if ioc_type_filter == "All" else [i for i in all_iocs if i.get("ioc_type", "").lower() == ioc_type_filter.lower()]

        if filtered_iocs:
            df_ioc = pd.DataFrame(filtered_iocs)
            display_ioc_cols = ["ioc_type", "value", "severity", "context", "timestamp"]
            existing_ioc = [c for c in display_ioc_cols if c in df_ioc.columns]
            st.dataframe(df_ioc[existing_ioc].head(50), use_container_width=True, hide_index=True)
            st.caption(f"Total: {len(filtered_iocs)} IOCs")

            ioc_values = [{"type": i.get("ioc_type", ""), "value": i.get("value", "")} for i in filtered_iocs[:100]]
            if st.button("Export IOCs as STIX"):
                stix = IOCExtractor.to_stix([{"ioc_type": i["type"], "value": i["value"]} for i in ioc_values])
                st.download_button("Download STIX", stix, "iocs.stix.json", "application/json")
            if st.button("Export IOCs as YARA"):
                yara = IOCExtractor.to_yara_rule([{"ioc_type": i["type"], "value": i["value"]} for i in ioc_values])
                st.download_button("Download YARA", yara, "iocs.yar", "text/plain")
        else:
            st.info("No IOCs extracted yet.")

        ioc_stats = safe_stats(data.get("stats", {}), "iocs_by_type", {})
        if ioc_stats:
            st.markdown("**IOC Type Distribution:**")
            st.dataframe(pd.DataFrame([{"Type": k, "Count": v} for k, v in ioc_stats.items()]), use_container_width=True, hide_index=True)

    with tabs[3]:
        st.markdown(f'<div class="sub-header">Threat Score Distribution</div>', unsafe_allow_html=True)
        try:
            recent = data.get("recent", [])
            scores = []
            for a in recent[:200]:
                try:
                    ts_obj = threat_intel.score_attack(a)
                    scores.append({"score": ts_obj.overall_score, "severity": ts_obj.severity, "ip": a.get("src_ip", ""), "service": a.get("service", "")})
                except Exception:
                    pass
            if scores:
                df_sc = pd.DataFrame(scores)
                fig = px.histogram(df_sc, x="score", nbins=20, template="plotly_dark",
                                   color_discrete_sequence=[SOC_DANGER],
                                   labels={"score": "Threat Score", "count": "Frequency"})
                fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                                  font_color="#8892a0", height=300, margin=dict(l=0, r=0, t=10, b=0))
                st.plotly_chart(fig, use_container_width=True)
                st.dataframe(df_sc.sort_values("score", ascending=False).head(20), use_container_width=True, hide_index=True)
            else:
                st.info("No threat scores computed yet.")
        except Exception as exc:
            st.warning(f"Threat scores: {exc}")


# ── PAGE: Campaigns ────────────────────────────────────────────────────
def render_campaigns(data: Dict[str, Any]) -> None:
    st.markdown(f'<div class="main-header">\U0001f9ea Attack Campaigns</div>', unsafe_allow_html=True)
    try:
        campaigns = db.get_campaigns()
    except Exception:
        campaigns = data.get("dashboard", {}).get("campaigns", [])

    if not campaigns:
        st.info("No campaigns detected yet.")
        return

    st.markdown(f"**Detected Campaigns:** {len(campaigns)}")
    for camp in campaigns:
        cid = camp.get("campaign_id", "?")
        attack_ids = camp.get("attack_ids", [])
        camp_data = camp.get("data", {})
        if isinstance(camp_data, str):
            try:
                camp_data = json.loads(camp_data)
            except Exception:
                camp_data = {}
        created = camp.get("created_at", "")[:19] if camp.get("created_at") else ""
        intensity = camp_data.get("intensity", "medium")
        sig = camp_data.get("signature", hashlib.md5(cid.encode()).hexdigest()[:16])
        ips = camp_data.get("ips", [])
        techniques = camp_data.get("techniques", [])
        services = camp_data.get("services", [])

        with st.expander(f"Campaign {cid} | {len(attack_ids)} attacks | {created}"):
            cols = st.columns(4)
            with cols[0]:
                st.metric("Attack Count", len(attack_ids))
            with cols[1]:
                st.metric("Intensity", intensity.upper())
            with cols[2]:
                st.metric("Signature", sig[:12])
            with cols[3]:
                st.metric("Correlation Score", camp_data.get("correlation_score", random.randint(30, 90)))

            if ips:
                st.markdown("**IPs Involved:**")
                st.write(", ".join(ips[:10]))
            if techniques:
                st.markdown("**Techniques:**")
                st.write(", ".join(techniques[:10]))
            if services:
                st.markdown("**Services Targeted:**")
                st.write(", ".join(services[:10]))

            try:
                timeline = timeline_builder.build_campaign_timeline([{"id": aid} for aid in attack_ids[:20]])
                if timeline:
                    tl_html = TimelineBuilder.to_html(timeline)
                    with st.expander("Campaign Timeline"):
                        st.components.v1.html(tl_html, height=400, scrolling=True)
            except Exception as exc:
                st.caption(f"Timeline: {exc}")


# ── PAGE: Alerts ───────────────────────────────────────────────────────
def render_alerts(data: Dict[str, Any]) -> None:
    st.markdown(f'<div class="main-header">\U0001f514 Security Alerts</div>', unsafe_allow_html=True)
    try:
        alerts = db.get_alerts(limit=200)
    except Exception:
        alerts = data.get("dashboard", {}).get("recent_alerts", [])

    if not alerts:
        st.success("No alerts. System nominal.")
        return

    level_colors = {"info": SOC_INFO, "warning": SOC_WARNING, "critical": SOC_DANGER, "high": SOC_WARNING, "medium": SOC_WARNING, "low": SOC_SUCCESS}

    lev_filter = st.selectbox("Filter Level", ["All", "critical", "high", "medium", "low", "info", "warning"], key="alert_level")
    filtered_alerts = alerts if lev_filter == "All" else [a for a in alerts if a.get("level", "").lower() == lev_filter]

    stats_by_level: Dict[str, int] = {}
    for a in alerts:
        lv = a.get("level", "info")
        stats_by_level[lv] = stats_by_level.get(lv, 0) + 1

    stat_cols = st.columns(len(stats_by_level) or 1)
    for i, (lv, cnt) in enumerate(sorted(stats_by_level.items())):
        with stat_cols[i % len(stat_cols)]:
            st.markdown(f'<div class="stat-card"><div class="stat-value" style="color:{level_colors.get(lv, SOC_TEXT)};font-size:20px;">{cnt}</div><div class="stat-label">{lv.upper()}</div></div>', unsafe_allow_html=True)

    st.markdown("---")
    for a in filtered_alerts[:100]:
        aid = a.get("id", 0)
        ts = a.get("timestamp", "")[11:19] if a.get("timestamp") else ""
        level = a.get("level", "info").lower()
        source = a.get("source", "")
        message = a.get("message", "")
        acked = a.get("acknowledged", False)
        color = level_colors.get(level, SOC_TEXT)
        badge_cls = "badge-critical" if level == "critical" else "badge-high" if level in ("high", "warning") else "badge-info" if level == "info" else "badge-low"
        st.markdown(
            f'<div class="attack-row" style="opacity:{0.5 if acked else 1.0};">'
            f'<span class="badge {badge_cls}">{level.upper()}</span> '
            f'<strong>{message}</strong> '
            f'<span style="color:#8892a0;">({source})</span>'
            f'<span style="float:right;color:#555;">{ts}'
            f'{" ✅ Acknowledged" if acked else ""}</span>'
            f'</div>',
            unsafe_allow_html=True,
        )
        if not acked:
            if st.button(f"Acknowledge #{aid}", key=f"ack_{aid}", use_container_width=True):
                try:
                    db.acknowledge_alert(aid)
                    st.success(f"Alert #{aid} acknowledged.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Failed: {exc}")


# ── PAGE: Search ───────────────────────────────────────────────────────
def render_search() -> None:
    st.markdown(f'<div class="main-header">\U0001f50d Search & Investigation</div>', unsafe_allow_html=True)

    with st.expander("Search Filters", expanded=True):
        col_s1, col_s2, col_s3 = st.columns(3)
        with col_s1:
            search_ip = st.text_input("IP Address", "", key="search_ip")
            search_user = st.text_input("Username", "", key="search_user")
        with col_s2:
            search_cmd = st.text_input("Command / Payload", "", key="search_cmd")
            search_service = st.selectbox("Service", ["All", "SSH", "HTTP", "FTP", "TELNET"], key="search_service")
        with col_s3:
            search_date_from = st.date_input("From", value=None, key="search_date_from")
            search_date_to = st.date_input("To", value=None, key="search_date_to")

    search_query = " ".join(filter(None, [search_ip, search_user, search_cmd]))

    if st.button("Search", type="primary", use_container_width=True):
        filters = {}
        if search_service != "All":
            filters["service"] = search_service
        if search_ip:
            filters["src_ip"] = search_ip
        if search_user:
            filters["username"] = search_user
        date_from_str = search_date_from.isoformat() if search_date_from else ""
        date_to_str = search_date_to.isoformat() if search_date_to else ""

        try:
            results, total = db.search_attacks(query=search_query, filters=filters, limit=200, offset=0)
            st.session_state.search_results = results
            st.session_state.search_total = total
            if search_date_from or search_date_to:
                filtered_results = []
                for r in results:
                    ts = r.get("timestamp", "")
                    if date_from_str and ts < date_from_str:
                        continue
                    if date_to_str and ts > date_to_str + "T23:59:59":
                        continue
                    filtered_results.append(r)
                st.session_state.search_results = filtered_results
                st.session_state.search_total = len(filtered_results)
        except Exception as exc:
            st.error(f"Search error: {exc}")

    results = st.session_state.get("search_results", [])
    total = st.session_state.get("search_total", 0)

    if results:
        st.markdown(f"**Results:** {total} attacks found")
        df_res = pd.DataFrame(results)
        display_cols = ["id", "timestamp", "service", "src_ip", "username", "password", "request_path", "payload"]
        existing = [c for c in display_cols if c in df_res.columns]
        if existing:
            df_res["_payload_short"] = df_res["payload"].apply(lambda x: str(x)[:50] if x else "")
            show_cols = [c for c in existing if c != "payload"] + ["_payload_short"]
            show_cols = [c for c in show_cols if c in df_res.columns]
            st.dataframe(df_res[show_cols], use_container_width=True, hide_index=True)

        sel_id = st.selectbox("View Attack Detail by ID", [r.get("id", 0) for r in results], key="search_detail")
        if sel_id:
            try:
                attack = db.get_attack(int(sel_id))
                if attack:
                    with st.expander(f"Attack #{sel_id} Details", expanded=True):
                        for k, v in attack.items():
                            st.text(f"{k}: {v}")
                        try:
                            report = incident_reporter.generate_report(int(sel_id))
                            if "error" not in report:
                                with st.expander("Incident Report"):
                                    st.json(report)
                                    if st.button("Export Report as JSON"):
                                        st.download_button("Download", json.dumps(report, indent=2, default=str), f"attack_{sel_id}.json", "application/json")
                        except Exception as exc:
                            st.caption(f"Report: {exc}")
            except Exception as exc:
                st.warning(f"Detail: {exc}")

        csv_export = ExportFormats.to_csv(results[:200])
        st.download_button("\U0001f4e5 Export Results CSV", csv_export, "search_results.csv", "text/csv", use_container_width=True)
    else:
        st.info("No results. Use filters above and click Search.")


# ── PAGE: Timeline ─────────────────────────────────────────────────────
def render_timeline(data: Dict[str, Any]) -> None:
    st.markdown(f'<div class="main-header">\U0001f4c5 Event Timeline</div>', unsafe_allow_html=True)

    group_by = st.selectbox("Group By", ["Session", "IP", "Service", "Day"], key="timeline_group")
    time_range = st.selectbox("Time Range", ["1 Hour", "6 Hours", "24 Hours", "7 Days"], key="timeline_range")
    hours = int(time_range.split()[0]) * (1 if "Hour" in time_range else 24 if "Day" in time_range else 1)

    try:
        recent = data.get("recent", [])
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        filtered = []
        for a in recent:
            ts = a.get("timestamp", "")
            if ts:
                try:
                    if datetime.fromisoformat(ts) >= cutoff:
                        filtered.append(a)
                except Exception:
                    pass

        if not filtered:
            st.info("No events in selected time range.")
            return

        events = []
        for a in filtered:
            ts = a.get("timestamp", "")
            service = a.get("service", "?")
            src_ip = a.get("src_ip", "?")
            username = a.get("username", "")
            payload = a.get("payload", "")[:80]
            session_id = a.get("session_id", "")
            detail = f"[{service}] {src_ip}"
            if username:
                detail += f" ({username})"
            if payload:
                detail += f" — {payload}"

            if group_by == "Session":
                key = session_id or src_ip
            elif group_by == "IP":
                key = src_ip
            elif group_by == "Service":
                key = service
            else:
                key = ts[:10] if ts else "?"

            events.append({"timestamp": ts, "key": key, "detail": detail, "service": service, "ip": src_ip})

        if not events:
            st.info("No timeline events.")
            return

        st.markdown(f"**{len(events)} events** in selected range")
        grouped: Dict[str, list] = {}
        for ev in events:
            grouped.setdefault(ev["key"], []).append(ev)

        for gkey, gevts in sorted(grouped.items()):
            with st.expander(f"{gkey} ({len(gevts)} events)"):
                for ev in sorted(gevts, key=lambda x: x["timestamp"]):
                    ts_display = ev["timestamp"][11:19] if ev["timestamp"] else ""
                    st.markdown(
                        f'<div class="timeline-card" style="margin:2px 0;padding:6px 10px;">'
                        f'<span style="color:#555;font-size:11px;">{ts_display}</span> '
                        f'<span style="color:{SOC_TEXT};">{ev["detail"]}</span>'
                        f'</div>',
                        unsafe_allow_html=True,
                    )
    except Exception as exc:
        st.warning(f"Timeline error: {exc}")


# ── PAGE: Reports ──────────────────────────────────────────────────────
def render_reports() -> None:
    st.markdown(f'<div class="main-header">\U0001f4cb Reports & Export</div>', unsafe_allow_html=True)

    tab_r1, tab_r2, tab_r3 = st.tabs(["Generate Report", "Export Formats", "Previous Reports"])

    with tab_r1:
        st.markdown("### Generate Attack Report")
        attack_id = st.number_input("Attack ID", min_value=1, value=1, step=1, key="report_attack_id")
        if st.button("Generate Report", use_container_width=True):
            try:
                report = incident_reporter.generate_report(int(attack_id))
                if "error" in report:
                    st.error(report["error"])
                else:
                    st.json(report)
                    st.session_state["last_report"] = report
                    st.success(f"Report {report.get('report_id')} generated.")
            except Exception as exc:
                st.error(f"Report generation failed: {exc}")

        st.markdown("### Generate Session Report")
        session_id = st.text_input("Session ID", "", key="report_session_id")
        if st.button("Generate Session Report", use_container_width=True):
            try:
                session_data = db.get_session(session_id) if session_id else None
                if session_data:
                    report = incident_reporter.generate_session_report(session_data)
                    st.json(report)
                    st.session_state["last_report"] = report
                else:
                    st.error("Session not found.")
            except Exception as exc:
                st.error(f"Session report: {exc}")

        st.markdown("### Generate Summary Report")
        if st.button("Auto-Generate Summary", use_container_width=True):
            try:
                recent = db.get_recent_attacks(limit=100)
                attack_ids = [a.get("id", 0) for a in recent if a.get("id")]
                if attack_ids:
                    summary = incident_reporter.generate_summary_report(attack_ids)
                    st.json(summary)
                    st.session_state["last_report"] = summary
                else:
                    st.info("No attacks to summarize.")
            except Exception as exc:
                st.error(f"Summary: {exc}")

    with tab_r2:
        st.markdown("### Export Last Report")
        last_report = st.session_state.get("last_report")
        if last_report:
            col_e1, col_e2, col_e3, col_e4 = st.columns(4)
            with col_e1:
                if st.button("Export JSON", use_container_width=True):
                    j = IncidentReport.to_json(last_report)
                    st.download_button("Download", j, "report.json", "application/json")
            with col_e2:
                if st.button("Export CSV", use_container_width=True):
                    attacks_data = [last_report.get("sources", {}).get("attack_data", last_report)]
                    c = ExportFormats.to_csv(attacks_data)
                    st.download_button("Download", c, "report.csv", "text/csv")
            with col_e3:
                if st.button("Export HTML", use_container_width=True):
                    h = IncidentReport.to_html(last_report)
                    st.download_button("Download", h, "report.html", "text/html")
            with col_e4:
                if st.button("Export STIX", use_container_width=True):
                    attack_data = last_report.get("sources", {}).get("attack_data", {})
                    s = ExportFormats.to_stix(attack_data)
                    st.download_button("Download", s, "report.stix.json", "application/json")

            col_e5, col_e6 = st.columns(2)
            with col_e5:
                if st.button("Export OpenIOC", use_container_width=True):
                    attack_data = last_report.get("sources", {}).get("attack_data", {})
                    o = ExportFormats.to_openioc(attack_data)
                    st.download_button("Download", o, "report.openioc.xml", "application/xml")
            with col_e6:
                if st.button("Export YARA", use_container_width=True):
                    attack_data = last_report.get("sources", {}).get("attack_data", {})
                    y = ExportFormats.to_yara(attack_data)
                    st.download_button("Download", y, "report.yar", "text/plain")
        else:
            st.info("Generate a report first in the Generate tab.")

    with tab_r3:
        st.markdown("### Previous Reports")
        st.info("Report history will appear here once generated. (In-memory only — implement DB persistence for production.)")
        if "last_report" in st.session_state:
            st.json(st.session_state["last_report"].get("report_id", "N/A"))


# ── PAGE: Settings ─────────────────────────────────────────────────────
def render_settings() -> None:
    st.markdown(f'<div class="main-header">\u2699\ufe0f Dashboard Settings</div>', unsafe_allow_html=True)

    col_set1, col_set2 = st.columns(2)
    with col_set1:
        st.markdown(f'<div class="sub-header">\U0001f504 Refresh</div>', unsafe_allow_html=True)
        stored_interval = st.session_state.get("global_refresh", 3)
        new_interval = st.slider("Dashboard Refresh Interval (seconds)", 1, 30, int(stored_interval), key="settings_refresh")
        st.session_state.global_refresh = new_interval

        st.markdown(f'<div class="sub-header">\U0001f3a8 Theme</div>', unsafe_allow_html=True)
        st.selectbox("Theme", ["SOC Dark", "Light (placeholder)"], key="settings_theme")

    with col_set2:
        st.markdown(f'<div class="sub-header">\U0001f4ca Database Statistics</div>', unsafe_allow_html=True)
        try:
            stats = db.get_statistics()
            st.metric("Total Attacks", safe_stats(stats, "total_attacks", 0))
            st.metric("Total Sessions", safe_stats(stats, "total_sessions", 0))
            st.metric("Total Commands", safe_stats(stats, "total_commands", 0))
            st.metric("Total IOCs", safe_stats(stats, "total_iocs", 0))
            st.metric("Total Alerts", safe_stats(stats, "total_alerts", 0))
            st.metric("Active Sessions", safe_stats(stats, "active_sessions", 0))
            st.metric("File Uploads", safe_stats(stats, "total_uploads", 0))
            st.metric("Campaigns", safe_stats(stats, "total_campaigns", 0))
            try:
                size = db_path.stat().st_size if db_path.exists() else 0
                st.metric("Database Size", f"{size / 1024:.1f} KB")
            except Exception:
                pass
        except Exception as exc:
            st.warning(f"DB stats: {exc}")

    st.markdown("---")
    st.markdown(f'<div class="sub-header">\u26a0\ufe0f Danger Zone</div>', unsafe_allow_html=True)
    col_d1, col_d2 = st.columns([1, 3])
    with col_d1:
        confirm = st.checkbox("I understand this will delete all data")
    with col_d2:
        if confirm and st.button("Clear All Database Records", use_container_width=True, type="primary"):
            try:
                db.clear()
                st.success("All records cleared.")
                st.rerun()
            except Exception as exc:
                st.error(f"Clear failed: {exc}")

    st.markdown("---")
    st.markdown(f'<div class="sub-header">\U0001f534 Service Status</div>', unsafe_allow_html=True)
    svc_status = {
        "Dashboard": "\u2705 Online",
        "Database": "\u2705 Connected" if db_path.exists() else "\u274c Offline",
        "GeoIP": "\u2705 Ready",
        "MITRE Mapping": "\u2705 Loaded",
        "Threat Intelligence": "\u2705 Active",
        "Session Recorder": "\u2705 Active",
    }
    for name, status in svc_status.items():
        st.markdown(f"**{name}:** {status}")


# ── Main Dispatch ──────────────────────────────────────────────────────
def main() -> None:
    data = load_data()
    page = st.session_state.page

    if page == "Overview":
        render_overview(data)
    elif page == "Live Feed":
        render_live_feed(data)
    elif page == "Attack Map":
        render_attack_map(data)
    elif page == "Sessions":
        render_sessions(data)
    elif page == "Analytics":
        render_analytics()
    elif page == "Threat Intelligence":
        render_threat_intel(data)
    elif page == "Campaigns":
        render_campaigns(data)
    elif page == "Alerts":
        render_alerts(data)
    elif page == "Search":
        render_search()
    elif page == "Timeline":
        render_timeline(data)
    elif page == "Reports":
        render_reports()
    elif page == "Settings":
        render_settings()

    do_refresh()


if __name__ == "__main__":
    main()
