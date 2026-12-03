"""
GUARDIAN -- multi-cloud security posture, threat intelligence and threat hunting.
Run with:  venv/bin/streamlit run app.py
"""

import csv
import io
import json
import re
import time
from html import escape as esc

import streamlit as st

from modules import db, creds, cis_mapping, auth
from modules.hints import explain
from modules.cis_scanner import EVALUATORS, check_text, demo_facts
from modules.cloud_connectors import ConnectorError, TESTERS
from modules.anomaly_hunt import run_hunt_on_events, same_provider_review, demo_hunt
from modules.scoring import control_summary, domain_scores, headline
from modules.simulator import simulate, evaluate as evaluate_detection
from modules import views as V
from modules import threat_intel_securebert as sbert
from modules import exports, ingest, pipeline, threat_map
from modules.threat_feeds import refresh_all, abuseipdb_lookup, is_public_ip, fetch_cvss, cvss_pause
from modules.threat_intel import (DEMO_ADVISORIES, score_advisories, build_stack_profile, build_stack, prioritise,
                                  HIGH_PRIORITY, HIGH_APPLICABILITY, TEXT_WEIGHT, STACK_WEIGHT, profile_parts,
                                  length_bias, is_high, text_status)
from modules.mitre import describe as technique_name
from modules import probes

st.set_page_config(page_title="GUARDIAN", layout="wide", page_icon="🛡️")
auth.require_login()
db.init_db()

CLOUDS = ["AWS", "GCP", "Azure"]
SEV = {"critical": "#e74c3c", "high": "#e67e22", "medium": "#d4ac0d", "low": "#2ecc71"}
CLOUD_COLOR = {"AWS": "#FF9900", "GCP": "#4285F4", "Azure": "#0089D6"}

DARK = dict(BG="#08152A", CARD="#0F2038", BORDER="#1B3A5C", TEXT="#F0EAD6", MUTED="#7a9cbc",
            GOLD="#D4AF37", GOLD_L="#F7DFA0", TAB_ON="#F7DFA0")
LIGHT = dict(BG="#F8F8F6", CARD="#FFFFFF", BORDER="#E4E0D6", TEXT="#1A1A1A", MUTED="#666666",
             GOLD="#B8860B", GOLD_L="#8B6508", TAB_ON="#8B6508")
st.session_state.setdefault("dark_mode", True)
T = DARK if st.session_state.dark_mode else LIGHT


def toggle_theme():
    st.session_state.dark_mode = not st.session_state.dark_mode


def theme_css(t: dict) -> str:
    """Streamlit's own widgets keep the base theme's colours, so every widget type used by this
    app is restyled explicitly here, for both modes. Inline colours in custom HTML are left alone."""
    txt, mut, card, bd, gold, goldl, bg, on = t["TEXT"], t["MUTED"], t["CARD"], t["BORDER"], t["GOLD"], t["GOLD_L"], t["BG"], t["TAB_ON"]
    return f"""<style>
.stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"], header[data-testid="stHeader"] {{ background:{bg} !important; }}
header[data-testid="stHeader"] {{ border-bottom:2px solid {gold}; }}
/* cards placed side by side stretch to the same height, so neither half ends early */
[data-testid="stHorizontalBlock"] {{ align-items:stretch !important; }}
[data-testid="stColumn"] {{ display:flex; }}
[data-testid="stColumn"] > [data-testid="stVerticalBlock"] {{ flex:1; }}
[data-testid="stColumn"] > [data-testid="stVerticalBlock"] > [data-testid="stLayoutWrapper"]:only-child {{ flex:1 1 auto; }}
header[data-testid="stHeader"] *, [data-testid="stToolbar"] * {{ color:{txt} !important; }}
section[data-testid="stSidebar"], [data-testid="collapsedControl"] {{ display:none; }}
.stApp h1, .stApp h2, .stApp h3, .stApp h4, .stApp label, .stApp .stMarkdown p, .stApp .stMarkdown li {{ color:{txt}; }}
.stApp [data-testid="stMarkdownContainer"] {{ color:{txt}; }}
[data-testid="stMetricValue"], [data-testid="stMetricValue"] * {{ color:{goldl} !important; }}
[data-testid="stMetricLabel"], [data-testid="stMetricLabel"] * {{ color:{mut} !important; text-transform:uppercase; letter-spacing:1px; font-size:10px; }}
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] * {{ color:{mut} !important; opacity:1 !important; }}
[role="tablist"] {{ border-bottom:1px solid {bd}; }}
[role="tab"], [role="tab"] * {{ color:{mut} !important; text-transform:uppercase; letter-spacing:1px; font-size:12px; }}
[role="tab"][aria-selected="true"], [role="tab"][aria-selected="true"] * {{ color:{on} !important; font-weight:700; }}
[role="tab"][aria-selected="true"] {{ border-bottom:2px solid {gold} !important; }}
.react-aria-SelectionIndicator, [data-baseweb="tab-highlight"] {{ background-color:{gold} !important; }}
div[data-testid="stVerticalBlockBorderWrapper"], [data-testid="stForm"] {{ background:{card}; border:1px solid {bd}; border-radius:6px; }}
[data-testid="stExpander"] {{ background:{card}; border:1px solid {bd} !important; border-radius:4px; }}
[data-testid="stExpander"] summary, [data-testid="stExpander"] summary * {{ color:{txt} !important; }}
[data-testid="stExpanderDetails"] .stMarkdown p {{ color:{txt}; }}
button[data-testid^="stBaseButton-secondary"], button[kind="secondary"], button[kind="secondaryFormSubmit"],
[data-testid="stDownloadButton"] button {{ background:{card} !important; border:1px solid {bd} !important; }}
button[data-testid^="stBaseButton-secondary"] *, button[kind="secondary"] *, button[kind="secondaryFormSubmit"] *,
[data-testid="stDownloadButton"] button * {{ color:{goldl} !important; text-transform:uppercase; font-size:11px; }}
button[data-testid^="stBaseButton-secondary"]:hover, [data-testid="stDownloadButton"] button:hover {{ border-color:{gold} !important; }}
button[data-testid^="stBaseButton-primary"], button[kind="primary"], button[kind="primaryFormSubmit"] {{ background:{gold} !important; border:none !important; }}
button[data-testid^="stBaseButton-primary"] *, button[kind="primary"] *, button[kind="primaryFormSubmit"] * {{ color:#08152A !important; font-weight:700; text-transform:uppercase; font-size:11px; }}
button:disabled {{ opacity:.7 !important; }}
[data-baseweb="input"], [data-baseweb="base-input"], [data-baseweb="input"] input, [data-baseweb="textarea"], [data-baseweb="select"] > div,
[data-testid="stTextInputRootElement"], [data-testid="stTextInputRootElement"] input, [data-testid="stSelectbox"] [role="combobox"], [data-testid="stSelectbox"] > div > div {{
    background:{card} !important; color:{txt} !important; border-color:{bd} !important; }}
[data-testid="stNumberInputContainer"], [data-testid="stNumberInputContainer"] input, [data-testid="stNumberInput"] [data-baseweb="input"] {{
    background:{card} !important; color:{txt} !important; border-color:{bd} !important; }}
[data-testid="stNumberInput"] button {{ background:{card} !important; }}
[data-testid="stNumberInput"] button svg, [data-testid="stNumberInput"] button * {{ fill:{txt} !important; color:{txt} !important; }}
[data-baseweb="input"] button, [data-testid="stTextInputRootElement"] button {{ background:transparent !important; }}
[data-testid="stTextInputRootElement"] button svg, [data-testid="stTextInputRootElement"] button * {{ color:{mut} !important; fill:{mut} !important; }}
[data-baseweb="input"] button svg {{ fill:{mut} !important; }}
[data-baseweb="select"] *, [data-baseweb="popover"] [data-baseweb="menu"], [data-baseweb="popover"] li {{ color:{txt} !important; background:{card}; }}
[data-testid="stSelectbox"] svg, [data-baseweb="select"] svg {{ fill:{txt} !important; color:{txt} !important; opacity:1 !important; }}
[data-testid="stCheckbox"] label *, [data-testid="stCheckbox"] p {{ color:{txt} !important; }}
[data-testid="stAlert"], [data-testid="stAlert"] * {{ color:{txt} !important; }}
[data-testid="stAlert"] {{ background:{card} !important; border:1px solid {bd}; }}
[data-testid="stSpinner"] * {{ color:{txt} !important; }}
[data-testid="stCode"] pre, [data-testid="stCode"] code {{ background:#0F2038 !important; color:#cfe3f7 !important; }}
hr {{ border-color:{bd} !important; }}
.g-badge {{ display:inline-block; padding:2px 8px; border-radius:3px; font-size:10px; font-weight:700; text-transform:uppercase; }}
.g-pill {{ font-family:monospace; font-size:11px; background:rgba(59,130,246,.12); color:#2f7fc9;
           border:1px solid rgba(59,130,246,.35); padding:2px 8px; border-radius:20px; }}
.g-row {{ display:grid; gap:8px; padding:7px 0; border-top:1px solid {bd}; align-items:center; font-size:12px; color:{txt}; }}
</style>"""


st.markdown(theme_css(T), unsafe_allow_html=True)


# ---- helpers: every dynamic value reaching HTML goes through esc() -----------------

def badge(text, color):
    return f"<span class='g-badge' style='background:{color}22;color:{color};border:1px solid {color}55'>{esc(str(text))}</span>"


def pill(text):
    return f"<span class='g-pill'>{esc(str(text))}</span>"


def src_badge(source):
    if source == "live":
        return badge("LIVE", "#2ecc71")
    if source == "sim":
        return badge("SIMULATED", "#b07cd8")
    if source == "files":
        return badge("HISTORICAL FILES", "#3b82f6")
    if source == "demo":
        return badge("DEMO DATA", T["MUTED"])
    return badge(str(source or "unknown").upper(), T["MUTED"])


def gauge(value, size=44):
    dash = round(max(0.0, min(1.0, value)) * 100, 1)
    path = "M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
    return (f"<svg viewBox='0 0 36 36' width='{size}' height='{size}' style='transform:rotate(-90deg)'>"
            f"<path d='{path}' fill='none' stroke='{T['BORDER']}' stroke-width='3'/>"
            f"<path d='{path}' fill='none' stroke='{T['GOLD']}' stroke-width='3' stroke-linecap='round' "
            f"stroke-dasharray='{dash}, 100'/></svg>")


def csv_safe(v):
    return exports.cell(str(v))


def flash(kind, msg):
    st.session_state["flash"] = (kind, msg)
    st.rerun()


runs = db.load_scan_runs()
live_clouds = [c for c, r in runs.items() if r["source"] == "live"]

# ---- header -------------------------------------------------------------------------
if live_clouds:
    status = badge("Live", "#2ecc71")
    where = " &middot; ".join(f"<span style='color:{CLOUD_COLOR[c]}'>{esc(c)}</span>" for c in live_clouds)
elif runs:
    status, where = badge("Demo data only", T["MUTED"]), f"<span style='color:{T['MUTED']}'>no live cloud connected</span>"
else:
    status, where = badge("Not connected", T["MUTED"]), f"<span style='color:{T['MUTED']}'>no scans yet</span>"

h1, h2, h3 = st.columns([5, 1, 1.3])
h1.markdown(
    f"<div style='display:flex;justify-content:space-between;align-items:center;border:1px solid {T['BORDER']};"
    f"border-radius:6px;padding:10px 18px;background:{T['CARD']}'><div><span style='font-size:22px'>🛡️</span> "
    f"<strong style='color:{T['GOLD_L']};letter-spacing:2px;font-size:18px'>GUARDIAN</strong>"
    f"<div style='color:{T['MUTED']};font-size:9px;letter-spacing:2.5px;text-transform:uppercase'>"
    f"Multi-Cloud Security Posture Management</div></div><div>{status}&nbsp;&nbsp;{where}</div></div>",
    unsafe_allow_html=True)
h2.button("Light mode" if st.session_state.dark_mode else "Dark mode", on_click=toggle_theme, key="theme")
h3.button(f"Sign out ({auth.current_role()})", on_click=auth.logout, key="signout",
          help="Ends this session. " + auth.ROLE_BLURB.get(auth.current_role(), ""))

if st.session_state.get("flash"):
    kind, msg = st.session_state.pop("flash")
    {"success": st.success, "error": st.error, "info": st.info, "warning": st.warning}[kind](msg)

ENGINE_OPTIONS = ["TF-IDF (built in)", "SecureBERT (optional)"]


def rank_advisories() -> dict:
    """One ranking for the whole page, so the Overview and the Threat Intelligence tab always agree. Uses the
    engine chosen on the Threat Intelligence tab (remembered across reruns), then threat_intel.prioritise()."""
    out = {"scored": [], "engine_label": "", "warnings": [], "captions": [], "use_bert": False}
    r_scans, r_adv = db.load_all_scans(), db.load_advisories()
    if not r_scans or not r_adv:
        return out
    rows = [r for rows_ in r_scans.values() for r in rows_]
    profile, stack = build_stack_profile(rows), build_stack(r_scans, db.load_inventory())
    text_scored, label = None, "tfidf"
    if st.session_state.get("engine", ENGINE_OPTIONS[0]).startswith("SecureBERT"):
        ok, why = sbert.available()
        if not ok:
            out["warnings"].append(why + " Using TF-IDF instead.")
            label = "tfidf (securebert unavailable)"
        else:
            try:
                with st.spinner("Scoring with SecureBERT (the first run downloads about 500 MB)..."):
                    text_scored = sbert.score_advisories(profile, r_adv, stack=stack, parts=profile_parts(rows))
                label, out["use_bert"] = sbert.engine_tag(), True
            except RuntimeError as exc:
                out["warnings"].append(str(exc) + " Using TF-IDF instead.")
                label = "tfidf (securebert failed to load)"
    if text_scored is None:
        text_scored = score_advisories(profile, r_adv)
    out["scored"], out["engine_label"] = prioritise(text_scored, r_adv, stack), label
    out["length_bias"] = length_bias(out["scored"], r_adv)
    return out


RANKING = rank_advisories()

_tab_names = ["Overview", "Connect", "Inventory", "Scan Results", "Threat Intelligence", "Threat Hunting", "Maturity Scorecard"]
if not auth.can("view_connect"):
    _tab_names.remove("Connect")  # the junior role never sees credentials or scan controls
_tabs = dict(zip(_tab_names, st.tabs(_tab_names)))
tab_over, tab_con, tab_inv, tab_scan, tab_intel, tab_hunt, tab_score = (
    _tabs.get(n) for n in ["Overview", "Connect", "Inventory", "Scan Results", "Threat Intelligence",
                           "Threat Hunting", "Maturity Scorecard"])

# ======================================================================================
# CONNECT
# ======================================================================================
if tab_con is not None:
    with tab_con:
        st.subheader("Cloud Connections")
        st.caption("Credentials typed here stay in memory for this session only. Saved-file and environment "
                   "credentials are also supported. Nothing is ever written to disk by this form.")
        cols = st.columns(3)
        for col, cloud in zip(cols, CLOUDS):
            sec = cloud.lower()
            run = runs.get(cloud)
            with col:
                st.markdown(f"<div style='height:3px;background:{CLOUD_COLOR[cloud]}'></div>", unsafe_allow_html=True)
                with st.container(border=True):
                    configured = creds.is_configured(sec)
                    if run and run["source"] == "live":
                        state = badge("Connected, live data", "#2ecc71")
                    elif configured:
                        state = badge("Credentials found, not scanned", "#d4ac0d")
                    else:
                        state = badge("No credentials", T["MUTED"])
                    st.markdown(f"<strong style='color:{CLOUD_COLOR[cloud]}'>{cloud}</strong> &nbsp; {state}",
                                unsafe_allow_html=True)
                    if configured:
                        st.caption(f"Credentials from: {creds.source_of(sec)}")
                    if run:
                        st.caption(f"Last scan: {run['scanned_at']} UTC &middot; {run['account_label']} &middot; "
                                   f"{'live' if run['source'] == 'live' else 'demo data'}")
                    if auth.can("edit_credentials"):
                        with st.expander("Enter credentials for this session"):
                            with st.form(f"form_{sec}", clear_on_submit=True):
                                if cloud == "AWS":
                                    ak = st.text_input("Access key ID")
                                    sk = st.text_input("Secret access key", type="password")
                                    rg = st.text_input("Region", value="us-east-1")
                                    vals = {"access_key_id": ak, "secret_access_key": sk, "region": rg}
                                elif cloud == "GCP":
                                    pj = st.text_input("Project ID")
                                    st.caption("GCP uses Application Default Credentials: run "
                                               "`gcloud auth application-default login` once in a terminal.")
                                    vals = {"project_id": pj}
                                else:
                                    tn = st.text_input("Tenant ID")
                                    ci = st.text_input("Client (application) ID")
                                    cs = st.text_input("Client secret", type="password")
                                    si = st.text_input("Subscription ID")
                                    st.caption("Needs a service principal with the Reader role on the subscription, plus "
                                               "the Graph permissions User.Read.All, Directory.Read.All, "
                                               "Application.Read.All and Policy.Read.All for the identity checks.")
                                    vals = {"tenant_id": tn, "client_id": ci, "client_secret": cs, "subscription_id": si}
                                if st.form_submit_button("Use these credentials"):
                                    creds.set_session(sec, vals)
                                    flash("success", f"{cloud} credentials loaded for this session.")
                    b1, b2, b3 = st.columns(3)
                    if b1.button("Test", key=f"test_{cloud}", disabled=not configured):
                        try:
                            info = TESTERS[cloud]()
                            st.success("Connected: " + ", ".join(f"{k}={v}" for k, v in info.items()))
                        except ConnectorError as exc:
                            st.error(str(exc))
                            if explain(str(exc)):
                                st.info(explain(str(exc), creds.get("gcp", "project_id") or ""))
                    if b2.button(f"Scan {cloud}", key=f"scan_{cloud}", type="primary", disabled=not configured):
                        with st.spinner(f"Scanning {cloud}" + (" in every region (about 30 seconds)..." if cloud == "AWS" else "...")):
                            try:
                                done = pipeline.scan_cloud(cloud)
                                flash("success", f"{cloud} live scan complete: {done['findings']} checks, "
                                                 f"{done['unknown']} could not be evaluated (see Scan Results).")
                            except ConnectorError as exc:
                                tip = explain(str(exc), creds.get("gcp", "project_id") or "")
                                flash("error", f"{cloud} scan failed: {exc}" + (f"\n\nWhat to do: {tip}" if tip else ""))
                    if b3.button("Disconnect", key=f"disc_{cloud}", disabled=not configured or not auth.can("edit_credentials")):
                        creds.disconnect(sec)
                        flash("info", f"{cloud} disconnected for this session. Saved scan results are kept; "
                                      f"use Reset below to clear them.")
                    if not (run and run["source"] == "live"):
                        if st.button("Load demo data instead", key=f"demo_{cloud}", disabled=not auth.can("load_demo")):
                            demo = demo_facts(cloud)
                            db.save_scan(cloud, EVALUATORS[cloud](demo), "demo", "demo fixtures", {},
                                         inventory=demo.get("inventory"))
                            flash("info", f"{cloud} demo data loaded. It is labelled DEMO everywhere it appears.")
        if auth.can("edit_credentials"):
            st.divider()
            st.markdown("#### Free threat intelligence keys (optional)")
            k1, k2 = st.columns(2)
            with k1, st.form("form_otx", clear_on_submit=True):
                otx_key = st.text_input("AlienVault OTX API key", type="password")
                if st.form_submit_button("Use OTX key"):
                    creds.set_session("otx", {"api_key": otx_key})
                    flash("success", "OTX key loaded for this session.")
            with k2, st.form("form_abuse", clear_on_submit=True):
                ab_key = st.text_input("AbuseIPDB API key", type="password")
                if st.form_submit_button("Use AbuseIPDB key"):
                    creds.set_session("abuseipdb", {"api_key": ab_key})
                    flash("success", "AbuseIPDB key loaded for this session.")
            st.caption(f"OTX: {'configured' if creds.is_configured('otx') else 'not set'} &middot; "
                       f"AbuseIPDB: {'configured' if creds.is_configured('abuseipdb') else 'not set'}")

            st.divider()
            st.markdown("#### Reset")
            r1, r2, r3 = st.columns(3)
            if r1.button("Reset scan and hunt data"):
                db.reset_scan_and_hunt_data()
                flash("success", "Scan results, hunt results and IP reputation cleared. Expert feedback was kept.")
            if r2.button("Reset expert feedback"):
                db.reset_feedback()
                flash("success", "Expert feedback cleared.")
            with r3:
                confirm = st.checkbox("I understand this blanks .streamlit/secrets.toml")
                if st.button("Disconnect all and wipe saved credentials", disabled=not confirm):
                    creds.wipe_file()
                    for sec in ("aws", "gcp", "azure", "otx", "abuseipdb"):
                        creds.disconnect(sec)
                    flash("success", "Saved credentials file blanked and all services disconnected. "
                                     "Environment variables, if you set any, are ignored until you reconnect.")
        else:
            st.divider()
            st.caption("Entering or changing credentials, API keys, data resets and user passwords are owner-only. "
                       "Scans use the connections the owner has already saved.")
        if auth.can("manage_users"):
            st.divider()
            st.markdown("#### User passwords")
            with st.form("form_users", clear_on_submit=True):
                who = st.selectbox("Account", auth.ROLES, format_func=str.capitalize)
                new_pw = st.text_input(f"New password (at least {auth.MIN_LENGTH} characters)", type="password")
                if st.form_submit_button("Change password"):
                    if auth.change_password(who, new_pw):
                        flash("success", f"The {who} password was changed.")
                    else:
                        flash("error", f"Password not changed: it must be at least {auth.MIN_LENGTH} characters.")
            st.caption("Passwords are stored only as salted PBKDF2 hashes in .streamlit/users.json.")

# ======================================================================================
# OVERVIEW
# ======================================================================================
with tab_over:
    st.subheader("Security Overview")
    st.caption("Posture, threat intelligence and threat hunting across every connected cloud, in one view. "
               "Counts are per control: a setting that is off in 17 regions is one failed control affecting 17 resources.")
    o_scans, o_inv, o_alerts = db.load_all_scans(), db.load_inventory(), db.load_anomalies()
    o_rows = [r for rows in o_scans.values() for r in rows]
    if not o_scans:
        st.info("Nothing to show yet. Open **Connect** and scan a cloud, or load demo data to explore.")
    else:
        o_ctrl = control_summary(o_rows)
        hd = headline(o_ctrl)
        assets = sum(v for d in o_inv.values() for k, v in d["data"].get("counts", {}).items()
                     if isinstance(v, int) and k != "Regions scanned")
        m = st.columns(7)
        m[0].metric("Clouds scanned", len(o_scans))
        m[1].metric("Assets discovered", assets)
        m[2].metric("Controls evaluated", hd["evaluated"])
        m[3].metric("Controls failed", hd["failed"])
        m[4].metric("Failing resources", hd["failing_resources"],
                    help="Resources or regions behind the failed controls. One control can fail on many resources.")
        m[5].metric("Critical controls failed", hd["critical"])
        m[6].metric("Hunt alerts", len(o_alerts))
        row1a, row1b = st.columns(2)
        with row1a, st.container(border=True):
            st.markdown("**Controls by domain**")
            st.markdown(V.domain_bars(o_ctrl, T), unsafe_allow_html=True)
            st.markdown("**Controls by cloud**")
            by_cloud = {}
            for c in o_ctrl:
                by_cloud.setdefault(c["cloud"], []).append(c)
            st.markdown(V.table_html(
                ["Cloud", "Evaluated", "Failed", "Failing resources", "Critical"],
                [[c, sum(1 for x in cs if x["status"] in ("pass", "fail")), sum(1 for x in cs if x["status"] == "fail"),
                  sum(x["failing_resources"] for x in cs if x["status"] == "fail"),
                  sum(1 for x in cs if x["status"] == "fail" and x["severity"] == "critical")]
                 for c, cs in by_cloud.items()], T), unsafe_allow_html=True)
        with row1b, st.container(border=True):
            st.markdown("**Threat map (MITRE ATT&CK)**")
            st.markdown(V.mitre_grid(o_alerts, T), unsafe_allow_html=True)
            if not o_alerts:
                st.caption("No hunt alerts yet, so every technique is quiet. Run a hunt on the Threat Hunting tab.")
        with st.container(border=True):
            st.markdown("**Most urgent failed controls**")
            urgent = [c for c in o_ctrl if c["status"] == "fail"][:8]

            def _where(c):
                first = c["failing"][0] if c["failing"] else ""
                return first + (f" (+{len(c['failing']) - 1} more)" if len(c["failing"]) > 1 else "")
            st.markdown(V.table_html(["Severity", "Cloud", "Finding", "Affected"],
                                     [[V.badge(c["severity"], SEV[c["severity"]]), c["cloud"], c["description"], _where(c)]
                                      for c in urgent], T, "No failed controls."), unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown("**Most relevant threat advisories**")
            if RANKING["scored"]:
                st.caption(f"Same ranking as the Threat Intelligence tab (engine: {RANKING['engine_label']}). "
                           f"Priority = {TEXT_WEIGHT} x text similarity + {STACK_WEIGHT} x applicability to your stack.")
                st.markdown(V.table_html(["Priority", "Advisory", "Why it applies", "Source"],
                                         [[f"{t.relevance:.2f}", t.title, t.applicability_reason, t.source]
                                          for t in RANKING["scored"][:5]], T), unsafe_allow_html=True)
            else:
                st.caption("No advisories yet. Load them on the Threat Intelligence tab.")
        with st.container(border=True):
            st.markdown("**Cloud security services**")
            if not o_inv:
                st.caption("Run a scan to read service status.")
            else:
                svc_cols = st.columns(len(o_inv))
                for col, (cloud, d) in zip(svc_cols, o_inv.items()):
                    with col:
                        st.markdown(f"<strong style='color:{CLOUD_COLOR.get(cloud, T['GOLD'])}'>{esc(cloud)}</strong> {src_badge(d['source'])}",
                                    unsafe_allow_html=True)
                        st.markdown(V.services_html(d["data"].get("services", []), T), unsafe_allow_html=True)

# ======================================================================================
# INVENTORY
# ======================================================================================
with tab_inv:
    st.subheader("Inventory")
    st.caption("Everything GUARDIAN found in each connected account, and which of the cloud's own security services are switched on.")
    inv_all = db.load_inventory()
    if not inv_all:
        st.warning("No inventory yet. Scan a cloud on the Connect tab.")
    for cloud, d in inv_all.items():
        data = d["data"]
        with st.container(border=True):
            st.markdown(f"<strong style='color:{CLOUD_COLOR.get(cloud, T['GOLD'])};font-size:15px'>{esc(cloud)}</strong> "
                        f"{src_badge(d['source'])} <span style='color:{T['MUTED']};font-size:11px'>collected {esc(d['collected_at'])} UTC</span>",
                        unsafe_allow_html=True)
            st.markdown(V.count_cards(data.get("counts", {}), T), unsafe_allow_html=True)
            st.markdown("**Cloud security services**")
            st.markdown(V.services_html(data.get("services", []), T), unsafe_allow_html=True)
            st.markdown("**Native findings read back from those services**")
            st.caption("GuardDuty, Security Hub, IAM Access Analyzer and Microsoft Defender for Cloud's own "
                       "active findings -- not just whether each service is switched on.")
            st.markdown(V.native_findings_html(data.get("services", []), T), unsafe_allow_html=True)
            st.markdown("**Hardware**")
            st.caption("Compute allocated to each machine: size, vCPUs, memory and attached disk. These are the cloud "
                       "provider's virtual machines, so the figures describe what is provisioned, not a physical server.")
            if "hardware" in data:
                st.markdown(V.hardware_html(data["hardware"], T, data.get("hardware_error", "")), unsafe_allow_html=True)
            else:
                st.caption("Hardware was not collected in this saved scan (it was saved by an older build). Scan again to read it.")
            if cloud == "AWS":
                st.markdown("**IAM users**")
                st.markdown(V.table_html(["User", "Console login", "MFA", "Active keys", "Direct policies", "of which inline"],
                                         [[u["name"], V.yes_no(u["console"], False), V.yes_no(u["mfa"]), u["active_keys"],
                                           u["direct_policies"], "-" if u.get("inline_policies") is None else u["inline_policies"]]
                                          for u in data.get("users", [])], T, "No IAM users."), unsafe_allow_html=True)
                st.markdown("**S3 buckets**")
                st.markdown(V.table_html(["Bucket", "Public", "Versioning", "Access logging", "HTTPS only"],
                                         [[b["name"], V.yes_no(b.get("public"), False), V.yes_no(b.get("versioning")),
                                           V.yes_no(b.get("logging")), V.yes_no(b.get("ssl_only"))] for b in data.get("buckets", [])],
                                         T, "No buckets."), unsafe_allow_html=True)
                st.markdown("**EC2 instances**")
                st.markdown(V.table_html(["Instance", "Region", "State", "Type", "IMDSv2 required", "Public IP"],
                                         [[i["id"], i["region"], i["state"], i["type"], V.yes_no(i["imds_required"]),
                                           V.yes_no(i["public_ip"], False)] for i in data.get("instances", [])[:50]],
                                         T, "No instances."), unsafe_allow_html=True)
                st.markdown("**CloudTrail trails**")
                st.markdown(V.table_html(["Trail", "Multi-region", "Logging", "Log validation", "KMS", "CloudWatch",
                                          "S3 data events"],
                                         [[t["name"], V.yes_no(t["multi"]), V.yes_no(t["logging"]), V.yes_no(t["validation"]),
                                           V.yes_no(t["kms"]), V.yes_no(t["cloudwatch"]),
                                           {"all": V.yes_no(True), "some": V.badge("some buckets", "#d4ac0d"), "none": V.yes_no(False),
                                            None: V.yes_no(None)}.get(t.get("s3_data_events"), "-")]
                                          for t in data.get("trails", [])], T, "No trails."), unsafe_allow_html=True)
                st.markdown("**KMS keys (customer managed)**")
                st.markdown(V.table_html(["Key", "Region", "State", "Automatic rotation"],
                                         [[k["alias"] or k["id"], k["region"], k["state"], V.yes_no(k["rotation"])]
                                          for k in data.get("kms_keys", [])], T,
                                         "No customer-managed keys." if "kms_keys" in data else
                                         "Not collected in this saved scan (saved by an older build). Scan again."),
                            unsafe_allow_html=True)
                st.caption(f"Regions scanned: {', '.join(data.get('regions', []))}")
            elif cloud == "Azure":
                st.markdown("**Storage accounts**")
                st.markdown(V.table_html(["Account", "Public blob access", "Secure transfer", "Min. TLS 1.2", "Soft delete"],
                                         [[sa["name"], V.yes_no(sa.get("public_access"), False),
                                           V.yes_no(sa.get("secure_transfer")), V.yes_no(sa.get("min_tls_ok")),
                                           V.yes_no(sa.get("soft_delete"))] for sa in data.get("storage_accounts", [])],
                                         T, "No storage accounts."), unsafe_allow_html=True)
                st.markdown("**Network Security Groups open to the internet (admin ports)**")
                st.markdown(V.table_html(["NSG", "Ports"], [[n["name"], ", ".join(n["ports"])] for n in data.get("nsgs", [])],
                                         T, "None found."), unsafe_allow_html=True)
                st.markdown("**Virtual machines**")
                st.markdown(V.table_html(["VM", "Public IP", "Disk encryption extension"],
                                         [[vm["name"], V.yes_no(vm.get("public_ip"), False), V.yes_no(vm.get("disk_encryption_ext"))]
                                          for vm in data.get("vms", [])], T, "No virtual machines."), unsafe_allow_html=True)
                st.markdown("**Key vaults without logging**")
                kv_bad = data.get("keyvaults_without_logging", [])
                st.markdown(V.table_html(["Key vault"], [[name] for name in kv_bad], T, "All key vaults have logging enabled."),
                            unsafe_allow_html=True)
                st.caption("Entra ID identity checks (guest admins, security defaults, app secret age) are shown "
                           "on the Scan Results tab; they need Microsoft Graph permissions, not an inventory call.")
            else:
                st.markdown("**Service accounts**")
                st.markdown(V.table_html(["Service account", "Disabled", "User-managed keys"],
                                         [[sa["email"], V.yes_no(sa["disabled"], False), sa["user_keys"]]
                                          for sa in data.get("service_accounts", [])], T, "No service accounts."), unsafe_allow_html=True)
                st.markdown("**Cloud Storage buckets**")
                st.markdown(V.table_html(["Bucket"], [[b["name"]] for b in data.get("buckets", [])], T, "No buckets."),
                            unsafe_allow_html=True)
                st.markdown("**Log sinks**")
                st.markdown(V.table_html(["Sink", "Filter", "Destination"],
                                         [[s_["name"], s_["filter"] or "(all entries)", s_["destination"]] for s_ in data.get("sinks", [])],
                                         T, "No sinks."), unsafe_allow_html=True)
                st.markdown("**Log-based metrics and alert policies**")
                if "log_metrics" in data:
                    st.markdown(V.table_html(["Log-based metric", "Filter"],
                                             [[m_["name"], m_["filter"]] for m_ in data.get("log_metrics", [])], T,
                                             "No log-based metrics."), unsafe_allow_html=True)
                    st.markdown(V.table_html(["Alert policy", "Enabled", "Condition filters"],
                                             [[p_["name"], V.yes_no(p_["enabled"]), "; ".join(p_["filters"]) or "-"]
                                              for p_ in data.get("alert_policies", [])], T, "No alert policies."),
                                unsafe_allow_html=True)
                else:
                    st.caption("Not collected in this saved scan (saved by an older build). Scan again.")
                apis = data.get("enabled_services", [])
                st.caption(f"Enabled APIs ({len(apis)}): " + ", ".join(apis[:40]) + (" ..." if len(apis) > 40 else ""))

# ======================================================================================
# SCAN RESULTS
# ======================================================================================
with tab_scan:
    st.subheader("Scan Results")
    scans = db.load_all_scans()
    if not scans:
        st.warning("No scan yet. Open Connect, enter credentials, and scan a cloud.")
    else:
        rows_all = [r for rows in scans.values() for r in rows]
        ctrl_all = control_summary(rows_all)
        hd = headline(ctrl_all)
        c1, c2, c3, c4, c5, c6, c7 = st.columns(7)
        c1.metric("Controls", hd["controls"])
        c2.metric("Failed controls", hd["failed"])
        c3.metric("Failing resources", hd["failing_resources"])
        c4.metric("Critical failures", hd["critical"])
        c5.metric("Risk score (0-10)", hd["risk"], help="Severity-weighted share of evaluated controls that fail "
                                                       "(critical 4, high 3, medium 2, low 1). Unknown controls are excluded.")
        c6.metric("Could not evaluate", hd["unknown"])
        c7.metric("Not applicable", hd["not_applicable"], help="Nothing of this kind exists in the account (for example "
                                                                "no buckets), so there was nothing to check. Never scored.")
        st.caption(f"{len(rows_all)} individual results (one per resource) behind {hd['controls']} controls. "
                   "A control fails if any resource fails it; it is 'unknown' if nothing failed but something could not "
                   "be checked; it is 'n/a' when nothing of that kind exists.")

        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["cloud", "control_id", "check", "description", "domain", "severity", "status", "resource", "evidence"])
        for r in rows_all:
            w.writerow([csv_safe(v) for v in (r["cloud"], r["control_id"], check_text(r["control_id"], r["description"]),
                                              r["description"], r["domain"], r["severity"], r["status"], r["resource"],
                                              r["evidence"])])
        st.download_button("Export findings (CSV)", buf.getvalue(), "guardian_findings.csv", "text/csv", disabled=not auth.can("export"))
        if st.button("Export for research (saves three files)", key="exp_scan", disabled=not auth.can("export"),
                     help="1) every individual result (one row per resource, every control); 2) one row per CIS-mapped "
                          "control; 3) one row per CIS section, the unit to compare with other CIS tools such as "
                          "ScoutSuite (several GUARDIAN controls can share one section)."):
            p1 = exports.write_csv("scan_findings", exports.FINDING_FIELDS, exports.findings_rows(scans, runs))
            ctrl_rows = exports.control_rows(scans, runs)
            p2 = exports.write_csv("scan_controls_cis", exports.CONTROL_FIELDS, ctrl_rows)
            sec_rows = exports.section_rows(scans, runs)
            p3 = exports.write_csv("scan_cis_sections", exports.SECTION_FIELDS, sec_rows)
            left_out = hd["controls"] - len(ctrl_rows)
            retired = sum(1 for r in sec_rows if r["in_reference_version"] == "no")
            st.success(f"Saved {len(rows_all)} individual results to {p1}; the {len(ctrl_rows)} CIS-mapped controls to "
                       f"{p2}; and {len(sec_rows) - retired} CIS sections (plus {retired} from retired benchmark versions, "
                       f"listed last) to {p3}. {left_out} control(s) with no CIS section (for example GuardDuty) are in the "
                       f"first file only.")

        with st.container(border=True):
            st.markdown("**Compare with ScoutSuite**")
            st.caption("Reads the newest ScoutSuite results for each cloud under the folder below (the reports that "
                       "tools/run_scoutsuite_aws.sh, run_scoutsuite_gcp.sh and run_scoutsuite_azure.sh write) and lines every GUARDIAN control up "
                       "with the ScoutSuite rules that check the same thing, using a fixed table you can cite "
                       "(modules/tool_compare.py). Each row says whether both tools flag, both are clean, or only one "
                       "flags; counts are often in different units, which the note explains. ScoutSuite rules with no "
                       "GUARDIAN counterpart are listed too.")
            sc_dir = st.text_input("Folder with ScoutSuite reports", value=str(exports.EXPORT_DIR.parent), key="sc_dir")
            if st.button("Compare and export (saves a file)", key="sc_cmp", disabled=not auth.can("export")):
                from modules import tool_compare
                found = tool_compare.find_reports(sc_dir)
                cmp_rows = []
                for prov, path in sorted(found.items()):
                    if prov in scans:
                        cmp_rows += tool_compare.compare(prov, scans[prov], tool_compare.read_results(path), path,
                                                         str(runs.get(prov, {}).get("scanned_at", "")))
                if not cmp_rows:
                    st.warning("No ScoutSuite results for a scanned cloud were found under that folder (looked for "
                               "scoutsuite-results/scoutsuite_results_*.js).")
                else:
                    p_cmp = exports.write_csv("tool_comparison_scoutsuite", tool_compare.COMPARE_FIELDS, cmp_rows)
                    summ = tool_compare.summary(cmp_rows)
                    db.save_eval_run("tool_comparison", "scoutsuite", summ, cmp_rows)
                    st.success(f"Saved {len(cmp_rows)} rows to {p_cmp}")
                    order = ["both flag", "both clean", "GUARDIAN only flags", "ScoutSuite only flags", "nothing to check",
                             "GUARDIAN unknown", "not checked by ScoutSuite", tool_compare.NOT_CHECKED_FLAGGED,
                             tool_compare.NOT_CHECKED_CLEAN]
                    st.markdown(V.table_html(["Cloud"] + order,
                                             [[prov] + [d.get(k, 0) for k in order] for prov, d in summ.items()], T),
                                unsafe_allow_html=True)

        for cloud, rows in scans.items():
            run = runs.get(cloud, {})
            c_ctrl = control_summary(rows)
            c_hd = headline(c_ctrl)
            with st.container(border=True):
                st.markdown(
                    f"<strong style='color:{CLOUD_COLOR[cloud]}'>{esc(cloud)}</strong> &nbsp; {src_badge(run.get('source'))}"
                    f" <span style='color:{T['MUTED']};font-size:11px'>{esc(str(run.get('account_label', '')))} &middot; "
                    f"scanned {esc(str(run.get('scanned_at', '')))} UTC &middot; {c_hd['controls']} controls, "
                    f"{c_hd['failed']} failed ({c_hd['failing_resources']} resources) &middot; risk {c_hd['risk']}</span>",
                    unsafe_allow_html=True)
                st.caption("One line per control. The line names what passing means; a failed control also shows the "
                           "problem. Open a line to see every resource, the evidence and the fix.")
                for g in V.group_findings(rows):
                    cn = g["counts"]
                    chips = " ".join(V.badge(f"{V.STATUS_LABEL.get(k, k)} {cn[k]}", V.STATUS_COLOR[k])
                                     for k in ("fail", "unknown", "pass", "na") if cn[k])
                    problem = (f"<br><span style='color:{SEV[g['severity']]};font-size:11px'>{esc(g['description'])}</span>"
                               if cn["fail"] else "")
                    st.markdown(
                        f"<div class='g-row' style='grid-template-columns:4fr .8fr .8fr 2fr'>"
                        f"<span>{esc(g['control_id'])}: {esc(check_text(g['control_id'], g['description']))}{problem}</span>"
                        f"<span style='color:{T['MUTED']}'>{esc(g['domain'])}</span>"
                        f"<span>{badge(g['severity'], SEV[g['severity']])}</span><span>{chips}</span></div>",
                        unsafe_allow_html=True)
                    label = (f"{g['control_id']}: not applicable" if cn["na"] == len(g["rows"]) else
                             f"{g['control_id']}: {len(g['rows']) - cn['na']} resource(s)")
                    with st.expander(label):
                        st.markdown(V.table_html(["Status", "Resource", "Evidence"],
                                                 [[V.status_badge(r["status"]), r["resource"], r["evidence"] or "-"]
                                                  for r in g["rows"]], T), unsafe_allow_html=True)
                        if cn["fail"] or cn["unknown"]:
                            st.write("What to do: " + g["remediation"])
                        st.caption("CIS reference: " + cis_mapping.citation(g["control_id"], cloud))
                        tip = next((explain(r["evidence"], creds.get("gcp", "project_id") or "")
                                    for r in g["rows"] if r["evidence"] and explain(r["evidence"])), "")
                        if tip:
                            st.info("Why it could not run, and the fix: " + tip)
        diag = [(c, r["notes"]) for c, r in runs.items() if r["notes"]]
        if diag:
            with st.expander("Scan diagnostics (checks that could not run)"):
                for c, notes in diag:
                    for cid, msg in notes.items():
                        st.code(f"{c} {cid}: {msg}")

# ======================================================================================
# THREAT INTELLIGENCE
# ======================================================================================
with tab_intel:
    st.subheader("Threat Intelligence")
    st.caption("Advisories ranked against the stack your scans actually found.")
    a1, a2, _ = st.columns([1.4, 1, 3])
    if a1.button("Refresh live feeds (CISA KEV, NVD, OTX)", type="primary", disabled=not auth.can("refresh_feeds")):
        with st.spinner("Fetching feeds..."):
            items, feed_status = refresh_all()
            db.save_advisories(items, feed_status)
        flash("success" if items else "error",
              f"{len(items)} advisories stored." if items else "No advisories fetched. See feed status below.")
    if a2.button("Load demo advisories", disabled=not auth.can("refresh_feeds")):
        db.save_advisories([{**d} for d in DEMO_ADVISORIES], {})
        flash("info", "Demo advisories loaded and labelled DEMO.")

    holdings = db.feed_holdings()
    for fr in db.load_feed_runs():
        st.caption(f"{fr['feed']}: {'ok' if fr['ok'] else 'no data'} &middot; {fr['message']} &middot; {fr['fetched_at']} UTC")
        if not fr["ok"]:
            kept = holdings.get(fr["feed"])
            if kept:
                st.warning(f"{fr['feed']} returned nothing on the last refresh ({fr['message']}). Its {kept['count']} "
                           f"advisories from the last successful refresh ({kept['fetched_at']} UTC) are kept and still ranked.")
            else:
                st.warning(f"{fr['feed']} returned nothing ({fr['message']}), so none of its advisories are in the ranking.")

    st.radio("Scoring engine (text similarity)", ENGINE_OPTIONS, horizontal=True, key="engine",
             help="Changing the engine re-ranks the advisories everywhere, including the Overview.")
    scans = db.load_all_scans()
    advisories = db.load_advisories()
    scored_all, engine_label = RANKING["scored"], RANKING["engine_label"]
    if not scans:
        st.warning("Run a scan first so advisories can be matched to your real stack.")
    elif not advisories:
        st.info("No advisories yet. Click Refresh live feeds.")
    else:
        for w_ in RANKING["warnings"]:
            st.warning(w_)
        if RANKING["use_bert"]:
            st.caption(f"Text similarity: SecureBERT ({sbert.MODEL_NAME}) on every stored advisory. Embeddings are centred "
                       "(the average advisory vector is subtracted) before the cosine, because raw SecureBERT cosines all "
                       "sit close together; the result is rescaled to 0-1 across the advisories. The first run takes "
                       "about a minute; later runs reuse the cached embeddings.")
            if sbert.is_pinned():
                st.caption(f"Model revision pinned to {sbert.MODEL_REVISION}.")
            else:
                st.warning("The SecureBERT revision is not pinned, so the weights could change between runs. This run used "
                           f"commit {sbert.loaded_commit() or 'unknown'}. To pin it, set MODEL_REVISION in "
                           "modules/threat_intel_securebert.py to that hash (or export GUARDIAN_SECUREBERT_REVISION).")
        else:
            st.caption("Text similarity: TF-IDF cosine similarity, shown relative to the best match. No neural model is running.")
        st.caption(f"Priority = {TEXT_WEIGHT} x text similarity + {STACK_WEIGHT} x applicability. Applicability asks whether the "
                   "advisory is about something your scanned stack contains: 1.0 a cloud service in your inventory, 0.8 names "
                   "one, 0.6 names a cloud you use, 0.4 a product of a cloud you use that is not in your inventory, 0.35 general, "
                   "0.2 a third-party product not in your "
                   "inventory, 0.15 a cloud you have not connected.")
        scored = scored_all[:25]
        verdicts = db.get_all_feedback()
        m1, m2, m3 = st.columns(3)
        m1.metric("Advisories in feed", len(advisories))
        m2.metric("High priority", sum(1 for s_ in scored_all if is_high(s_)),
                  help=f"Priority of at least {HIGH_PRIORITY} AND applicability of at least {HIGH_APPLICABILITY}: the "
                       "advisory must concern something your stack contains or a cloud you use. Text similarity alone "
                       "cannot make a third-party product high priority.")
        m3.metric("Too little text", sum(1 for s_ in scored_all if text_status(s_) != "scored"),
                  help="Advisories that say almost nothing beyond their title. They get no text score, are left out of the "
                       "length check, and their priority rests on applicability alone, so they cannot be high priority.")

        def set_fb(aid, title, verdict, relevance, rank, eng):
            db.set_feedback(aid, title, verdict, relevance, rank, eng)

        with st.container(border=True):
            st.markdown("**Research export**")
            st.caption(f"{len(scored_all)} advisories were scored. The export lists every one of them with advisory ID, "
                       "source, CVSS, text, priority, its two components (text similarity and applicability, with the "
                       "reason), the ATT&CK technique and whether it came from the feed or was inferred, rank and engine. "
                       "CVSS comes from NVD: present for NVD items, and looked up on request for CISA KEV items. "
                       "OTX pulses have no CVSS.")
            lb = RANKING.get("length_bias") or {}
            if lb.get("all") is not None:
                per = ", ".join(f"{k} {v:+.2f}" for k, v in lb.items() if k != "all" and v is not None)
                st.caption(f"Length check: correlation between text score and advisory length is {lb['all']:+.2f} overall"
                           + (f" ({per})" if per else "") + ". Values near 0 mean the text score is about topic, not length; "
                           "with full-length descriptions, SecureBERT reached +0.90 within NVD.")
            x1, x2 = st.columns([1, 1])
            n_look = x1.number_input("CVSS lookups (top-ranked first)", min_value=1, max_value=200, value=25, step=5)
            x1.caption(f"About {round(int(n_look) * cvss_pause() / 60, 1)} minutes (NVD limits unkeyed requests).")
            if x1.button("Look up missing CVSS scores from NVD", disabled=not auth.can("refresh_feeds")):
                cur = {a["advisory_id"]: a for a in db.load_advisories()}
                todo = []
                for s_ in scored_all:
                    m = re.search(r"CVE-\d{4}-\d{4,}", s_.advisory_id)
                    if m and cur.get(s_.advisory_id, {}).get("cvss") is None:
                        todo.append((s_.advisory_id, m.group(0)))
                todo = todo[:int(n_look)]
                bar, got, miss = st.progress(0.0), 0, []
                for i, (aid, cve) in enumerate(todo):
                    score, ver, msg = fetch_cvss(cve)
                    if score is not None:
                        db.save_cvss(aid, score, ver)
                        got += 1
                    else:
                        miss.append(f"{cve}: {msg}")
                    bar.progress((i + 1) / len(todo))
                    time.sleep(cvss_pause())
                st.success(f"CVSS stored for {got} of {len(todo)} advisories." + (f" Not stored: {'; '.join(miss[:3])}" if miss else ""))
            if x2.button("Export advisories (saves a file)", key="exp_intel", type="primary", disabled=not auth.can("export")):
                e_adv, e_scans = db.load_advisories(), db.load_all_scans()
                e_rows = [r for rows_ in e_scans.values() for r in rows_]
                e_stack = build_stack(e_scans, db.load_inventory())
                other, other_label, why_not = None, "", ""
                if RANKING["use_bert"]:         # page shows SecureBERT: add TF-IDF (instant)
                    other = prioritise(score_advisories(build_stack_profile(e_rows), e_adv), e_adv, e_stack)
                    other_label = "tfidf"
                else:                           # page shows TF-IDF: add SecureBERT when it is installed
                    ok_b, why_not = sbert.available()
                    if ok_b:
                        try:
                            with st.spinner("Also scoring with SecureBERT for the export..."):
                                other = prioritise(sbert.score_advisories(build_stack_profile(e_rows), e_adv, stack=e_stack,
                                                                          parts=profile_parts(e_rows)), e_adv, e_stack)
                            other_label = sbert.engine_tag()
                        except RuntimeError as exc:
                            why_not = str(exc)
                path = exports.write_csv("threat_intel_advisories", exports.ADVISORY_FIELDS,
                                         exports.advisory_rows(scored_all, e_adv, db.get_all_feedback(), engine_label,
                                                               other, other_label))
                db.save_eval_run("length_check", engine_label, length_bias(scored_all, e_adv))
                if other:
                    db.save_eval_run("length_check", other_label, length_bias(other, e_adv))
                st.success(f"Saved {len(scored_all)} scored advisories to {path}"
                           + (f", with {other_label} as the second engine." if other else "."))
                if not other and why_not:
                    st.caption(f"Second engine not added: {why_not}")

        with st.container(border=True):
            st.markdown("**Probe check** (measures the ranking without expert ratings)")
            st.caption("Scores hand-written probe advisories about weaknesses your scans found, plus ten decoys about "
                       "things no cloud account contains, alongside the real feed, and shows where they land among the real "
                       "advisories. Two probe sets: LEXICAL probes use the failing control's own words; PARAPHRASED probes "
                       "describe the same weakness with none of them, which is the fair test of an engine that claims to "
                       "match meaning. Four engines: TF-IDF as ranked on this page, TF-IDF through SecureBERT's pipeline "
                       "(tfidf-matched: short summaries, each failing control separately, per-feed normalisation), "
                       "SecureBERT when installed, and a SecureBERT variant (each side centred on its own mean, plus a "
                       "CSLS hub correction), so model and pipeline effects can be told apart. Reported: own-control "
                       "match accuracy beside chance, relevant-versus-decoy AUC, median decoy rank, with 95% bootstrap "
                       "intervals. Text rank uses the final text score, raw rank the similarity before normalisation, "
                       "priority rank adds applicability. "
                       "Probes are never stored as advisories; each run's results are saved as an evaluation run. The "
                       "probes were written by GUARDIAN's author, so this is a sanity check, not an independent benchmark.")
            if st.button("Run probe check", key="probe_go", disabled=not auth.can("refresh_feeds")):
                p_rows, p_stack = pipeline.stack_for(db.load_all_scans(), db.load_inventory())
                with st.spinner("Scoring the probes with every engine..."):
                    p_out = pipeline.probe_check(p_rows, p_stack, db.load_advisories(),
                                                 on_error=lambda name, why: st.warning(f"{name} could not run ({why})."))
                results = p_out["results"]
                st.session_state["probe_gains"] = p_out["gains"]
                st.session_state["probe_results"] = results
            results = st.session_state.get("probe_results")
            if results and isinstance(results[0].get("summary"), list):
                st.markdown(V.table_html(
                    ["Engine", "Probe set", "Relevant", "Own-control match", "Chance", "AUC", "AUC 95% CI", "Median decoy rank",
                     "Out of", "Text MRR", "Median rank", "Above all decoys", "Length r"],
                    [[res["summary"][0]["engine"][:24], sm["probe_set"], sm["relevant_probes"],
                      "-" if sm.get("own_control_accuracy") is None else sm["own_control_accuracy"],
                      "-" if sm.get("chance_level") is None else sm["chance_level"], sm.get("auc_relevant_vs_decoy"),
                      f"{sm.get('auc_ci_low')} to {sm.get('auc_ci_high')}", sm["median_decoy_text_rank"], sm["out_of"],
                      sm["text_mrr"], sm["median_relevant_text_rank"], sm["relevant_above_all_decoys"],
                      (res.get("length_bias") or {}).get("all")]
                     for res in results for sm in res["summary"]], T), unsafe_allow_html=True)
                st.caption("Above all decoys: share of relevant probes ranked above the best-placed decoy (1.0 = every one). "
                           "Length r: correlation of the engine's text score with advisory length on the real feed "
                           "(near 0 = about topic, not length).")
                with st.expander("Every probe's rank"):
                    st.markdown(V.table_html(["Engine", "Set", "Control", "Probe", "Text rank", "Raw rank", "Priority rank",
                                              "Matched failing control"],
                                             [[r["engine"][:24], r["probe_set"], r["control_id"] or "-", r["title"],
                                               r["text_rank"], r["raw_text_rank"], r["priority_rank"],
                                               r["matched_finding"] or "-"]
                                              for res in results for r in res["rows"]], T), unsafe_allow_html=True)
                if st.button("Export probe check (saves two files)", key="probe_exp", disabled=not auth.can("export")):
                    p1 = exports.write_csv("probe_check_ranks", probes.PROBE_FIELDS, [r for res in results for r in res["rows"]])
                    p2 = exports.write_csv("probe_check_summary", probes.SUMMARY_FIELDS,
                                           [sm for res in results for sm in res["summary"]])
                    st.success(f"Saved {p1} and {p2}")
                gains = st.session_state.get("probe_gains") or []
                if gains:
                    st.caption("SecureBERT variant against SecureBERT, AUC difference with a paired 95% bootstrap interval: "
                               + "; ".join(f"{g['probe_set']} {g['auc_gain']} ({g['ci_low']} to {g['ci_high']})" for g in gains)
                               + ". The default ranking changes only if an interval lies wholly above zero.")
            saved = db.load_eval_runs()
            if saved:
                st.caption(f"{len(saved)} evaluation runs saved in the database (probe checks and length checks, every "
                           f"engine), newest {saved[0]['ran_at']} UTC.")
                if st.button("Export every saved evaluation run", key="eval_exp", disabled=not auth.can("export")):
                    p3 = exports.write_csv("evaluation_runs", exports.EVAL_FIELDS, exports.eval_rows(saved))
                    st.success(f"Saved {p3}")

        for rank, s in enumerate(scored, start=1):
            with st.container(border=True):
                left, mid, right = st.columns([3, 1, 1.4])
                with left:
                    tech_label = (f"{s.mitre_technique} {technique_name(s.mitre_technique)[1]}"
                                  + (" (inferred)" if s.mitre_origin == "inferred" else "")) if s.mitre_technique != "-" else "-"
                    demo_tag = badge("DEMO", T["MUTED"]) if s.source == "DEMO" else ""
                    st.markdown(f"<strong>{esc(s.title)}</strong> {demo_tag}<br>"
                                f"<span style='color:{T['MUTED']};font-size:11px'>{esc(s.source)} &middot; {esc(s.published)}"
                                f" &middot; {esc(s.applicability_reason)}</span> &nbsp;{pill(tech_label)}", unsafe_allow_html=True)
                    with st.expander("Why this score"):
                        if text_status(s) != "scored":
                            st.write(f"Priority {s.relevance:.2f} = {STACK_WEIGHT} x applicability {s.applicability:.2f}. "
                                     "Too little text: this advisory has almost nothing beyond its title, so it has no "
                                     "text score and cannot be high priority.")
                        else:
                            st.write(f"Priority {s.relevance:.2f} = {TEXT_WEIGHT} x text similarity {s.text_score:.2f} "
                                     f"(similarity {s.similarity:.3f}"
                                     + (f", uncentred {s.similarity_raw:.3f}" if s.similarity_raw is not None
                                        and s.similarity_raw != s.similarity else "")
                                     + f") + {STACK_WEIGHT} x applicability {s.applicability:.2f}.")
                        st.write("Applicability: " + s.applicability_reason + ".")
                        if s.extra.get("matched_finding"):
                            st.write("Closest failing control (SecureBERT): " + s.extra["matched_finding"] + ".")
                        st.write("Words shared with your stack profile: " +
                                 (", ".join(s.rationale_terms) if s.rationale_terms else "none"))
                        if s.mitre_origin == "inferred":
                            st.write("The ATT&CK technique was inferred from the advisory text by keyword rules; "
                                     "the feed itself gave none.")
                        if s.url.startswith("https://"):
                            st.write(s.url)
                with mid:
                    st.markdown(f"<div style='display:flex;gap:8px;align-items:center'>{gauge(s.relevance)}"
                                f"<span style='font-family:monospace;color:{T['GOLD_L']}'>{s.relevance:.2f}</span></div>",
                                unsafe_allow_html=True)
                with right:
                    cur = verdicts.get(s.advisory_id)
                    f1, f2 = st.columns(2)
                    f1.button("Agree", key=f"ag_{s.advisory_id}", disabled=not auth.can("give_feedback"), type="primary" if cur == "agree" else "secondary",
                              on_click=set_fb, args=(s.advisory_id, s.title, "agree", s.relevance, rank, engine_label))
                    f2.button("Disagree", key=f"di_{s.advisory_id}", disabled=not auth.can("give_feedback"), type="primary" if cur == "disagree" else "secondary",
                              on_click=set_fb, args=(s.advisory_id, s.title, "disagree", s.relevance, rank, engine_label))

    if db.get_all_feedback():
        if st.button("Export expert feedback (saves a file)", key="exp_fb", disabled=not auth.can("export"),
                     help="Advisory ID, the priority GUARDIAN gave it, and whether the reviewer marked Agree or Disagree."):
            current = {s.advisory_id: (s.relevance, i, engine_label) for i, s in enumerate(scored_all, start=1)}
            path = exports.write_csv("expert_feedback", exports.FEEDBACK_FIELDS,
                                     exports.feedback_rows(db.load_feedback_rows(), current))
            st.success(f"Saved {len(db.load_feedback_rows())} ratings to {path}")

# ======================================================================================
# THREAT HUNTING
# ======================================================================================
with tab_hunt:
    st.subheader("Threat Hunting")
    st.caption("Isolation Forest, an optional LSTM and high-confidence rules over audit logs. An alert needs a rule hit, "
               "or a model flag confirmed by interpretable evidence.")
    hc1, hc2 = st.columns(2)
    hours = hc1.selectbox("Look-back for real logs", [24, 72, 168], index=1, format_func=lambda h: f"{h} hours")
    read_cap = hc2.selectbox("AWS read-only events per region", [3000, 6000, 10000, 20000], index=0,
                             format_func=lambda n: f"{n:,}",
                             help="Write events are always all read. Read-only events are read newest first up to this "
                                  "limit per region; scanners fill it quickly in a busy region, and the run note then "
                                  "says how far back that region's read-only history reaches. CloudTrail serves about "
                                  "two pages of 50 events per second per region, so 10,000 takes roughly two minutes "
                                  "in a busy region.")
    use_lstm = st.checkbox("Also use the LSTM sequence model (needs at least 30 activity windows)", value=False)
    skip_own = st.checkbox("Set aside read-only scan calls by GUARDIAN and ScoutSuite (AWS and GCP)", value=True,
                           help="Every call GUARDIAN makes carries a GUARDIAN/ tag in its user agent, which CloudTrail and "
                                "Cloud Audit Logs record; ScoutSuite's calls carry its own name. Read-only calls with either "
                                "are set aside, so a scan does not look like a discovery burst, and each is counted in the "
                                "run note. For AWS, untagged Boto3 read calls by the scanner user made before its first "
                                "tagged call (scans saved before GUARDIAN tagged its calls) are set aside too; after that, "
                                "untagged calls with the scanner's keys are analysed, since they cannot be GUARDIAN's. "
                                "Calls by tools/generate_lab_activity.py are always analysed. Write calls are always analysed, whoever made "
                                "them. Calls by AWS service-linked roles (AWS's own automation) are always set aside.")
    hb = st.columns(4)

    def do_hunt(cloud):
        with st.spinner(f"Reading {cloud} logs" + (" from every region" if cloud == "AWS" else "") + " and scoring..."):
            try:
                out = pipeline.hunt_cloud(cloud, hours, read_cap, use_lstm, skip_own)
            except ConnectorError as exc:
                flash("error", f"{cloud} hunt failed: {exc}")
                return
        flash("success" if out["alerts"] else "info", f"{cloud}: {out['note']}")

    if hb[0].button("Hunt AWS (CloudTrail)", type="primary", disabled=not creds.is_configured("aws") or not auth.can("run_hunt")):
        do_hunt("AWS")
    if hb[1].button("Hunt GCP (Audit Logs)", type="primary", disabled=not creds.is_configured("gcp") or not auth.can("run_hunt")):
        do_hunt("GCP")
    if hb[2].button("Hunt Azure (Activity Log)", type="primary", disabled=not creds.is_configured("azure") or not auth.can("run_hunt")):
        do_hunt("Azure")
    if hb[3].button("Load quick demo alerts", disabled=not auth.can("run_hunt")):
        db.save_anomalies("demo", "demo", demo_hunt(), {"events": 0, "windows": 0, "seconds": 0.0}, "demo alerts")
        flash("info", "Demo alerts loaded, labelled DEMO.")

    with st.container(border=True):
        st.markdown("**Historical CloudTrail files** &nbsp; " + str(badge("FILES", "#3b82f6")), unsafe_allow_html=True)
        st.caption("Reads a folder of CloudTrail logs saved on this computer (.json, .json.gz, or .tar / .tar.gz archives, "
                   "found in sub-folders too) and scores them with the same Isolation Forest, optional LSTM and rules as "
                   "live logs. Files are only read. Alerts are saved as their own data set, labelled HISTORICAL FILES.")
        i1, i2, i3 = st.columns([3, 1, 1])
        ct_folder = i1.text_input("Folder inside data/", value="data/flaws_dataset", key="ct_folder")
        ct_max = i2.number_input("Max events", min_value=1000, max_value=5_000_000, value=ingest.DEFAULT_MAX_EVENTS,
                                 step=50_000)
        ct_tz = i3.text_input("Timezone", value="UTC")
        st.caption("Max events: measured memory is about 0.8 GB per 300,000 events with the Isolation Forest and about 1.4 GB "
                   "with the LSTM as well. Files are read in name order, so the limit keeps the earliest files. "
                   "Timezone is used only for the office-hours feature, e.g. UTC or Asia/Dubai.")
        if st.button("Ingest folder and hunt", type="primary", key="ct_go", disabled=not auth.can("ingest_logs")):
            try:
                from zoneinfo import ZoneInfo
                ZoneInfo(ct_tz.strip())
                tz_ok = True
            except Exception:
                tz_ok = False
                st.error(f"'{ct_tz}' is not a timezone name. Use something like UTC or Asia/Dubai.")
            if tz_ok:
                with st.spinner("Reading files and scoring. A large folder can take several minutes..."):
                    ct_out = None
                    try:
                        ingest.check_allowed(ct_folder)
                        ct_out = pipeline.ingest_and_hunt(ct_folder, int(ct_max), ct_tz.strip(), use_lstm)
                    except ingest.IngestError as exc:
                        st.error(str(exc))
                    if ct_out:
                        st.session_state["ct_summary"] = ct_out["summary"]
                        flash("success" if ct_out["alerts"] else "info", f"Historical files: {ct_out['note']}")
        if st.session_state.get("ct_summary"):
            sm = st.session_state["ct_summary"]
            st.markdown(V.table_html(["Files read", "Events kept", "Distinct actors", "From", "To", "Identity types"],
                                     [[f"{sm['files_read']}/{sm['files_found']}", sm["kept"], sm["distinct_actors"],
                                       sm["first_event"], sm["last_event"],
                                       ", ".join(f"{k} {v}" for k, v in sm["identity_types"].items())]], T),
                        unsafe_allow_html=True)
            if sm["failures"]:
                st.caption("Files that failed: " + "; ".join(sm["failures"]))

    with st.container(border=True):
        st.markdown("**Simulation lab** &nbsp; " + str(badge("SIMULATED", "#b07cd8")), unsafe_allow_html=True)
        st.caption("Generates days of realistic audit activity (people, a CI pipeline, a backup job) and injects known attacks. "
                   "It runs through the same detection code as real logs, so detection can be measured. "
                   "Use it when a real account has too little activity for a baseline.")
        s1, s2, s3 = st.columns(3)
        sim_cloud = s1.selectbox("Cloud to simulate", ["AWS", "GCP"])
        sim_days = s2.selectbox("Days of history", [3, 5, 7], index=1)
        sim_seed = s3.number_input("Random seed", min_value=1, max_value=9999, value=7)
        if st.button("Generate and hunt (simulated)", type="primary", disabled=not auth.can("simulate")):
            with st.spinner("Simulating activity and hunting..."):
                sim_events, truth = simulate(sim_cloud, int(sim_days), int(sim_seed))
                ingest.spool_events(f"SIM-{sim_cloud}", sim_events)
                alerts, note, stats = run_hunt_on_events(sim_events, use_lstm=use_lstm)
                db.save_anomalies(f"SIM-{sim_cloud}", "sim", alerts, stats, note, evaluation=evaluate_detection(alerts, truth))
            flash("success", f"Simulated {sim_cloud}: {note}")

    hunts = db.load_hunt_runs()
    for c, h in hunts.items():
        st.caption(f"{c} ({h['source']}): {h['events']} events, {h['windows']} windows, scored in "
                   f"{h['seconds']}s &middot; {h['message']} &middot; {h['ran_at']} UTC")
    for c, h in hunts.items():
        ev = h.get("evaluation")
        if not ev:
            continue
        with st.container(border=True):
            st.markdown(f"**Detection check on the {esc(c)} simulation** (reference labels are known)")
            e1, e2, e3, e4 = st.columns(4)
            e1.metric("Attacks detected", f"{ev['detected']}/{ev['total']}")
            e2.metric("Recall", f"{ev['recall']:.2f}")
            e3.metric("Precision", f"{ev['precision']:.2f}")
            e4.metric("False-alarm alerts", ev["false_positive_alerts"])
            st.markdown(V.table_html(["Injected attack", "Actor", "Technique", "Detected", "Detected by"],
                                     [[r["scenario"], r["actor"], r["technique"], V.status_badge("pass" if r["detected"] else "fail"),
                                       ", ".join(r["detected_by"]) or "-"] for r in ev["scenarios"]], T), unsafe_allow_html=True)
            st.caption("Honest reading: the attacks were written by the same people who wrote the rules, so this is a regression "
                       "check that the pipeline works end to end, not a claim about accuracy on real attackers. "
                       "Measured accuracy needs independent labelled data.")

    events_all = db.load_anomalies()
    view = st.radio("Show alerts from", ["All", "Live", "Historical files", "Simulated", "Demo"], horizontal=True, key="alert_view")
    wanted = {"Live": "live", "Historical files": "files", "Simulated": "sim", "Demo": "demo"}
    events = [e for e in events_all if view == "All" or e["source"] == wanted[view]]
    reps = db.load_ip_reputation()
    if events:
        m1, m2, m3 = st.columns(3)
        m1.metric("Alerts", len(events))
        m2.metric("Critical or high", sum(1 for e in events if e["severity"] in ("critical", "high")))
        m3.metric("Distinct actors", len({e["actor"] for e in events}))
        mode = st.radio("Show alerts as", ["Threat map", "Alert list"], index=0 if len(events) > 20 else 1,
                        horizontal=True, help="The map groups alerts by technique and by actor, which reads better than a "
                                              "list once there are more than a few dozen alerts.")
        if mode == "Threat map":
            with st.container(border=True):
                st.markdown("**Threat Map: which techniques and which actors raise the most alerts**")
                sets = sorted({e["cloud"] for e in events})
                g1, g2 = st.columns([2, 1])
                pick_map = g1.selectbox("Data set", ["All shown"] + sets, key="map_set")
                n_act = g2.selectbox("Actors to list", [10, 15, 25, 50], index=1, key="map_actors")
                map_events = events if pick_map == "All shown" else [e for e in events if e["cloud"] == pick_map]
                st.markdown(threat_map.render(map_events, T, int(n_act)), unsafe_allow_html=True)
                if st.button("Export Threat Map (saves a file)", key="exp_map", disabled=not auth.can("export"),
                             help="One row per actor and technique: alert counts by severity, windows, first and last time."):
                    pairs = threat_map.group_alerts(map_events)
                    path = exports.write_csv(f"threat_map_{pick_map.replace(' ', '_')}", threat_map.PAIR_FIELDS, pairs)
                    st.success(f"Saved {len(pairs)} actor/technique rows covering {len(map_events)} alerts to {path}")
        with st.container(border=True):
            st.markdown("**ATT&CK coverage.** Coloured cells fired; dashed cells are covered but quiet.")
            st.markdown(V.mitre_grid(events, T), unsafe_allow_html=True)
            st.markdown("**Alerts over time**")
            st.markdown(V.timeline(events, T), unsafe_allow_html=True)
        ips = sorted({e["src_ip"] for e in events if e["src_ip"] and is_public_ip(e["src_ip"])})[:20]
        # For "previously unseen source IP" alerts, also look up the addresses the actor used before, so a new
        # address on the same network provider (a home line switching IPv4/IPv6, a new dynamic IP) can be recognised.
        earlier = sorted({ip for e in events for ip in (e["raw_event"].get("actor_known_ips") or [])[:5]
                          if is_public_ip(ip)} - set(ips))[:20]
        if ips and st.button(f"Check {len(ips) + len(earlier)} public IPs with AbuseIPDB"
                             + (f" ({len(earlier)} of them earlier addresses of the same actors)" if earlier else ""),
                             disabled=not creds.is_configured("abuseipdb") or not auth.can("lookup_ip")):
            msgs, known_reps = [], db.load_ip_reputation()
            for ip in ips + earlier:
                if ip in known_reps:
                    continue
                rep, msg = abuseipdb_lookup(ip)
                if rep:
                    db.save_ip_reputation(ip, rep)
                else:
                    msgs.append(f"{ip}: {msg}")
            reps_now, rerated = db.load_ip_reputation(), 0
            for e in events:
                verdict = same_provider_review(e, reps_now)
                if verdict and not e["raw_event"].get("rerated"):
                    db.rerate_anomaly(e["id"], *verdict)
                    rerated += 1
            done = "IP reputation updated." + (f" {rerated} new-IP alert(s) re-rated low: the address is on the same "
                                               f"network provider as the actor's earlier ones." if rerated else "")
            flash("warning" if msgs else "success", ("; ".join(msgs[:3]) + " " + done) if msgs else done)
        if mode == "Alert list":
            show_all = st.checkbox("Show more alerts (default: the 20 most severe; at most 200 on screen)", value=False)
            if len(events) > (200 if show_all else 20):
                st.caption(f"Showing {200 if show_all else 20} of {len(events)} alerts, most severe first. "
                           "The Research export below always contains all of them.")
            for e in events[:200] if show_all else events[:20]:
                rep = reps.get(e["src_ip"]) if e["src_ip"] else None
                rep_html = ""
                if rep:
                    col = "#e74c3c" if rep["score"] >= 50 else "#e67e22" if rep["score"] >= 10 else "#2ecc71"
                    rep_html = badge(f"AbuseIPDB {rep['score']}%", col) + f" <span style='font-size:11px'>{esc(rep['country'])} {esc(rep['isp'])}</span>"
                with st.container(border=True):
                    st.markdown(
                        f"{badge(e['severity'], SEV[e['severity']])} {src_badge(e['source'])} <strong>{esc(e['title'])}</strong> "
                        f"{pill(e['mitre_technique'])} <span style='color:{T['MUTED']};font-size:11px'>score {e['anomaly_score']} "
                        f"&middot; {esc(e['triggered_by'])}</span><br><span style='font-size:12px'>{esc(e['detail'])}"
                        f"{' &middot; ' + esc(e['src_ip']) if e['src_ip'] else ''}</span> {rep_html}", unsafe_allow_html=True)
                    with st.expander("Inspect raw event"):
                        hits_ = e["raw_event"].get("rule_hits") or []
                        calls_ = e["raw_event"].get("write_calls") or []
                        if hits_:
                            st.markdown(V.table_html(["Rule hit", "Technique", "Severity", "Count"],
                                                     [[h["rule"], h["technique"], h["severity"], h["count"]] for h in hits_], T),
                                        unsafe_allow_html=True)
                        if calls_:
                            st.markdown(V.table_html(["Write call", "Target", "Time", "Error"],
                                                     [[c["event"], c["target"] or "not recorded", c["time"], c["error"] or "-"]
                                                      for c in calls_], T), unsafe_allow_html=True)
                        st.code(json.dumps(e["raw_event"], indent=2, default=str), language="json")
    else:
        st.info("No alerts to show. Hunt a connected cloud, ingest historical files, run the simulation lab, or load quick demo alerts.")

    if hunts:
        with st.container(border=True):
            st.markdown("**Research export**")
            st.caption("Saves three files for one data set: every flagged alert as CSV (score, timestamp, raw log fields, blank "
                       "reviewer columns for manual labelling), the same alerts as JSON, and ALL ingested log events as CSV "
                       "with a flag on every event that falls inside an alerted window.")
            pick = st.selectbox("Data set", list(hunts), key="exp_hunt_pick",
                                format_func=lambda c: f"{c} ({hunts[c]['source']}, {hunts[c]['events']} events)")
            if st.button("Export alerts and all ingested events (saves files)", key="exp_hunt", type="primary", disabled=not auth.can("export")):
                mine = [e for e in events_all if e["cloud"] == pick]
                p1 = exports.write_csv(f"threat_hunting_alerts_{pick}", exports.ALERT_FIELDS, exports.alert_rows(mine, hunts))
                p2 = exports.write_json(f"threat_hunting_alerts_{pick}", {"run": hunts[pick], "alerts": mine})
                p3, n_ev = exports.write_all_events_csv(pick, events_all)
                msg = f"Saved {len(mine)} alerts to {p1} and {p2}. "
                msg += (f"Saved all {n_ev} ingested events to {p3}." if p3 else
                        "No ingested events are stored for this data set (demo alerts have no log events behind them).")
                st.success(msg)

# ======================================================================================
# MATURITY SCORECARD
# ======================================================================================
with tab_score:
    st.subheader("Maturity Scorecard")
    scans = db.load_all_scans()
    rows_all = [r for rows in scans.values() for r in rows]
    ctrl_all = control_summary(rows_all)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Overall maturity", round(100 - headline(ctrl_all)["risk"] * 10) if rows_all else "Run a scan",
              help="100 minus 10 x the risk score: the severity-weighted share of evaluated controls that pass.")
    c2.metric("Controls evaluated", headline(ctrl_all)["evaluated"] if rows_all else 0)
    c3.metric("Controls failed", headline(ctrl_all)["failed"] if rows_all else 0)
    c4.metric("Hunt alerts", len(db.load_anomalies()))
    if rows_all and st.button("Export Maturity Scorecard per cloud (saves a file)", key="exp_score", disabled=not auth.can("export")):
        p_sc = exports.write_csv("maturity_scorecard", exports.SCORECARD_FIELDS, pipeline.scorecard_rows())
        st.success(f"Saved {p_sc}")
    dom = domain_scores(ctrl_all)
    dom_scores = {k: v["score"] for k, v in dom.items()}
    if rows_all and not dom_scores:
        st.info("No control could be evaluated yet (every result is 'unknown'), so there are no domain scores to "
                "show. Scan Results lists why each check could not run.")
    elif rows_all:
        sc_l, sc_r = st.columns([1, 1])
        with sc_l, st.container(border=True):
            st.markdown("**Domain breakdown (evaluated controls only)**")
            st.markdown(V.score_bars(dom_scores, T, {k: (v["passed"], v["evaluated"]) for k, v in dom.items()}),
                        unsafe_allow_html=True)
            weakest, strongest = min(dom_scores, key=dom_scores.get), max(dom_scores, key=dom_scores.get)
            st.caption(f"Weakest domain: {weakest} ({dom_scores[weakest]}%). Strongest: {strongest} ({dom_scores[strongest]}%). "
                       f"Bars: green 70% or more, amber 40-69%, red below 40%. Each score is passed controls divided by "
                       f"evaluated controls, across all connected clouds; a control counts once however many regions "
                       f"or resources it covers. Domains with very few controls move a lot with one change.")
        with sc_r, st.container(border=True):
            st.markdown("**Maturity radar**")
            st.markdown(V.radar_svg(dom_scores, T), unsafe_allow_html=True)
    st.caption("Detection rate, false-positive rate and time-to-detect against labelled data are measured "
               "offline on labelled data sets, not displayed here, because this app has no reference labels.")
