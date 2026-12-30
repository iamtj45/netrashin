"""Phase 7: the dashboard. The whole flow on one screen.

  python dashboard.py            then open http://localhost:8501 in the browser

Pick the sector, then watch live traffic, or check a recorded or uploaded capture. Each
attack shows: how bad it is (risk), why we think so (SHAP or the rule), the plain message,
what was done (block / waiting for staff, with approve and undo), and the CERT-In draft with
its 6-hour clock.

Live replay: recorded test attacks play again in real time, like a simple Wireshark (one
line per packet in plain words, coloured), and each alert pops up at the moment the guard
raised it (replay.py; saved results in demo/replay/, made by demo/make_replay.py).

Online copy (Streamlit Community Cloud): no live capture there, because a cloud server
cannot see a hospital's network, so the replay, recorded and upload modes are shown.
"""

import use_venv  # noqa: F401  (restarts with the project's .venv Python if needed)
import contextlib
import hashlib
import html
import io
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd
import streamlit as st
from streamlit import runtime

ROOT = Path(__file__).resolve().parent
if not runtime.exists():  # started as "python dashboard.py": hand over to Streamlit
    # Only this computer can open it, unless --server.address is given: the staff buttons
    # (approve, undo, real blocking) must not be open to the whole network.
    local = [] if any(a.startswith("--server.address") for a in sys.argv[1:]) \
        else ["--server.address", "127.0.0.1"]
    os.environ["DASHBOARD_LIVE"] = "1"   # live watching only when started on this machine
    os.execv(sys.executable, [sys.executable, "-m", "streamlit", "run", __file__,
                              "--server.headless", "true", *local, *sys.argv[1:]])

# Indian time everywhere (the CERT-In 6-hour clock), also on a cloud server that runs on UTC.
os.environ.setdefault("TZ", "Asia/Kolkata")
time.tzset()

ALERTS, UPLOADS, REPORTS = ROOT / "alerts", ROOT / "uploads", ROOT / "reports"
STATE = ROOT / "state" / "blocked.json"
# Live watching and real blocking appear only when started with "python dashboard.py" on the
# guard's own machine. A hosted copy (e.g. Streamlit Cloud runs "streamlit run") never shows them.
CAN_CAPTURE = (bool(shutil.which("dumpcap")) and os.getenv("DASHBOARD_LIVE") == "1"
               and not os.getenv("DASHBOARD_UPLOAD_ONLY"))
SECTORS = {"hospital": "Hospital", "bank": "Bank", "government": "Government office"}
PLAIN = {"Brute force": "Password guessing", "DoS": "Flooding to knock a system offline",
         "DDoS": "Flooding from many machines at once", "Web attack": "Attack on a website",
         "Recon": "Scanning for weak spots", "Spoofing": "Pretending to be another device",
         "Botnet": "Botnet activity", "Infiltration": "Possible intruder inside the network"}
SAMPLES = {
    "Password guessing on the login page": "attack_lab/pcaps/login_guessing_one_connection.pcap",
    "Normal browsing and logins": "attack_lab/pcaps/normal_web.pcap",
    "SQL injection on a website": "attack_lab/pcaps/sql_injection.pcap",
    "Port scan": "attack_lab/pcaps/port_scan.pcap",
    "Flood from 200 machines (DDoS)": "attack_lab/pcaps/syn_flood_ddos.pcap",
    "Fake gateway (ARP spoofing)": "attack_lab/pcaps/arp_spoof.pcap",
    "Intruder spreading inside the network": "attack_lab/pcaps/lateral_movement.pcap",
    "Real SSH password guessing (dataset)": "dataset/raw/bruteforce_0214.pcap",
}
DEADLINE = timedelta(hours=6)

st.set_page_config(page_title="NetraShin", page_icon="🛡️", layout="wide")

# Colours. Indian palette: saffron, indigo, peacock teal, marigold, sindoor red.
LIGHT = """--ground:#F3F5FB; --panel:#FFFFFF; --panel2:#ECEFF8; --ink:#161A33; --muted:#565C7E;
  --line:#D6DAEA; --edge:#161A33; --shadow:rgba(22,26,51,.88); --dotc:rgba(43,58,140,.10);
  --saffron:#E8772E; --indigo:#2B3A8C; --teal:#0E7C86; --safe:#23845A; --watch:#B97A0F;
  --danger:#C8203A; --odd-bg:#FFF2D6; --hit-bg:#FDE6EA; --hit-ink:#8E1526;
  --done-bg:#DDF2E7; --wait-bg:#FBEBCB; --wait-ink:#7A4E05; --trial-bg:#DDEFF1; color-scheme: light;"""
DARK = """--ground:#0D1130; --panel:#171C45; --panel2:#212861; --ink:#EEF0FB; --muted:#A9AED3;
  --line:#2F3878; --edge:#5A66C9; --shadow:rgba(3,4,18,.95); --dotc:rgba(255,255,255,.07);
  --saffron:#FF9A44; --indigo:#93A0FF; --teal:#45D0D2; --safe:#52CC90; --watch:#F4B740;
  --danger:#FF4F66; --odd-bg:#3A2E10; --hit-bg:#4D1426; --hit-ink:#FFC9D1;
  --done-bg:rgba(82,204,144,.16); --wait-bg:rgba(244,183,64,.16); --wait-ink:#F4B740;
  --trial-bg:rgba(69,208,210,.14); color-scheme: dark;"""


def theme_css(choice: str) -> str:
    """Light or Dark screen colours."""
    return f"<style>:root {{ {DARK if choice == 'Dark' else LIGHT} }}</style>"


CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Poppins:wght@500;600;700&family=Noto+Sans:wght@400;500;600;700&display=swap');
/* Poppins for headings and numbers, Noto Sans for text: both easy to read on a projector. */
.stApp, .stApp p, .stApp li, .stApp label, .stApp button, .stApp input, .stApp textarea,
.stApp div[data-baseweb], .stApp td, .stApp th {
  font-family: 'Noto Sans', system-ui, sans-serif; }
[data-testid="stIconMaterial"] { font-family: 'Material Symbols Rounded' !important; }
[data-testid="stMainMenu"], [data-testid="stToolbarActions"], .stDeployButton { display:none; }
.block-container { padding-top: 1.4rem; }

/* Ground: a faint dot grid, a kolam grid and a manga halftone at once. */
.stApp { background-color: var(--ground); color: var(--ink);
         background-image: radial-gradient(var(--dotc) 1.3px, transparent 1.5px);
         background-size: 22px 22px; }
[data-testid="stHeader"] { background: transparent; }
[data-testid="stSidebarCollapseButton"] { visibility: visible !important; opacity: 1 !important; }
[data-testid="stSidebarCollapseButton"] button, [data-testid="stExpandSidebarButton"],
[data-testid="stSidebarHeader"] button, [data-testid="stHeader"] button {
  color: var(--ink) !important; background: var(--panel) !important;
  border: 2px solid var(--edge) !important; border-radius: 8px !important; }
[data-testid="stSidebarCollapseButton"] span, [data-testid="stExpandSidebarButton"] span,
[data-testid="stHeader"] button span, [data-testid="stSidebarHeader"] button span {
  color: var(--ink) !important; }
[data-testid="stProgressBarTrack"] { background: var(--panel2) !important; }
[data-testid="stProgressBarTrack"] > div { background: var(--saffron) !important; }
[data-testid="stSidebar"] > div:first-child { background: var(--panel);
         border-right: 2px solid var(--line); }

/* Streamlit widgets follow our colours in light and dark. */
[data-testid="stMarkdownContainer"] p, [data-testid="stMarkdownContainer"] li,
[data-testid="stWidgetLabel"] p, [data-testid="stCaptionContainer"],
.stRadio label p, [data-testid="stExpander"] summary p, .stApp h1, .stApp h2, .stApp h3 {
  color: var(--ink); }
[data-testid="stCaptionContainer"] { color: var(--muted) !important; }
div[data-baseweb="select"] > div, [data-testid="stTextInput"] input,
[data-testid="stFileUploaderDropzone"] {
  background: var(--panel2) !important; border-color: var(--line) !important; color: var(--ink) !important; }
div[data-baseweb="select"] div, div[data-baseweb="select"] span, div[data-baseweb="select"] svg {
  color: var(--ink) !important; fill: var(--ink); }
div[data-baseweb="popover"] ul, div[data-baseweb="popover"] li, div[data-baseweb="menu"] {
  background: var(--panel) !important; color: var(--ink) !important; }
div[data-baseweb="popover"] li:hover, div[data-baseweb="popover"] li[aria-selected="true"] {
  background: var(--panel2) !important; }
[data-testid="stFileUploaderDropzone"] span, [data-testid="stFileUploaderDropzone"] small {
  color: var(--muted) !important; }
[data-testid="stSelectbox"] [role="group"] { background: var(--panel2) !important;
  border-color: var(--line) !important; }
[data-testid="stSelectbox"] input { color: var(--ink) !important; -webkit-text-fill-color: var(--ink); }
[data-testid="stSelectbox"] [role="group"] svg { color: var(--ink); }
[data-testid="stRadioOption"]:not([data-selected="true"]) > div > div:first-child {
  background: var(--panel2) !important; border-color: var(--muted) !important; }
/* Theme switch (top right) */
button[data-variant="segmented_control"] { background: var(--panel) !important; color: var(--ink) !important;
  border-color: var(--edge) !important; }
button[data-variant="segmented_control"] p, button[data-variant="segmented_control"] span { color: inherit !important; }
button[data-variant="segmented_control"][aria-checked="true"] { background: var(--saffron) !important;
  color: #1B1206 !important; font-weight: 700; }
[data-testid="stExpander"] details { background: var(--panel); border: 2px solid var(--line);
  border-radius: 10px; }
button[data-baseweb="tab"] p { color: var(--muted); font-size: 1.02rem; }
button[data-baseweb="tab"][aria-selected="true"] p { color: var(--ink); font-weight: 600; }
[data-testid="stTooltipIcon"] button, [data-testid="stTooltipIcon"] svg {
  color: var(--muted) !important; stroke: var(--muted) !important; }

/* Buttons: comic-panel style, a hard offset shadow. */
.stApp [data-testid^="stBaseButton"] { border: 2px solid var(--edge) !important;
  border-radius: 8px !important; box-shadow: 3px 3px 0 var(--shadow);
  background: var(--panel) !important; color: var(--ink) !important; font-weight: 600; }
.stApp [data-testid^="stBaseButton"] p { color: inherit !important; font-weight: 600; }
.stApp [data-testid^="stBaseButton"]:hover { transform: translate(-1px,-1px);
  box-shadow: 4px 4px 0 var(--shadow); }
.stApp [data-testid^="stBaseButton"]:active { transform: translate(2px,2px); box-shadow: 1px 1px 0 var(--shadow); }
.stApp [data-testid="stBaseButton-primary"], .stApp [data-testid$="Active"] {
  background: var(--saffron) !important; color: #1B1206 !important; }
.stApp [data-testid^="stBaseButton"]:focus-visible { outline: 3px solid var(--indigo); outline-offset: 2px; }

/* Masthead */
.masthead { display:flex; align-items:center; gap: 1rem; margin: 0 0 .2rem; }
.masthead svg { flex: 0 0 auto; }
.brand { font-family:'Poppins', sans-serif; font-size: 1rem; font-weight:600; line-height:1.2;
         color: var(--saffron); }
.brand span { color: var(--muted); margin-left:.45rem; font-family:'Noto Sans', sans-serif;
              font-size:.95rem; font-weight:500; letter-spacing:0; }
h1.title { font-family:'Poppins', sans-serif; font-size: 2.2rem; font-weight: 600; line-height: 1.15;
           margin: 0; color: var(--ink); }
h1.title small { font-family:'Noto Sans', sans-serif; font-size: 1.15rem; font-weight:500;
                 color: var(--muted); margin-left: .7rem; }
p.status { font-size: 1.05rem; color: var(--muted); margin: .3rem 0 1.1rem; }
p.status b { color: var(--ink); }
.dot { display:inline-block; width:.7rem; height:.7rem; border-radius:50%; margin-right:.4rem;
       vertical-align: middle; }
.dot.on { background: var(--safe); box-shadow: 0 0 0 4px color-mix(in srgb, var(--safe) 25%, transparent); }
.dot.off { background: var(--muted); }

/* Incident card: a manga panel. The risk strip is the one loud thing on the page. */
.card { display:flex; background: var(--panel); border: 2px solid var(--edge); border-radius: 12px;
        overflow:hidden; margin: .2rem 6px 1rem 0; box-shadow: 6px 6px 0 var(--shadow); }
.strip { flex: 0 0 10rem; color:#fff; display:flex; flex-direction:column;
         justify-content:center; align-items:center; padding:1.2rem .5rem; position:relative; }
.critical .strip, .high .strip {
  background: repeating-conic-gradient(from 0deg at 50% 42%, rgba(255,255,255,.13) 0deg 5deg,
              transparent 5deg 15deg), radial-gradient(circle at 50% 42%, #FF6A3D 0, var(--danger) 62%); }
.medium .strip { background: repeating-conic-gradient(from 0deg at 50% 42%, rgba(255,255,255,.10) 0deg 5deg,
              transparent 5deg 15deg), var(--watch); }
.low .strip { background: var(--safe); }
.strip .score { font-family:'Poppins', sans-serif; font-size: 4rem; font-weight:700; line-height:1;
                text-shadow: 3px 3px 0 rgba(0,0,0,.28); }
.strip .of { font-size: .95rem; opacity:.92; margin-top:.45rem; }
.strip .lvl { font-family:'Poppins', sans-serif; font-size: 1.15rem; font-weight:600; line-height:1.2;
              margin-top:.4rem; }
.body { padding: 1.1rem 1.5rem 1.3rem; flex:1; min-width:0; }
.body h2 { font-family:'Poppins', sans-serif; font-size: 1.5rem; font-weight:600; line-height:1.25;
           margin: 0 0 .3rem; color: var(--ink); }
.body .when { color: var(--muted); font-size: .98rem; margin-bottom: .7rem; }
.body .msg { font-size: 1.15rem; line-height: 1.6; max-width: 70ch; margin: 0 0 1rem; color: var(--ink); }
.cols { display:grid; grid-template-columns: repeat(3, minmax(0,1fr)); gap: 1.4rem;
        border-top: 2px dashed var(--line); padding-top: .9rem; }
.cols h4 { font-family:'Poppins', sans-serif; font-size: 1rem; font-weight:600; line-height:1.3;
           color: var(--teal); margin: 0 0 .4rem; }
.cols p, .cols li { font-size: 1rem; line-height: 1.45; margin: 0; overflow-wrap:anywhere; color: var(--ink); }
.cols ul { padding-left: 1.1rem; margin: 0; }
.badge { display:inline-block; padding:.12rem .6rem; border-radius: 6px; font-size:.9rem;
         font-weight:700; margin-top:.4rem; border: 1.5px solid currentColor; }
.badge.done { background: var(--done-bg); color: var(--safe); }
.badge.wait { background: var(--wait-bg); color: var(--wait-ink); }
.badge.trial { background: var(--trial-bg); color: var(--teal); }
.cols p.note { color: var(--muted); font-size: .92rem; margin-top: .4rem; }
.clock { font-family:'Poppins', sans-serif; font-size: 1.2rem; font-weight:600; line-height:1.3;
         color: var(--danger) !important; }
.clock.past { font-family:'Noto Sans', sans-serif; color: var(--muted) !important; font-size: 1.02rem; font-weight:600; }

.calm { background: var(--panel); border: 2px solid var(--edge); border-left: 10px solid var(--safe);
        border-radius:12px; padding: 1.2rem 1.6rem; margin: .2rem 6px 1rem 0;
        box-shadow: 6px 6px 0 var(--shadow); }
.calm h2 { font-family:'Poppins', sans-serif; margin:0 0 .2rem; font-size:1.45rem; font-weight:600;
           line-height:1.25; color: var(--safe) !important; }
.calm p { margin:0; font-size:1.15rem; color: var(--ink); }

.counts { display:flex; flex-wrap:wrap; background: var(--panel); border: 2px solid var(--edge);
          border-radius:12px; margin: .2rem 6px 1.1rem 0; box-shadow: 4px 4px 0 var(--shadow); }
.counts div { flex:1 1 9rem; padding: .6rem 1.1rem .7rem; border-right: 2px dashed var(--line); }
.counts div:last-child { border-right: none; }
.counts b { display:block; font-family:'Poppins', sans-serif; font-size: 1.75rem; font-weight:600;
            line-height:1.2; color: var(--ink); }
.counts span { color: var(--muted); font-size: .95rem; }

/* Live replay: the traffic list, like a simple Wireshark. */
.replay-head { display:flex; justify-content:space-between; align-items:baseline; gap:1rem;
               flex-wrap:wrap; margin: .1rem 0 .3rem; }
.replay-head .now { font-family:'Poppins', sans-serif; font-size: 1.45rem; font-weight:600;
                    line-height:1.25; color: var(--ink); }
.replay-head span { color: var(--saffron); font-size: 1rem; font-weight:600; }
.honest { color: var(--muted) !important; font-size: .95rem; margin: .1rem 0 .7rem; }
.traffic { width: calc(100% - 6px); border-collapse: separate; border-spacing: 0; background: var(--panel);
           border: 2px solid var(--edge); border-radius: 12px; overflow:hidden; font-size: 1.02rem;
           margin-bottom: .9rem; font-variant-numeric: tabular-nums; table-layout: fixed;
           box-shadow: 6px 6px 0 var(--shadow); }
.traffic th { text-align:left; font-family:'Poppins', sans-serif; font-size:.92rem; font-weight:600;
              color: var(--muted); padding:.5rem .8rem; border-bottom:2px solid var(--line);
              background: var(--panel2); }
.traffic td { padding:.4rem .8rem; border-bottom:1px solid var(--line); white-space:nowrap;
              overflow:hidden; text-overflow:ellipsis; color: var(--ink); }
.traffic tr:last-child td { border-bottom:none; }
.traffic td.t { color: var(--muted); }
.traffic td.what { white-space: normal; }
.traffic tr.quiet td { color: var(--muted); }
.traffic tr.odd td { background: var(--odd-bg); }
.traffic tr.attack td { background: var(--hit-bg); color: var(--hit-ink); font-weight: 500; }
.traffic tr.attack td.t { color: var(--hit-ink); }
.tone { display:inline-block; width:.65rem; height:.65rem; border-radius:50%; margin-right:.5rem;
        border: 1.5px solid var(--edge); }
.tone.normal, .tone.quiet { background: var(--safe); }
.tone.odd { background: var(--watch); }
.tone.attack { background: var(--danger); }
.tone.dropped { background: var(--muted); }
.traffic tr.dropped td { color: var(--muted); text-decoration: line-through; background: var(--panel2); }
.calm.block { border-left-color: var(--indigo); padding: .9rem 1.4rem; }
.calm.block h2 { color: var(--indigo) !important; font-size: 1.2rem; }
.calm.block code { font-size: .92rem; background: var(--panel2); color: var(--ink);
  padding: .1rem .4rem; border-radius: 4px; overflow-wrap: anywhere; }
.legend { color: var(--muted) !important; font-size: .95rem; margin: -.3rem 0 .9rem; }
.legend span { margin-right: 1.2rem; }
[data-testid="stProgress"] > div > div { border-radius: 6px; }
@media (max-width: 800px) { .card { flex-direction: column; } .strip { flex-basis:auto; }
  .cols { grid-template-columns: 1fr; } h1.title { font-size: 1.8rem; } }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; transform: none !important; } }
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)
e = html.escape


# ----- running the detector -----

@st.cache_resource
def live_runner() -> dict:
    """One live detector for the whole dashboard, kept across page refreshes."""
    return {"proc": None, "sector": None, "interface": None, "csv": None, "since": None,
            "enforce": False, "log": None}


def stop_live() -> None:
    runner = live_runner()
    if runner["proc"] and runner["proc"].poll() is None:
        runner["proc"].terminate()
        try:
            runner["proc"].wait(timeout=10)
        except subprocess.TimeoutExpired:
            runner["proc"].kill()
    runner["proc"] = None


def start_live(sector: str, interface: str, enforce: bool) -> None:
    stop_live()
    runner = live_runner()
    ALERTS.mkdir(exist_ok=True)
    csv_path = ALERTS / f"dashboard_live_{sector}.csv"
    csv_path.unlink(missing_ok=True)
    log = open(ALERTS / "dashboard_live.log", "w")
    cmd = [sys.executable, "-u", str(ROOT / "detector.py"), "--sector", sector,
           "--out", str(csv_path), *(["--enforce"] if enforce else []), "live", "-i", interface]
    runner.update(proc=subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=ROOT),
                  sector=sector, interface=interface, csv=csv_path, since=datetime.now(),
                  enforce=enforce, log=log)


def check_capture(pcap: Path, sector: str) -> Path:
    """Run the whole pipeline on a capture file once per (file, sector)."""
    digest = hashlib.sha1(f"{pcap.resolve()}:{pcap.stat().st_mtime}".encode()).hexdigest()[:10]
    out = ALERTS / f"dashboard_{pcap.stem}_{sector}_{digest}.csv"
    if not out.exists():
        with st.spinner(f"Checking {pcap.name} as a {SECTORS[sector].lower()}..."):
            done = subprocess.run([sys.executable, str(ROOT / "detector.py"), "--sector", sector,
                                   "--out", str(out), "file", str(pcap)], cwd=ROOT,
                                  capture_output=True, text=True, timeout=1800)
        if done.returncode != 0:
            out.unlink(missing_ok=True)
            st.error("The capture could not be checked: "
                     + (done.stdout + done.stderr).strip().splitlines()[-1][:300])
            st.stop()
    return out


# ----- reading results -----

def load(csv_path: Path | None) -> pd.DataFrame:
    if not csv_path or not csv_path.exists() or csv_path.stat().st_size == 0:
        return pd.DataFrame()
    try:
        return pd.read_csv(csv_path, on_bad_lines="skip", dtype=str).fillna("")
    except (pd.errors.EmptyDataError, OSError):
        return pd.DataFrame()


def ip_only(endpoint: str) -> str:
    parts = endpoint.rsplit(":", 1)
    return parts[0] if len(parts) == 2 and parts[1].isdigit() and parts[0].count(".") == 3 \
        else endpoint


def incidents(df: pd.DataFrame) -> list[dict]:
    """Alerts of one attack from one source are one incident (the same CERT-In draft)."""
    if df.empty or "attack_type" not in df:
        return []
    attacks = df[df.attack_type != "Normal"].copy()
    if attacks.empty:
        return []
    attacks["source"] = attacks.client.map(ip_only)
    attacks["key"] = attacks.report.where(attacks.report != "",
                                          attacks.attack_type + "|" + attacks.source)
    attacks["risk_n"] = pd.to_numeric(attacks.risk, errors="coerce").fillna(0)
    found = []
    for key, g in attacks.groupby("key", sort=False):
        last = lambda col: next((v for v in reversed(g[col].tolist()) if v), "")
        top = g.loc[g.risk_n.idxmax()]
        found.append({
            "attack": g.attack_type.iloc[0], "source": g.source.iloc[0], "first": g.time.min(),
            "last": g.time.max(), "count": len(g), "targets": g.server.nunique(),
            "target": g.server.iloc[0], "risk": int(top.risk_n), "level": top.risk_level or "low",
            "message": last("explanation"), "by": last("explained_by"),
            "action": last("action"), "status": last("action_status"),
            "report": last("report"), "reasons": g.reasons.iloc[0],
            "found_by": g.found_by.iloc[0], "confidence": g.confidence.iloc[0],
            "lock": top.lock})
    return sorted(found, key=lambda i: i["last"], reverse=True)


def blocklist(sector: str) -> list[dict]:
    try:
        entries = json.loads(STATE.read_text())
    except (OSError, ValueError):
        return []
    now = time.time()
    for x in entries:
        if x["status"] in ("active", "dry run") and x.get("expires") and x["expires"] < now:
            x["status"] = "expired"
    return [x for x in entries if x["sector"] == sector]


def staff_change(entry_id: int, what: str, enforce: bool) -> None:
    import responder
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            responder.change(entry_id, what, enforce)
        st.toast(f"Action #{entry_id}: {'approved' if what == 'approve' else 'undone'}")
    except SystemExit as stop:
        st.error(str(stop))


# ----- drawing -----

def clock(first: str) -> str:
    try:
        noticed = datetime.strptime(first, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return ""
    deadline = noticed + DEADLINE
    left = deadline - datetime.now()
    if left.total_seconds() <= 0:
        return (f'<p class="clock past">Deadline was {deadline:%d %b, %H:%M} '
                f'(recorded traffic).</p>')
    hours, rest = divmod(int(left.total_seconds()), 3600)
    return (f'<p class="clock">Send before {deadline:%H:%M}</p>'
            f'<p>{hours} h {rest // 60} min left</p>')


def status_badge(status: str) -> str:
    if status == "waiting for staff":
        return '<span class="badge wait">Waiting for staff to approve</span>'
    if status == "active":
        return '<span class="badge done">Done: firewall rule active</span>'
    if status == "dry run":
        return '<span class="badge trial">Trial run: nothing changed</span>'
    if status.startswith("already"):
        return f'<span class="badge done">{e(status.capitalize())}</span>'
    if status == "undone by staff":
        return '<span class="badge trial">Undone by staff</span>'
    if status == "expired":
        return '<span class="badge trial">Ended (time is up)</span>'
    if status == "watching":
        return '<span class="badge trial">Watching, no change</span>'
    return f'<span class="badge trial">{e(status)}</span>' if status else ""


def lock_words(lock: str) -> str:
    """'none: web (HTTP) sends everything readable' -> 'no lock: web (HTTP) sends ...'"""
    if lock.startswith("none:"):
        return "no lock:" + lock[5:]
    return lock or "not checked"


def entry_for(i: dict, sector: str) -> dict | None:
    """This incident's latest entry in the blocked list: the true, current action status."""
    return next((x for x in reversed(blocklist(sector))
                 if x["attack_type"] == i["attack"]
                 and x["target"] in (i["source"], ip_only(i["target"]), "")), None)


def incident_card(i: dict, replayed: bool = False) -> None:
    entry = None if replayed else entry_for(i, SECTOR)
    status = entry["status"] if entry and i["status"] != "watching" else i["status"]
    note = entry["notes"][0] if entry and entry.get("notes") else ""
    reasons = i["reasons"].split("; ") if i["found_by"] == "model" else [i["reasons"]]
    how = (f"Found by our trained model ({float(i['confidence'] or 0):.0%} sure); the three "
           f"traffic signs that decided it:" if i["found_by"] == "model"
           else "Found by a detection rule:")
    targets = e(i["target"]) + (f" and {i['targets'] - 1} more" if i["targets"] > 1 else "")
    report = (f"<p>Draft ready for staff to check and send to CERT-In.</p>{clock(i['first'])}"
              if i["report"] and not i["report"].startswith("(") else "<p>No draft.</p>")
    message = i["message"] or "Writing the plain message..."
    st.markdown(f"""
<div class="card {e(i['level'])}">
  <div class="strip"><div class="score">{i['risk']}</div><div class="of">risk out of 100</div>
       <div class="lvl">{e(i['level'].capitalize())}</div></div>
  <div class="body">
    <h2>{e(PLAIN.get(i['attack'], i['attack']))} from {e(i['source'])}</h2>
    <div class="when">Against {targets}. {i['count']} alert{'s' if i['count'] != 1 else ''},
         last at {e(i['last'][11:])}. Encryption: {e(lock_words(i['lock']))}.</div>
    <p class="msg">{e(message)}</p>
    <div class="cols">
      <div><h4>Why we think so</h4><p>{e(how)}</p>
           <ul>{''.join(f'<li>{e(r)}</li>' for r in reasons[:3])}</ul></div>
      <div><h4>What we did</h4><p>{e(i['action'] or 'No action')}</p>{status_badge(status)}
           {f'<p class="note">{e(note[0].upper() + note[1:])}</p>' if note else ''}</div>
      <div><h4>CERT-In report</h4>{report}</div>
    </div>
  </div>
</div>""", unsafe_allow_html=True)


def staff_buttons(i: dict, sector: str, enforce: bool, place: str) -> None:
    entry = entry_for(i, sector)
    if entry and entry["status"] not in ("waiting for staff", "active", "dry run"):
        entry = None
    cols = st.columns([1, 1, 4])
    if entry and entry["status"] == "waiting for staff":
        if cols[0].button(f"Approve action #{entry['id']}", type="primary", key=f"ap{place}{entry['id']}"):
            staff_change(entry["id"], "approve", enforce)
            st.rerun()
    if entry and entry["status"] in ("active", "dry run", "waiting for staff"):
        if cols[1].button(f"Undo action #{entry['id']}", key=f"un{place}{entry['id']}"):
            staff_change(entry["id"], "undo", enforce)
            st.rerun()
    path = ROOT / i["report"] if i["report"] else None
    if path and path.is_file():
        with st.expander("Read the CERT-In draft"):
            text = path.read_text()
            st.download_button("Download the draft", text, file_name=path.name,
                               key=f"dl{place}{path.name}")
            st.markdown(text)


def counts(df: pd.DataFrame, found: list[dict], sector: str) -> None:
    status = df.lock.str.extract(r"^(\w+)")[0] if not df.empty else pd.Series(dtype=str)
    safe, old = int((status == "safe").sum()), int(status.isin(["old", "downgraded", "none"]).sum())
    waiting = sum(1 for x in blocklist(sector) if x["status"] == "waiting for staff")
    top = max((i["risk"] for i in found), default=0)
    cells = [(f"{len(df):,}", "connections checked"), (len(found), "attacks found"),
             (top, "highest risk"), (f"{safe:,} / {old:,}", "safe / old or no lock"),
             (waiting, "actions waiting for staff")]
    st.markdown('<div class="counts">' + "".join(f"<div><b>{v}</b><span>{k}</span></div>"
                                                   for v, k in cells) + "</div>",
                unsafe_allow_html=True)


def details(df: pd.DataFrame, found: list[dict], sector: str, enforce: bool) -> None:
    tabs = st.tabs(["All attacks", "Locks to fix", "Blocked list", "Every connection"])
    with tabs[0]:
        if not found:
            st.write("No attacks found.")
        for n, i in enumerate(found[1:], 1):
            incident_card(i)
            staff_buttons(i, sector, enforce, f"all{n}")
        if len(found) == 1:
            st.write("Only one attack so far: it is shown above.")
    with tabs[1]:
        if df.empty:
            st.write("Nothing checked yet.")
        else:
            st.write("Connections without a quantum-safe lock, most used first. These servers "
                     "should be upgraded; data sent with old locks can be recorded now and "
                     "unlocked later by quantum computers.")
            weak = df[df.lock.str.match(r"^(old|downgraded|none)")]
            table = (weak.assign(server=weak.server.map(ip_only)).groupby(["server", "lock"])
                     .size().reset_index(name="connections")
                     .sort_values("connections", ascending=False))
            st.dataframe(table, hide_index=True, width="stretch")
    with tabs[2]:
        entries = blocklist(sector)
        if not entries:
            st.write(f"Nothing blocked or waiting for the {SECTORS[sector].lower()}.")
        for x in reversed(entries[-30:]):
            c = st.columns([5, 1, 1])
            c[0].markdown(f"**#{x['id']}** {e(x['attack_type'])}: {e(x['action'])} "
                          f"{e(x['target'])} &nbsp; {status_badge(x['status'])}  \n"
                          f"<small>{e(x['why'])}</small>", unsafe_allow_html=True)
            if x["status"] == "waiting for staff" and c[1].button("Approve", key=f"bl_ap{x['id']}"):
                staff_change(x["id"], "approve", enforce)
                st.rerun()
            if x["status"] in ("active", "dry run", "waiting for staff") and \
                    c[2].button("Undo", key=f"bl_un{x['id']}"):
                staff_change(x["id"], "undo", enforce)
                st.rerun()
    with tabs[3]:
        if not df.empty:
            view = df.assign(risk=pd.to_numeric(df.risk, errors="coerce")).sort_values(
                "risk", ascending=False)
            st.dataframe(view[["time", "client", "server", "attack_type", "risk", "lock",
                               "reasons"]].head(1000), hide_index=True, width="stretch")


def screen(csv_path: Path | None, sector: str, enforce: bool, empty_note: str) -> None:
    df = load(csv_path)
    found = incidents(df)
    if found:
        incident_card(found[0])
        staff_buttons(found[0], sector, enforce, "top")
    elif df.empty:
        st.markdown(f'<div class="calm"><h2>Waiting for traffic</h2><p>{e(empty_note)}</p></div>',
                    unsafe_allow_html=True)
    else:
        status = df.lock.str.extract(r"^(\w+)")[0]
        st.markdown(
            f'<div class="calm"><h2>No attacks found</h2><p>{len(df):,} connection'
            f'{"s" if len(df) != 1 else ""} checked. '
            f'{int((status == "safe").sum()):,} use a quantum-safe lock, '
            f'{int(status.isin(["old", "downgraded"]).sum()):,} an old lock and '
            f'{int((status == "none").sum()):,} no lock at all.</p></div>',
            unsafe_allow_html=True)
    counts(df, found, sector)
    details(df, found, sector, enforce)


# ----- live replay: a recorded attack plays again, like a simple Wireshark -----

REPLAY_PAUSE = 3.0   # seconds between attacks in the full show
REPLAY_ROWS = 12     # traffic lines on screen


@st.cache_data(show_spinner=False)
def replay_line(name: str) -> dict:
    import replay
    return replay.timeline(replay.PCAPS / f"{name}.pcap")


def replay_results(name: str, sector: str) -> list[dict]:
    """The real pipeline's results for this recording: saved ones, or computed now."""
    import replay
    saved = replay.SAVED / sector / f"{name}.csv"
    found = incidents(load(saved if saved.exists() else
                           check_capture(replay.PCAPS / f"{name}.pcap", sector)))
    for i, t in zip(found, replay.reveal_times(found, replay_line(name))):
        i["reveal"] = t
    return sorted(found, key=lambda i: i["reveal"])


def replay_schedule(names: list[str]) -> list[tuple[str, float, float]]:
    """(name, start, length) in seconds of wall time for each attack of the show."""
    out, at = [], 0.0
    for name in names:
        line = replay_line(name)
        length = line["duration"] / line["speed"] + 0.5
        out.append((name, at, length))
        at += length + REPLAY_PAUSE
    return out


def attack_row(ev: dict, found: list[dict]) -> bool:
    """Is this line part of an attack the guard has already raised?"""
    for i in found:
        source, target = i["source"], ip_only(i["target"])
        if ev["src"] == source or ev["mac"] == source.lower():
            return True
        if " machines" in source and ev["dst"] == target:  # DDoS: many senders, one target
            return True
    return False


def traffic_table(events: list[dict], found: list[dict], block_at: float | None = None) -> str:
    from replay import host
    rows = []
    for ev in events:
        tone = "attack" if attack_row(ev, found) else ev["tone"]
        what = ev["what"]
        if tone == "attack" and block_at is not None and ev["t"] > block_at:
            tone, what = "dropped", "dropped by the block: " + what
        rows.append(f'<tr class="{tone}"><td class="t">{ev["t"]:8.3f} s</td>'
                    f'<td>{e(host(ev["src"]))}</td><td>{e(host(ev["dst"]))}</td>'
                    f'<td class="what"><span class="tone {tone}"></span>{e(what)}</td></tr>')
    if not rows:
        rows.append('<tr class="quiet"><td class="t"></td><td colspan="3">Waiting for the first '
                    'packet...</td></tr>')
    return ('<table class="traffic"><colgroup><col style="width:7rem"><col style="width:23%">'
            '<col style="width:20%"><col></colgroup><tr><th>Time</th><th>From</th><th>To</th>'
            '<th>What is happening</th></tr>' + "".join(rows) + "</table>")


def replay_view(names: list[str], started: float | None, sector: str) -> None:
    import replay
    schedule = replay_schedule(names)
    elapsed = time.time() - started if started else 0.0
    current = next((s for s in schedule if elapsed < s[1] + s[2] + REPLAY_PAUSE), None)
    finished = started is not None and current is None
    name, begin, length = current or schedule[-1]
    line = replay_line(name)
    # Where we are in the recording, in recording seconds.
    if started is None:
        now = 0.0
    elif finished:
        now = line["duration"] + 1
    else:
        now = max(0.0, min(elapsed - begin, length)) * line["speed"]
    position = names.index(name) + 1
    total = f"{position} of {len(names)}: " if len(names) > 1 else ""
    state = ("Finished" if finished else "Playing" if started else "Ready")
    st.markdown(f'<div class="replay-head"><div class="now">{state} {e(total)}{e(replay.ATTACKS[name])}</div></div>',
                unsafe_allow_html=True)
    st.progress(min(1.0, now / line["duration"]) if line["duration"] else 1.0)
    st.markdown('<p class="honest">Replay of a recorded test attack (private test addresses). '
                "The guard's rules check every packet again as it plays; each alert appears at "
                "the moment the guard raised it.</p>", unsafe_allow_html=True)

    found = [i for i in replay_results(name, sector) if i["reveal"] <= now]
    seen = [ev for ev in line["events"] if ev["t"] <= now]
    st.markdown(traffic_table(seen[-REPLAY_ROWS:], found), unsafe_allow_html=True)
    st.markdown('<p class="legend"><span><span class="tone normal"></span>normal</span>'
                '<span><span class="tone odd"></span>unusual</span>'
                '<span><span class="tone attack"></span>part of an attack the guard caught</span>'
                '</p>', unsafe_allow_html=True)

    last_second = sum(1 for ev in seen if ev["t"] > now - 1)
    knocks = sum(1 for ev in seen if ev["what"].startswith("knocks on"))
    unusual = sum(1 for ev in seen if ev["tone"] == "odd")
    cells = [(f"{len(seen):,}", "packets seen"), (f"{last_second:,}", "in the last second"),
             (f"{knocks:,}", "connection attempts"), (f"{unusual:,}", "unusual packets"),
             (len(found), "attacks found")]
    st.markdown('<div class="counts">' + "".join(f"<div><b>{v}</b><span>{k}</span></div>"
                                                   for v, k in cells) + "</div>",
                unsafe_allow_html=True)

    if not found and started is None:
        st.markdown('<div class="calm"><h2>Ready to play</h2><p>Press Start in the side panel. '
                    'The traffic will flow here, and alerts pop up when the guard catches an '
                    'attack.</p></div>', unsafe_allow_html=True)
    elif not found:
        words = ("Nothing unusual: no alert, no action." if finished or now > line["duration"]
                 else "Watching the traffic. No attack found yet.")
        st.markdown(f'<div class="calm"><h2>No attack found</h2><p>{e(words)}</p></div>',
                    unsafe_allow_html=True)
    for n, i in enumerate(reversed(found)):
        incident_card(i, replayed=True)
        path = ROOT / i["report"] if i["report"] else None
        if path and path.is_file():
            with st.expander("Read the CERT-In draft"):
                st.markdown(path.read_text())
    if finished:
        st.markdown('<div class="calm"><h2>Show finished</h2><p>Press Start in the side panel '
                    'to watch again.</p></div>', unsafe_allow_html=True)


# ----- attack me now: fresh attack traffic, made at the moment of the press -----

@st.cache_data(show_spinner=False)
def fresh_line(pcap: str) -> dict:
    import replay
    return replay.timeline(Path(pcap))


def attack_now_view(run: dict | None, sector: str) -> None:
    import live_attack
    import replay
    if not run:
        st.markdown('<div class="calm"><h2>Ready to attack</h2><p>Pick an attack in the side '
                    'panel and press Attack me now. New attack traffic is made at that moment, '
                    'and the guard checks it live.</p></div>', unsafe_allow_html=True)
        return
    path = Path(run["pcap"])
    line = fresh_line(str(path))
    rows = load(check_capture(path, sector))
    found_all = incidents(rows)
    for i in found_all:   # a long attack raises the alarm again: show the first action taken
        mine = rows[(rows.attack_type == i["attack"]) & (rows.action != "")]
        if not mine.empty:
            first_row = mine.sort_values("time").iloc[0]
            i["action"], i["status"] = first_row.action, first_row.action_status
    for i, t in zip(found_all, replay.reveal_times(found_all, line)):
        i["reveal"] = t
    first = {}                                   # one card per attack (a flood raises many alerts)
    for i in sorted(found_all, key=lambda i: i["reveal"]):
        first.setdefault(i["attack"], i)
    found_all = list(first.values())
    length = line["duration"] / line["speed"] + 0.5
    elapsed = time.time() - run["started"]
    finished = elapsed >= length
    now = line["duration"] + 1 if finished else elapsed * line["speed"]
    found = [i for i in found_all if i["reveal"] <= now]
    blocking = [i for i in found if i["status"] not in ("watching", "waiting for staff")]
    block_at = min((i["reveal"] for i in blocking), default=None)

    label = live_attack.KINDS[run["kind"]][0]
    st.markdown(f'<div class="replay-head"><div class="now">{"Attack over" if finished else "Under attack"}: '
                f'{e(label)}</div></div>', unsafe_allow_html=True)
    st.progress(min(1.0, now / line["duration"]) if line["duration"] else 1.0)
    st.markdown(f'<p class="honest">Fresh attack traffic made at {run["made"]} from a new attacker '
                f'address ({e(run["attacker"])}). The real guard checks every packet as it '
                'arrives. Online, blocking is simulated: the firewall command is shown, not run.</p>',
                unsafe_allow_html=True)
    seen = [ev for ev in line["events"] if ev["t"] <= now]
    st.markdown(traffic_table(seen[-REPLAY_ROWS:], found, block_at), unsafe_allow_html=True)
    st.markdown('<p class="legend"><span><span class="tone normal"></span>normal</span>'
                '<span><span class="tone odd"></span>unusual</span>'
                '<span><span class="tone attack"></span>attack caught</span>'
                '<span><span class="tone dropped"></span>dropped by the block (simulated)</span>'
                '</p>', unsafe_allow_html=True)
    dropped = sum(1 for ev in seen if block_at is not None and ev["t"] > block_at
                  and attack_row(ev, found))
    cells = [(f"{len(seen):,}", "packets seen"),
             (f"{sum(1 for ev in seen if ev['t'] > now - 1):,}", "in the last second"),
             (len(found), "attacks found"), (f"{dropped:,}", "attacker packets dropped")]
    st.markdown('<div class="counts">' + "".join(f"<div><b>{v}</b><span>{k}</span></div>"
                                                   for v, k in cells) + "</div>",
                unsafe_allow_html=True)
    if not found:
        st.markdown('<div class="calm"><h2>Watching</h2><p>Packets are arriving. No attack '
                    'found yet.</p></div>', unsafe_allow_html=True)
    for i in reversed(found):
        entry = entry_for(i, sector)
        command = entry.get("command") if entry else ""
        if i in blocking:
            words = (f"The guard would now run this firewall command: <code>{e(command)}</code>. "
                     if command else "") + f"Since the block, {dropped:,} attacker packets were dropped."
            head = "Blocked (simulated online)"
        elif i["status"] == "waiting for staff":
            words = ("This sector waits for a person: the action is proposed, and runs only when "
                     "staff approve it." + (f" Command ready: <code>{e(command)}</code>" if command else ""))
            head = "Waiting for staff"
        else:
            words, head = "Watched only: no automatic action for this one.", "Watching"
        st.markdown(f'<div class="calm block"><h2>{head}</h2><p>{words}</p></div>',
                    unsafe_allow_html=True)
        incident_card(i, replayed=True)
    if finished:
        st.markdown('<div class="calm"><h2>Attack over</h2><p>Press Attack me now again: every '
                    'press makes new traffic from a new address.</p></div>', unsafe_allow_html=True)


# ----- the page -----

# Links can open a ready view, e.g. ?sector=bank&mode=sample&sample=2 (for the PPT link).
ask = st.query_params
with st.sidebar:
    st.markdown("### NetraShin")
    sector = st.selectbox("Sector", list(SECTORS), format_func=SECTORS.get,
                          index=list(SECTORS).index(ask.get("sector", "hospital"))
                          if ask.get("sector") in SECTORS else 0,
                          help="Each sector has its own safe actions and messages.")
    modes = (["Live replay", "Attack me now"] + (["Live traffic"] if CAN_CAPTURE else [])
             + ["Recorded sample", "Upload a capture"])
    wanted = {"replay": "Live replay", "attack": "Attack me now", "live": "Live traffic", "sample": "Recorded sample",
              "upload": "Upload a capture"}
    mode = st.radio("Traffic to check", modes,
                    index=modes.index(wanted[ask["mode"]])
                    if wanted.get(ask.get("mode", "")) in modes else 0,
                    help="Live replay: recorded attacks play again in real time.")
    enforce = False
    if mode == "Live replay":
        import replay
        show = st.radio("What to play", ["Play full show", "Pick one attack"],
                        index=1 if ask.get("attack") in replay.ATTACKS else 0,
                        help=f"The full show plays {len(replay.SHOW)} attacks and normal "
                             f"traffic, one after another (about "
                             f"{round(sum(s[2] + REPLAY_PAUSE for s in replay_schedule(replay.SHOW)) / 60)} minutes).")
        if show == "Pick one attack":
            pick = st.selectbox("Attack", list(replay.ATTACKS), format_func=replay.ATTACKS.get,
                                index=list(replay.ATTACKS).index(ask["attack"])
                                if ask.get("attack") in replay.ATTACKS else 1)
            names = [pick]
        else:
            names = replay.SHOW
        playing = st.session_state.get("replay")
        if ask.get("autoplay") == "1" and "replay" not in st.session_state:
            playing = st.session_state["replay"] = {"names": names, "started": time.time()}
        if playing and playing["names"] != names:
            playing = st.session_state["replay"] = None   # choice changed: stop
        if st.button("Start" if not playing else "Start again", type="primary"):
            st.session_state["replay"] = {"names": names, "started": time.time()}
            st.rerun()
        if playing and st.button("Stop"):
            st.session_state["replay"] = None
            st.rerun()
    elif mode == "Attack me now":
        import live_attack
        kind = st.selectbox("Attack", list(live_attack.KINDS),
                            format_func=lambda k: live_attack.KINDS[k][0])
        if st.button("Attack me now", type="primary"):
            with st.spinner("Making fresh attack traffic..."):
                pcap, attacker = live_attack.make(kind)
            st.session_state["attack_now"] = {"pcap": str(pcap), "kind": kind, "attacker": attacker,
                                              "made": datetime.now().strftime("%H:%M:%S"),
                                              "sector": sector, "started": None}
    elif mode == "Live traffic":
        try:
            from watcher import default_interface
            default_if = default_interface()
        except Exception:
            default_if = "lo"
        interface = st.text_input("Network interface", default_if)
        enforce = st.toggle("Really block attackers", help="Changes the firewall. Needs admin "
                            "rights: start the dashboard with sudo. Off: trial run, nothing "
                            "is changed.")
        runner = live_runner()
        running = bool(runner["proc"] and runner["proc"].poll() is None)
        if running and (runner["sector"] != sector or runner["enforce"] != enforce):
            start_live(sector, runner["interface"], enforce)   # sector switched: restart
            st.toast(f"Now using the rules of: {SECTORS[sector]}")
        if not running and st.button("Start watching", type="primary"):
            start_live(sector, interface, enforce)
            st.rerun()
        if running and st.button("Stop watching"):
            stop_live()
            st.rerun()
    elif mode == "Recorded sample":
        available = {k: ROOT / v for k, v in SAMPLES.items() if (ROOT / v).exists()}
        number = int(ask["sample"]) if str(ask.get("sample", "")).isdigit() else 0
        sample = st.selectbox("Capture", list(available),
                              index=number if number < len(available) else 0)
    else:
        upload = st.file_uploader("A capture file (.pcap or .pcapng)", type=["pcap", "pcapng"])

SECTOR = sector
EMBLEM = """<svg width="58" height="64" viewBox="0 0 58 64" aria-hidden="true">
  <path d="M29 3 L53 11 V30 C53 46 42 56 29 61 C16 56 5 46 5 30 V11 Z" fill="var(--indigo)"
        stroke="var(--edge)" stroke-width="3" stroke-linejoin="round"/>
  <g transform="translate(29 31)" fill="none" stroke="var(--saffron)" stroke-width="2.6">
    <path d="M0 -15 L4 -4 L15 0 L4 4 L0 15 L-4 4 L-15 0 L-4 -4 Z"/>
    <path d="M-10.6 -10.6 L0 -5 L10.6 -10.6 L5 0 L10.6 10.6 L0 5 L-10.6 10.6 L-5 0 Z" opacity=".75"/>
  </g>
  <circle cx="29" cy="31" r="3.2" fill="var(--saffron)"/>
</svg>"""
head, theme_box = st.columns([5, 1.45], vertical_alignment="center")
with theme_box:
    theme = st.segmented_control("Theme", ["Light", "Dark"], key="theme",
                                 default="Dark" if ask.get("theme", "").lower() == "dark" else "Light",
                                 label_visibility="collapsed", help="Screen colours")
st.markdown(theme_css(theme or "Light"), unsafe_allow_html=True)
with head:
    st.markdown(f'<div class="masthead">{EMBLEM}<div><div class="brand">NetraShin<span>See the attack. Understand it. Act safely.</span>'
                f'</div><h1 class="title">{e(SECTORS[sector])}</h1></div></div>', unsafe_allow_html=True)

if mode == "Live replay":
    playing = st.session_state.get("replay")
    started = playing["started"] if playing else None
    total = sum(s[2] + REPLAY_PAUSE for s in replay_schedule(names))
    still = bool(started) and time.time() - started < total + 2

    @st.fragment(run_every=0.5 if still else None)
    def replay_screen():
        replay_view(names, started, sector)
        if still and time.time() - started >= total + 2:
            st.rerun()   # show over: one full refresh stops the 0.5 s updates
    replay_screen()
elif mode == "Attack me now":
    run = st.session_state.get("attack_now")
    if run and run["sector"] != sector:
        run = st.session_state["attack_now"] = None   # sector changed: start fresh
    if run and run["started"] is None:
        check_capture(Path(run["pcap"]), sector)       # the guard checks it (a few seconds)
        run["started"] = time.time()
    if run:
        line = fresh_line(run["pcap"])
        running = time.time() - run["started"] < line["duration"] / line["speed"] + 1.5
    else:
        running = False

    @st.fragment(run_every=0.5 if running else None)
    def attack_screen():
        attack_now_view(run, sector)
        if running and time.time() - run["started"] >= line["duration"] / line["speed"] + 1.5:
            st.rerun()
    attack_screen()
elif mode == "Live traffic":
    runner = live_runner()
    running = bool(runner["proc"] and runner["proc"].poll() is None)
    if running:
        st.markdown(f'<p class="status"><span class="dot on"></span>Watching '
                    f'<b>{e(runner["interface"])}</b> since {runner["since"]:%H:%M:%S}. '
                    f'{"Attackers are really blocked." if runner["enforce"] else "Trial run: actions are shown, the firewall is not changed."}'
                    f'</p>', unsafe_allow_html=True)
    else:
        note = ""
        if runner["proc"] is not None and runner["proc"].poll() not in (None, 0):
            note = " The watcher stopped with an error; see alerts/dashboard_live.log."
        st.markdown(f'<p class="status"><span class="dot off"></span>Not watching.{e(note)}</p>',
                    unsafe_allow_html=True)

    @st.fragment(run_every=2 if running else None)
    def live_view():
        screen(runner["csv"] if runner["sector"] == sector else None, sector, enforce,
               "Press Start watching in the side panel.")
    live_view()
elif mode == "Recorded sample":
    if not available:
        st.warning("No sample captures found. Run: python attack_lab/make_test_traffic.py")
    else:
        st.markdown(f'<p class="status">Recorded capture: <b>{e(sample)}</b></p>',
                    unsafe_allow_html=True)
        screen(check_capture(available[sample], sector), sector, False, "")
else:
    if upload is None:
        st.markdown('<div class="calm"><h2>Upload a capture</h2><p>Choose a .pcap file in the '
                    'side panel, for example one saved with python watcher.py capture.</p></div>',
                    unsafe_allow_html=True)
    else:
        UPLOADS.mkdir(exist_ok=True)
        name = "".join(ch for ch in upload.name if ch.isalnum() or ch in "._-")[:80] or "upload.pcap"
        path = UPLOADS / name
        data = upload.getvalue()
        if not path.exists() or path.read_bytes() != data:
            path.write_bytes(data)
        st.markdown(f'<p class="status">Uploaded capture: <b>{e(upload.name)}</b></p>',
                    unsafe_allow_html=True)
        screen(check_capture(path, sector), sector, False, "")
