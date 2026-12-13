"""QuantumShare: local post-quantum secure file-sharing academic demo."""
from datetime import datetime, time, timezone
import html as html_lib
import json
import hashlib
import csv
import io
import logging
import secrets
from pathlib import Path
import shlex

import plotly.express as px
import streamlit as st

from config import (APP_NAME, DB_PATH, DATA_DIR, DEMO_LOGIN_ENABLED, DEMO_PASSWORD,
                    DEMO_USERNAME, MAX_UPLOAD_BYTES, OBJECTS_DIR)
from database.db import connect, init_db
from crypto_core.pqc import KEM_ALGORITHM, SIGNATURE_ALGORITHM
from security.audit import audit
from security.attack_simulation import ATTACKS, run_attack
from services.auth_service import (active_key, authenticate_user, ensure_demo_account, now_iso,
                                   ensure_x25519_keypair, register_user, rotate_keys,
                                   active_x25519_key, verify_public_key_certificate,
                                   verify_x25519_key_certificate, private_key,
                                   private_x25519_key)
from services.algorithm_comparison import run_algorithm_comparison
from services.pdf_crypto import EncryptedPdfError, decrypt_pdf, encrypt_pdf
from services.pdf_hybrid_crypto import (HYBRID_PDF_MAGIC, decrypt_pdf_hybrid,
                                        encrypt_pdf_hybrid, inspect_hybrid_pdf_artifact)
from services.pdf_manual_keys import (MANUAL_KEY_MAX_BYTES, create_manual_key_bundle,
                                      inspect_manual_key_bundle, unlock_manual_key_bundle)
from services.pdf_key_vault import (PdfRecoveryKeyError, load_recovery_secret,
                                     store_recovery_secret, list_recovery_keys,
                                     delete_recovery_key)
from services.pdf_crypto_benchmark import (run_pdf_crypto_benchmark,
                                           run_uploaded_pdf_comparison,
                                           run_uploaded_file_key_comparison)
from services.benchmarking import run_primitive_benchmark
from security.probabilistic_audit import (RESEARCH_SAMPLE_COUNTS, audit_object,
                                          run_sampling_experiments)
from security.trust_authority import (verify_certificate, verify_root,
                                      verify_revocation_list)
from security.trusted_identity import revocation_list_path, trust_root_path
from storage.backends import configured_storage
from services.research_evaluation import persist_experiment, run_hybrid_comparison
from services.resilience_evaluation import run_snapshot_resilience_experiment
from services.workload_evaluation import TARGET_FILE_SIZES, run_streaming_workload
from services.file_service import (FileIntegrityError, delete_file, download_version_verified,
                                   download_verified, grant_share, list_active_shares, list_file_versions,
                                   list_files, list_received_shares, migrate_file_crypto_suite,
                                   migrate_recipient_envelope, create_snapshot_consistency_proof,
                                   verify_snapshot_consistency_report,
                                   restore_version, revoke_share,
                                   storage_summary, upload_file)

st.set_page_config(page_title=f"{APP_NAME} · PQC Cloud", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")
DATA_DIR.mkdir(parents=True, exist_ok=True)
OBJECTS_DIR.mkdir(parents=True, exist_ok=True)
STORAGE_BACKEND = configured_storage(OBJECTS_DIR)


def initialize_database():
    # Run idempotent schema setup on every Streamlit rerun. Keeping this behind
    # cache_resource can skip newly added tables when only the schema module
    # changes during a long-lived development session.
    init_db(DB_PATH)
    bootstrap_conn = connect(DB_PATH)
    try:
        ensure_demo_account(bootstrap_conn)
    finally:
        bootstrap_conn.close()


initialize_database()
if "db_conn" not in st.session_state:
    st.session_state.db_conn = connect(DB_PATH)
conn = st.session_state.db_conn
THEME_OPTIONS = ["Dark", "Light", "System default"]
theme_row = conn.execute("SELECT setting_value FROM settings WHERE setting_key='appearance_theme'").fetchone()
stored_theme = theme_row[0] if theme_row and theme_row[0] in THEME_OPTIONS else "Dark"
if st.session_state.get("theme_mode") not in THEME_OPTIONS:
    st.session_state.theme_mode = stored_theme
theme_mode = st.session_state.theme_mode
CHART_TEMPLATE = "plotly_white" if theme_mode == "Light" else "plotly_dark"
px.defaults.template = CHART_TEMPLATE
px.defaults.color_discrete_sequence = ["#a78bfa", "#72dbe8", "#82e4c1", "#f3bd75", "#f08cb5", "#8ebaff"]
PAGE_ICONS = {
    "Overview": "⌂", "Architecture": "◇", "Secure upload": "↑", "My storage": "▤",
    "Signature verification": "✓", "Merkle integrity": "⌘", "Key management": "⚿",
    "Secure sharing": "⇄", "Attack lab": "⌬", "Performance": "◷",
    "Shared with me": "⇩",
    "Algorithm comparison": "≋", "PDF encrypt / decrypt": "▧", "Audit log": "≣",
    "Settings": "⚙", "Trust authority": "♙", "Probabilistic auditing": "⌁",
}
PAGE_DESCRIPTIONS = {
    "Overview": "Your encrypted workspace, integrity posture, and recent activity at a glance.",
    "Architecture": "Explore how identity, cryptography, and local storage work together.",
    "Secure upload": "Encrypt, sign, and store a new version inside your protected workspace.",
    "My storage": "Browse files, verify integrity, and recover earlier versions.",
    "Signature verification": "Inspect signed file metadata and authenticated content checks.",
    "Merkle integrity": "Review signed collection roots and per-file inclusion proofs.",
    "Key management": "View active post-quantum keys, certificates, and rotation history.",
    "Secure sharing": "Grant recipient-specific access with expiry and revocation controls.",
    "Shared with me": "Review incoming grants and prepare verified downloads.",
    "Attack lab": "Explore controlled tampering scenarios and the checks that detect them.",
    "Performance": "Compare hybrid encryption on uploaded files and measure local cryptographic operations.",
    "Algorithm comparison": "Compare parameter sets, key sizes, and operation timings.",
    "PDF encrypt / decrypt": "Encrypt PDFs with account or manual hybrid keys and compare real-file timings.",
    "Audit log": "Review recorded account actions and security events.",
    "Settings": "Tune local workspace limits and inspect cryptographic policy.",
    "Trust authority": "Inspect offline trust roots and verify authority-issued certificates.",
    "Probabilistic auditing": "Audit encrypted storage with random block samples and compare theory with experiments.",
}
PRIMARY_NAV_PAGES = (
    "Overview", "Secure upload", "My storage", "Secure sharing", "Shared with me",
)
SECONDARY_NAV_GROUPS = (
    ("Security & integrity", ("Signature verification", "Merkle integrity", "Key management")),
    ("Research tools", ("Performance", "PDF encrypt / decrypt", "Algorithm comparison",
                         "Probabilistic auditing", "Attack lab")),
    ("Reference & admin", ("Architecture", "Trust authority", "Audit log", "Settings")),
)
PAGE_ORDER = [*PRIMARY_NAV_PAGES,
              *(page_name for _, group_pages in SECONDARY_NAV_GROUPS for page_name in group_pages)]
st.markdown("""
<style>
:root { color-scheme:dark; --ink:#edf5ff; --muted:#9fb2ca; --line:rgba(154,184,224,.17); --panel:rgba(14,25,45,.72); --cyan:#64d8ca; --blue:#79aaff; --mint:#67e0ba; }
html,body { background:#070b14; font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }
.stApp { color:var(--ink); background-color:#070b14; background-image:radial-gradient(ellipse at 10% -6%,rgba(27,155,177,.23),transparent 35%),radial-gradient(ellipse at 88% 6%,rgba(62,111,201,.18),transparent 32%),radial-gradient(ellipse at 52% 115%,rgba(20,113,119,.11),transparent 35%),linear-gradient(rgba(148,179,218,.025) 1px,transparent 1px),linear-gradient(90deg,rgba(148,179,218,.025) 1px,transparent 1px),linear-gradient(155deg,#070b14 0%,#0a1120 48%,#080c16 100%); background-size:auto,auto,auto,52px 52px,52px 52px,auto; background-attachment:fixed; }
[data-testid="stAppViewContainer"], [data-testid="stAppViewContainer"] > .main { background:transparent; }
[data-testid="stAppViewContainer"] > .main .block-container { max-width:1500px; padding-top:1.7rem; padding-bottom:3rem; }
[data-testid="stHeader"] { background:rgba(7,11,20,.58); backdrop-filter:blur(18px); }
section[data-testid="stSidebar"] { background:linear-gradient(180deg,rgba(10,19,34,.94) 0%,rgba(8,13,25,.97) 100%); border-right:1px solid var(--line); backdrop-filter:blur(22px); box-shadow:12px 0 45px rgba(0,0,0,.16); }
[data-testid="stSidebar"] > div:first-child { border-right:1px solid rgba(120,230,229,.08); }
[data-testid="stSidebar"] .block-container { padding-top:1.35rem; }
[data-testid="stSidebar"] hr { border-color:var(--line); opacity:.8; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { color:#b9cbe0; }
.brand-lockup { display:flex; align-items:center; gap:12px; margin:0 0 14px; padding:6px 2px 15px; border-bottom:1px solid var(--line); }
.brand-icon { display:grid; place-items:center; width:42px; height:42px; flex:0 0 42px; border-radius:14px; color:#e8ffff; font-size:1.3rem; font-weight:800; background:linear-gradient(145deg,#25b8b1,#3988c9 72%,#4f80db); box-shadow:0 7px 24px rgba(41,167,184,.25),inset 0 1px 0 rgba(255,255,255,.24); }
.brand-name { color:#f2f8ff; font-size:1.08rem; font-weight:750; letter-spacing:-.035em; }
.brand-subtitle { margin-top:3px; color:#7f9ab4; font-size:.61rem; font-weight:750; letter-spacing:.16em; }
.user-chip { padding:9px 11px; border:1px solid var(--line); border-radius:11px; background:rgba(120,167,203,.07); color:#b9cbe0; font-size:.82rem; }
.user-chip strong { color:#edf7ff; }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] { gap:4px; }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"] { min-height:41px; padding:8px 10px; margin:0; border:1px solid transparent; border-radius:10px; transition:transform .18s ease,background .18s ease,border-color .18s ease,box-shadow .18s ease,color .18s ease; }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"]:hover { transform:translateX(4px); background:rgba(100,216,202,.07); border-color:rgba(100,216,202,.14); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"]:active { transform:translateX(2px) scale(.99); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"]:has(input:focus-visible) { outline:2px solid var(--violet); outline-offset:2px; }
.crypto-status { padding:12px 13px; border:1px solid var(--line); border-radius:14px; background:linear-gradient(145deg,rgba(16,34,52,.76),rgba(15,20,38,.74)); box-shadow:inset 0 1px 0 rgba(255,255,255,.035); }
.crypto-row { display:flex; align-items:center; gap:8px; margin:5px 0; color:#b4c7db; font-size:.77rem; }
.crypto-led,.live-dot { display:inline-block; width:7px; height:7px; border-radius:50%; background:#53d49c; box-shadow:0 0 11px rgba(83,212,156,.65); }
h1,h2,h3 { color:#f4f7ff; letter-spacing:-.04em; text-shadow:0 1px 18px rgba(95,161,213,.08); }
h1 { font-weight:740 !important; }
h2,h3 { font-weight:660 !important; }
[data-testid="stCaptionContainer"], .muted { color:var(--muted) !important; }
[data-testid="stMetric"] { position:relative; overflow:hidden; background:linear-gradient(145deg,rgba(19,42,63,.82),rgba(13,22,40,.88)); border:1px solid var(--line); padding:17px 18px 13px; border-radius:17px; box-shadow:0 12px 32px rgba(0,0,0,.18),inset 0 1px 0 rgba(255,255,255,.045); backdrop-filter:blur(14px); }
[data-testid="stMetric"]:before { content:""; position:absolute; left:15px; right:15px; top:0; height:2px; border-radius:0 0 4px 4px; background:linear-gradient(90deg,var(--cyan),var(--blue),transparent); opacity:.75; }
[data-testid="stMetricLabel"] { color:#9cb4ce; }
[data-testid="stMetricValue"] { color:#f1f8ff; font-weight:700; }
.hero { position:relative; overflow:hidden; padding:27px 30px; border:1px solid rgba(100,216,202,.25); border-radius:23px; background:radial-gradient(ellipse at 83% 5%,rgba(74,129,210,.21),transparent 35%),linear-gradient(116deg,rgba(13,53,61,.97),rgba(13,28,49,.96) 57%,rgba(18,35,59,.96)); margin-bottom:20px; box-shadow:0 20px 65px rgba(0,0,0,.25),inset 0 1px 0 rgba(255,255,255,.06); }
.hero:after { content:""; position:absolute; right:-70px; top:-120px; width:310px; height:310px; border:1px solid rgba(113,224,238,.12); border-radius:50%; box-shadow:0 0 0 32px rgba(113,224,238,.025),0 0 0 66px rgba(113,224,238,.018); }
.hero h1 { position:relative; z-index:1; margin:.35rem 0 .45rem; font-size:2.25rem; }
.hero .muted { position:relative; z-index:1; }
.auth-feature-grid { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:9px; margin-top:20px; }
.auth-feature { padding:13px 12px; border:1px solid var(--line); border-radius:14px; background:linear-gradient(145deg,rgba(19,39,57,.66),rgba(13,20,36,.67)); box-shadow:inset 0 1px 0 rgba(255,255,255,.035); }
.auth-feature-icon { margin-bottom:9px; color:#64d8ca; font-size:1.13rem; }
.auth-feature-title { margin-bottom:4px; color:#e7f3ff; font-size:.78rem; font-weight:700; }
.auth-feature-copy { color:#91a9c1; font-size:.69rem; line-height:1.45; }
.eyebrow { color:var(--cyan); text-transform:uppercase; letter-spacing:.17em; font-size:.70rem; font-weight:760; }
.muted { color:var(--muted); }
div.stButton, div[data-testid="stDownloadButton"], [data-testid="stFormSubmitButton"] { display:flex; min-width:0; }
div.stButton > button, div[data-testid="stDownloadButton"] button, [data-testid="stFormSubmitButton"] button { display:flex; flex:0 1 auto; align-items:center; justify-content:center; gap:.55rem; min-width:0; min-height:43px; padding:.62rem 1rem; border-radius:12px; border:1px solid rgba(149,185,221,.20); font-weight:650; line-height:1.25; white-space:normal; transition:transform .16s ease,border-color .16s ease,box-shadow .16s ease,filter .16s ease,background .16s ease; }
div[data-testid="column"] div.stButton, div[data-testid="column"] div[data-testid="stDownloadButton"], div[data-testid="column"] [data-testid="stFormSubmitButton"] { flex:1 1 10rem; width:100%; }
div[data-testid="column"] div.stButton > button, div[data-testid="column"] div[data-testid="stDownloadButton"] button, div[data-testid="column"] [data-testid="stFormSubmitButton"] button { flex:1 1 auto; width:100%; }
div.stButton > button:hover, div[data-testid="stDownloadButton"] button:hover, [data-testid="stFormSubmitButton"] button:hover { transform:translateY(-2px); border-color:rgba(100,216,202,.50); box-shadow:0 8px 24px rgba(0,0,0,.22); filter:brightness(1.08); }
div.stButton > button:active, div[data-testid="stDownloadButton"] button:active, [data-testid="stFormSubmitButton"] button:active { transform:translateY(0) scale(.985); }
div.stButton > button:focus-visible, div[data-testid="stDownloadButton"] button:focus-visible, [data-testid="stFormSubmitButton"] button:focus-visible { outline:2px solid #64d8ca; outline-offset:3px; }
div.stButton > button:disabled, [data-testid="stFormSubmitButton"] button:disabled { opacity:.48; box-shadow:none; transform:none; }
div.stButton > button:not([kind="primary"]),div[data-testid="stDownloadButton"] button:not([kind="primary"]),[data-testid="stFormSubmitButton"] button:not([kind="primary"]) { background:linear-gradient(135deg,rgba(27,43,65,.92),rgba(19,24,44,.94)); }
div.stButton > button[kind="primary"],div[data-testid="stDownloadButton"] button[kind="primary"],[data-testid="stFormSubmitButton"] button[kind="primary"] { background:linear-gradient(105deg,#168f9e 0%,#168fba 55%,#426fca 100%); border:1px solid rgba(100,216,202,.36); box-shadow:0 8px 24px rgba(20,132,157,.22),inset 0 1px 0 rgba(255,255,255,.16); }
[data-testid="stTextInput"] input,[data-testid="stNumberInput"] input,[data-testid="stDateInput"] input,textarea { background:rgba(7,14,26,.72); border-color:rgba(154,184,224,.23); border-radius:11px; box-shadow:inset 0 1px 3px rgba(0,0,0,.18); }
[data-testid="stTextInput"] input:focus,[data-testid="stNumberInput"] input:focus,textarea:focus { border-color:rgba(120,230,229,.74); box-shadow:0 0 0 1px rgba(120,230,229,.25),0 0 18px rgba(49,170,182,.12); }
[data-baseweb="select"] > div { background:rgba(8,16,30,.77); border-color:rgba(154,184,224,.22); border-radius:11px; }
[data-testid="stFileUploader"] section { background:linear-gradient(145deg,rgba(11,25,40,.77),rgba(15,18,36,.74)); border:1px dashed rgba(120,205,220,.42); border-radius:16px; box-shadow:inset 0 1px 0 rgba(255,255,255,.04); }
[data-testid="stTabs"] [role="tablist"] { gap:.4rem; border-bottom:1px solid var(--line); }
[data-testid="stTabs"] button[role="tab"] { border-radius:10px 10px 0 0; color:#9bb0c8; transition:background .18s ease,color .18s ease; }
[data-testid="stTabs"] button[role="tab"]:hover { color:#e2f5ff; background:rgba(120,230,229,.06); }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { color:#b7fff0; border-bottom-color:#64d8ca; background:linear-gradient(180deg,rgba(52,171,177,.12),transparent); }
[data-testid="stExpander"] { border:1px solid var(--line); border-radius:14px; background:linear-gradient(145deg,rgba(13,26,44,.74),rgba(13,18,34,.72)); box-shadow:inset 0 1px 0 rgba(255,255,255,.03); }
[data-testid="stAlert"] { border-radius:14px; border:1px solid rgba(152,185,220,.16); background:rgba(16,31,49,.76); }
[data-testid="stAlert"] p { color:#d8e7f4; }
[data-testid="stProgress"] [role="progressbar"] { background:rgba(122,151,183,.15); border-radius:99px; }
[data-testid="stProgress"] [role="progressbar"] > div { background:linear-gradient(90deg,#21b6a5,#4a8cdb); border-radius:99px; box-shadow:0 0 15px rgba(74,202,197,.25); }
[data-testid="stVerticalBlockBorderWrapper"] { border-color:var(--line) !important; border-radius:16px; background:linear-gradient(145deg,rgba(16,31,50,.58),rgba(12,17,32,.58)); box-shadow:0 10px 30px rgba(0,0,0,.11),inset 0 1px 0 rgba(255,255,255,.035); backdrop-filter:blur(12px); }
div[data-testid="stDataFrame"] { border:1px solid var(--line); border-radius:14px; overflow:hidden; box-shadow:0 8px 26px rgba(0,0,0,.13); }
.stPlotlyChart { border:1px solid var(--line); border-radius:16px; overflow:hidden; background:linear-gradient(145deg,rgba(13,26,44,.70),rgba(15,18,36,.68)); box-shadow:0 10px 32px rgba(0,0,0,.16); }
.section-kicker { margin:19px 0 7px; color:#7f9ab4; font-size:.68rem; font-weight:760; letter-spacing:.14em; text-transform:uppercase; }
.arch-node { min-height:194px; padding:17px 16px 15px; border:1px solid rgba(120,230,229,.22); border-radius:17px; background:linear-gradient(145deg,rgba(21,47,64,.88),rgba(15,22,42,.91)); box-shadow:0 12px 30px rgba(0,0,0,.17),inset 0 1px 0 rgba(255,255,255,.045); }
.arch-node .arch-kicker { color:#7ed9e6; font-size:.67rem; font-weight:760; letter-spacing:.14em; text-transform:uppercase; }
.arch-node .arch-title { color:#f1f7ff; font-size:1.08rem; font-weight:700; margin:.48rem 0 .35rem; }
.arch-node .arch-copy { color:#a9bed4; font-size:.85rem; line-height:1.55; }
.arch-arrow { color:#6ed9e9; font-size:1.6rem; text-align:center; padding-top:68px; }
.arch-chip { display:inline-block; margin:4px 5px 0 0; padding:5px 9px; border-radius:99px; color:#c5d8e9; font-size:.75rem; background:rgba(117,174,204,.10); border:1px solid rgba(117,174,204,.13); }
.crypto-progress-card { position:relative; isolation:isolate; overflow:hidden; display:grid; grid-template-columns:64px minmax(0,1fr); align-items:center; gap:15px; margin:.25rem 0 .5rem; padding:15px 16px; border:1px solid rgba(175,157,240,.22); border-radius:17px; background:linear-gradient(135deg,rgba(31,27,52,.92),rgba(17,28,47,.94)); box-shadow:0 10px 28px rgba(0,0,0,.16),inset 0 1px 0 rgba(255,255,255,.05); }
.crypto-progress-card:before { content:""; position:absolute; z-index:-1; inset:0; background:radial-gradient(ellipse at 5% 50%,rgba(139,101,231,.15),transparent 43%),radial-gradient(ellipse at 98% 0%,rgba(64,192,189,.08),transparent 40%); }
.crypto-progress-orbit { position:relative; isolation:isolate; display:grid; place-items:center; width:64px; height:64px; border:1px solid rgba(179,158,255,.34); border-radius:50%; background:radial-gradient(circle,rgba(133,100,222,.17),rgba(19,28,45,.80) 68%); box-shadow:0 0 24px rgba(127,91,222,.14),inset 0 1px 0 rgba(255,255,255,.08); }
.crypto-progress-orbit:before,.crypto-progress-orbit:after { content:""; position:absolute; border-radius:50%; pointer-events:none; }
.crypto-progress-orbit:before { inset:3px; border:1px dashed rgba(179,158,255,.58); animation:crypto-orbit 6s linear infinite; }
.crypto-progress-orbit:after { inset:11px; border:1px solid rgba(116,218,216,.27); box-shadow:0 0 13px rgba(116,218,216,.10); }
.crypto-progress-symbol { position:relative; z-index:1; color:#e9ddff; font-size:1.55rem; line-height:1; animation:crypto-pulse 1.65s ease-in-out infinite; }
.crypto-progress-node { position:absolute; z-index:2; top:3px; right:8px; color:#8ce9d1; font-size:.68rem; animation:crypto-node 2.2s ease-in-out infinite; }
.crypto-progress-copy { min-width:0; }
.crypto-progress-kicker { display:flex; align-items:center; gap:7px; color:#a99cce; font-size:.62rem; font-weight:780; letter-spacing:.14em; text-transform:uppercase; }
.crypto-progress-live { width:7px; height:7px; border-radius:50%; background:#74e2bf; box-shadow:0 0 12px rgba(116,226,191,.72); animation:crypto-pulse 1.4s ease-in-out infinite; }
.crypto-progress-title { margin-top:5px; color:#f1edff; font-size:.96rem; font-weight:730; line-height:1.35; }
.crypto-progress-stage { margin-top:3px; color:#b8c2d7; font-size:.78rem; line-height:1.45; }
.crypto-progress-track { position:relative; overflow:hidden; height:4px; margin-top:10px; border-radius:99px; background:rgba(163,170,207,.15); }
.crypto-progress-track span { position:absolute; top:0; bottom:0; left:0; width:34%; border-radius:99px; background:linear-gradient(90deg,#a78bfa,#79b8f4,#6ee0cb); box-shadow:0 0 13px rgba(143,111,230,.44); animation:crypto-scan 1.7s ease-in-out infinite; }
.crypto-progress-pipeline { display:flex; flex-wrap:wrap; align-items:center; gap:5px; margin-top:9px; }
.crypto-progress-chip { padding:3px 7px; border:1px solid rgba(173,157,224,.17); border-radius:99px; color:#c3c0d8; background:rgba(128,114,174,.09); font-size:.61rem; font-weight:650; letter-spacing:.025em; }
.crypto-progress-separator { color:#7f91b2; font-size:.66rem; }
.crypto-progress-card[data-state="complete"] .crypto-progress-orbit:before { border-style:solid; border-color:rgba(116,226,191,.55); animation:none; }
.crypto-progress-card[data-state="complete"] .crypto-progress-symbol,.crypto-progress-card[data-state="complete"] .crypto-progress-node,.crypto-progress-card[data-state="complete"] .crypto-progress-live { animation:none; }
.crypto-progress-card[data-state="complete"] .crypto-progress-symbol,.crypto-progress-card[data-state="complete"] .crypto-progress-kicker { color:#8ee5c5; }
.crypto-progress-card[data-state="complete"] .crypto-progress-track span { width:100%; background:linear-gradient(90deg,#66d9b2,#89e9ce); animation:none; }
.crypto-progress-card[data-state="error"] .crypto-progress-symbol { color:#ffb2bf; animation:none; }
@keyframes crypto-orbit { to { transform:rotate(360deg); } }
@keyframes crypto-pulse { 0%,100% { transform:scale(.94); opacity:.82; } 50% { transform:scale(1.06); opacity:1; } }
@keyframes crypto-node { 0%,100% { transform:translateY(0); opacity:.55; } 50% { transform:translateY(-3px); opacity:1; } }
@keyframes crypto-scan { 0% { transform:translateX(-110%); } 100% { transform:translateX(310%); } }
@media (max-width:560px) { .crypto-progress-card { grid-template-columns:52px minmax(0,1fr); gap:11px; padding:12px; } .crypto-progress-orbit { width:52px; height:52px; } .crypto-progress-chip { font-size:.56rem; } }
@media (max-width:850px) { [data-testid="stAppViewContainer"] > .main .block-container { padding-left:1rem; padding-right:1rem; } .hero { padding:22px; } }
:root { --ink:#f2f6ff; --muted:#9aaec6; --line:rgba(157,181,224,.15); --panel:rgba(15,24,43,.78); --cyan:#62e2d2; --blue:#8ba9ff; --mint:#73e3b4; --violet:#a68cff; }
html,body { background:#080d18; color:#f2f6ff; }
.stApp { background-color:#080d18; background-image:radial-gradient(ellipse at 7% -8%,rgba(22,174,172,.22),transparent 34%),radial-gradient(ellipse at 94% 3%,rgba(92,101,214,.20),transparent 33%),radial-gradient(ellipse at 55% 110%,rgba(42,114,153,.12),transparent 38%),linear-gradient(rgba(158,183,222,.022) 1px,transparent 1px),linear-gradient(90deg,rgba(158,183,222,.022) 1px,transparent 1px),linear-gradient(145deg,#080d18 0%,#0c1322 52%,#090e19 100%); background-size:auto,auto,auto,56px 56px,56px 56px,auto; }
[data-testid="stAppViewContainer"] > .main .block-container { max-width:1440px; padding-top:1.2rem; padding-bottom:4rem; }
section[data-testid="stSidebar"] { background:linear-gradient(180deg,rgba(11,19,34,.97),rgba(8,13,24,.985)); border-right:1px solid rgba(142,169,211,.13); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"] p { font-size:.88rem; font-weight:560; }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"][data-selected="true"] { background:linear-gradient(105deg,rgba(37,183,178,.17),rgba(93,111,202,.15)); border-color:rgba(104,218,218,.23); box-shadow:inset 3px 0 0 #63ded1,0 8px 22px rgba(0,0,0,.14); }
.page-hero { position:relative; isolation:isolate; overflow:hidden; display:flex; align-items:center; justify-content:space-between; gap:24px; min-height:154px; margin:0 0 25px; padding:27px 30px; border:1px solid rgba(131,186,225,.20); border-radius:23px; background:radial-gradient(ellipse at 88% 8%,rgba(99,105,222,.20),transparent 35%),radial-gradient(ellipse at 4% 115%,rgba(23,191,174,.18),transparent 39%),linear-gradient(112deg,rgba(14,43,55,.98),rgba(17,29,52,.98) 54%,rgba(23,27,52,.98)); box-shadow:0 18px 52px rgba(0,0,0,.22),inset 0 1px 0 rgba(255,255,255,.065); }
.page-hero:before { content:""; position:absolute; z-index:-1; width:310px; height:310px; right:7%; top:-190px; border:1px solid rgba(143,202,233,.16); border-radius:50%; box-shadow:0 0 0 28px rgba(143,202,233,.026),0 0 0 58px rgba(143,202,233,.018),0 0 0 92px rgba(143,202,233,.012); }
.page-hero-copy { position:relative; z-index:1; max-width:850px; }
.page-eyebrow { display:flex; align-items:center; gap:9px; color:#a6c6df; font-size:.68rem; font-weight:760; letter-spacing:.16em; text-transform:uppercase; }
.page-title { margin:10px 0 5px; color:#f5f8ff; font-size:clamp(1.65rem,3.1vw,2.28rem); font-weight:760; letter-spacing:-.05em; line-height:1.12; }
.page-title-accent { color:#79eadb; }
.page-description { color:#b4c5d9; font-size:.94rem; line-height:1.55; }
.page-hero-side { position:relative; z-index:1; display:flex; flex-direction:column; align-items:center; gap:13px; margin-right:2.2%; }
.page-live { display:flex; align-items:center; gap:8px; padding:6px 10px; border:1px solid rgba(113,218,193,.17); border-radius:99px; color:#a8d8cd; background:rgba(22,107,94,.13); font-size:.60rem; font-weight:760; letter-spacing:.11em; white-space:nowrap; }
.page-hero-art { position:relative; z-index:1; display:grid; place-items:center; flex:0 0 84px; width:84px; height:84px; margin-right:0; border:1px solid rgba(149,206,231,.40); border-radius:25px; color:#dcffff; font-size:2.1rem; background:linear-gradient(145deg,rgba(72,203,193,.16),rgba(121,129,234,.17)); box-shadow:0 0 44px rgba(59,198,200,.13),inset 0 0 23px rgba(128,164,239,.10),inset 0 1px 0 rgba(255,255,255,.18); transform:rotate(-5deg); }
.page-hero-art:after { content:""; position:absolute; inset:-8px; border:1px solid rgba(151,192,232,.13); border-radius:29px; }
.page-hero:hover .page-hero-art { transform:rotate(0) translateY(-2px); transition:transform .24s ease; }
.live-dot { animation:status-glow 2.8s ease-in-out infinite; }
@keyframes status-glow { 0%,100% { box-shadow:0 0 8px rgba(83,212,156,.48); } 50% { box-shadow:0 0 15px rgba(83,212,156,.78); } }
.section-kicker { margin-top:24px; color:#8ba5bf; }
h2,h3 { letter-spacing:-.035em; }
[data-testid="stMarkdownContainer"] p { line-height:1.65; }
[data-testid="stWidgetLabel"] p,[data-testid="stWidgetLabel"] label { color:#d7e3f2; font-weight:620; }
[data-testid="stCaptionContainer"] p { line-height:1.55; }
div[data-testid="stVerticalBlockBorderWrapper"] { border-color:rgba(148,174,215,.16) !important; border-radius:19px; background:linear-gradient(145deg,rgba(18,31,52,.72),rgba(13,20,37,.75)); box-shadow:0 14px 36px rgba(0,0,0,.14),inset 0 1px 0 rgba(255,255,255,.04); }
[data-testid="stForm"] { padding:clamp(16px,2.2vw,26px); border:1px solid rgba(143,172,215,.15); border-radius:20px; background:linear-gradient(145deg,rgba(15,27,47,.70),rgba(11,18,34,.74)); box-shadow:0 12px 34px rgba(0,0,0,.12),inset 0 1px 0 rgba(255,255,255,.035); }
[data-testid="stMetric"] { min-height:119px; border-color:rgba(145,175,216,.16); border-radius:18px; background:linear-gradient(145deg,rgba(22,41,64,.86),rgba(13,21,39,.91)); }
[data-testid="stMetricDelta"] { font-size:.72rem; }
div.stButton > button, div[data-testid="stDownloadButton"] button, [data-testid="stFormSubmitButton"] button { min-height:46px; border-radius:13px; letter-spacing:.005em; }
div.stButton > button[kind="primary"],div[data-testid="stDownloadButton"] button[kind="primary"],[data-testid="stFormSubmitButton"] button[kind="primary"] { background:linear-gradient(105deg,#12a99e 0%,#168db8 52%,#536dd1 100%); border-color:rgba(112,221,213,.40); box-shadow:0 9px 26px rgba(24,148,168,.22),inset 0 1px 0 rgba(255,255,255,.20); }
div.stButton > button:not([kind="primary"]),div[data-testid="stDownloadButton"] button:not([kind="primary"]),[data-testid="stFormSubmitButton"] button:not([kind="primary"]) { background:linear-gradient(135deg,rgba(31,49,75,.93),rgba(22,29,51,.96)); }
div.stButton > button:hover,div[data-testid="stDownloadButton"] button:hover,[data-testid="stFormSubmitButton"] button:hover { border-color:rgba(121,229,219,.58); box-shadow:0 10px 27px rgba(0,0,0,.24),0 0 18px rgba(47,173,182,.10); }
[data-baseweb="input"] > div,[data-baseweb="textarea"] > div,[data-testid="stTextInput"] input,[data-testid="stNumberInput"] input,[data-testid="stDateInput"] input,textarea { min-height:44px; border-radius:12px; }
[data-baseweb="select"] > div { min-height:44px; }
[data-testid="stSlider"] [role="slider"] { border-color:#7ee6db; background:#7ee6db; box-shadow:0 0 0 4px rgba(90,219,209,.13); }
[data-testid="stCheckbox"] label,[data-testid="stRadio"] label { color:#cbd8e8; }
[data-testid="stFileUploader"] section { padding:1.15rem; border-radius:18px; background:linear-gradient(145deg,rgba(15,36,52,.83),rgba(19,24,44,.80)); }
[data-testid="stTabs"] [role="tablist"] { gap:.55rem; margin-bottom:.6rem; }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { color:#d1fff8; border-color:rgba(105,220,211,.42); border-radius:11px 11px 0 0; }
[data-testid="stExpander"] { border-color:rgba(144,172,214,.16); border-radius:16px; background:linear-gradient(145deg,rgba(15,27,46,.80),rgba(13,19,35,.78)); }
[data-testid="stAlert"] { border-radius:15px; box-shadow:0 8px 22px rgba(0,0,0,.10); }
[data-testid="stAlert"] [data-testid="stMarkdownContainer"] p { line-height:1.55; }
div[data-testid="stDataFrame"] { border-color:rgba(148,175,218,.17); border-radius:16px; background:rgba(12,19,34,.60); }
.stPlotlyChart { border-color:rgba(148,175,218,.16); border-radius:18px; }
pre,code { border-color:rgba(148,175,218,.16) !important; border-radius:12px !important; }
a { color:#82dcd9; text-decoration-color:rgba(130,220,217,.38); text-underline-offset:3px; }
a:hover { color:#bcfff3; }
hr { border-color:rgba(150,178,220,.14) !important; }
@media (max-width:850px) { [data-testid="stAppViewContainer"] > .main .block-container { padding-top:.9rem; } .page-hero { min-height:132px; padding:22px; border-radius:19px; } .page-hero-art { flex-basis:66px; width:66px; height:66px; border-radius:20px; font-size:1.7rem; } .page-title { font-size:1.65rem; } .page-live { font-size:.55rem; } }
@media (max-width:560px) { .page-hero { align-items:flex-start; min-height:unset; padding:20px 18px; } .page-hero-side { display:none; } .page-description { font-size:.86rem; } .auth-feature-grid { grid-template-columns:1fr; } [data-testid="stMetric"] { min-height:104px; padding:14px; } }
@media (prefers-reduced-motion:reduce) { *,*::before,*::after { scroll-behavior:auto !important; transition-duration:.01ms !important; animation:none !important; } }
[data-testid="stSegmentedControl"] { padding:4px; border:1px solid rgba(148,175,218,.17); border-radius:13px; background:rgba(8,15,28,.54); }
[data-testid="stSegmentedControl"] button { min-height:36px; border-radius:9px; font-size:.78rem; }
[data-testid="stSegmentedControl"] button[aria-pressed="true"] { color:#ddfff8; background:linear-gradient(105deg,rgba(28,139,144,.72),rgba(74,89,158,.76)); box-shadow:0 3px 10px rgba(0,0,0,.18),inset 0 1px 0 rgba(255,255,255,.10); }
</style>
""", unsafe_allow_html=True)

LIGHT_THEME_RULES = """
:root { color-scheme:light; --ink:#18243a; --muted:#5d6d82; --line:rgba(48,70,104,.14); --panel:rgba(255,255,255,.84); --cyan:#137f85; --blue:#4968b4; --mint:#247e62; --violet:#6852ad; }
html,body,[data-testid="stAppViewContainer"],.stApp { color:#1c2b41; background-color:#f3f6fb; }
.stApp { background-image:radial-gradient(ellipse at 7% -8%,rgba(51,189,180,.15),transparent 34%),radial-gradient(ellipse at 94% 3%,rgba(112,126,218,.13),transparent 33%),radial-gradient(ellipse at 55% 110%,rgba(74,154,161,.08),transparent 38%),linear-gradient(rgba(55,82,124,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(55,82,124,.035) 1px,transparent 1px),linear-gradient(145deg,#f7f9fd 0%,#eef3f9 52%,#f5f7fc 100%); }
[data-testid="stHeader"] { background:rgba(247,249,253,.72); }
section[data-testid="stSidebar"] { background:linear-gradient(180deg,rgba(249,251,255,.98),rgba(237,242,249,.99)); border-right:1px solid rgba(45,68,101,.13); box-shadow:10px 0 35px rgba(36,54,83,.06); }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { color:#50627b; }
[data-testid="stSidebar"] .brand-name { color:#15243c; }
[data-testid="stSidebar"] .brand-subtitle { color:#667a94; }
[data-testid="stSidebar"] .user-chip { color:#435671; border-color:rgba(48,70,104,.14); background:rgba(255,255,255,.72); }
[data-testid="stSidebar"] .user-chip strong { color:#1d2d45; }
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-baseweb="radio"] p { color:#445771; }
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-baseweb="radio"]:hover { background:rgba(29,139,147,.07); }
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-baseweb="radio"][aria-checked="true"] { color:#144f5a; background:linear-gradient(105deg,rgba(45,180,171,.13),rgba(101,123,203,.10)); border-color:rgba(35,140,148,.22); box-shadow:inset 3px 0 0 #168e92,0 6px 18px rgba(42,70,100,.07); }
[data-testid="stSidebar"] .crypto-status { border-color:rgba(48,70,104,.13); background:linear-gradient(145deg,rgba(255,255,255,.88),rgba(235,241,249,.88)); box-shadow:0 8px 20px rgba(36,54,83,.05); }
[data-testid="stSidebar"] .crypto-row { color:#50627b; }
.page-hero { border-color:rgba(62,91,139,.16); background:radial-gradient(ellipse at 88% 8%,rgba(119,130,222,.12),transparent 35%),radial-gradient(ellipse at 4% 115%,rgba(57,188,176,.13),transparent 39%),linear-gradient(112deg,rgba(255,255,255,.96),rgba(244,248,253,.97) 54%,rgba(240,242,251,.96)); box-shadow:0 18px 42px rgba(34,54,86,.09),inset 0 1px 0 rgba(255,255,255,.95); }
.page-hero:before { border-color:rgba(68,105,155,.14); box-shadow:0 0 0 28px rgba(68,105,155,.025),0 0 0 58px rgba(68,105,155,.018),0 0 0 92px rgba(68,105,155,.012); }
.page-eyebrow { color:#536982; }
.page-title { color:#1a2941; }
.page-title-accent { color:#117d7e; }
.page-description { color:#53657d; }
.page-live { color:#216b5b; border-color:rgba(37,130,99,.20); background:rgba(66,171,126,.10); }
.page-hero-art { color:#24505b; border-color:rgba(63,121,151,.25); background:linear-gradient(145deg,rgba(83,211,197,.17),rgba(131,145,230,.14)); box-shadow:0 0 32px rgba(49,144,153,.10),inset 0 1px 0 rgba(255,255,255,.85); }
.page-hero-art:after { border-color:rgba(62,102,147,.12); }
h1,h2,h3,h4 { color:#1c2b41; text-shadow:none; }
[data-testid="stAppViewContainer"] [data-testid="stMarkdownContainer"] { color:#2a3b53; }
[data-testid="stAppViewContainer"] [data-testid="stMarkdownContainer"] p { color:#354861; }
[data-testid="stWidgetLabel"] p,[data-testid="stWidgetLabel"] label,[data-testid="stCheckbox"] label,[data-testid="stRadio"] label { color:#354861; }
[data-testid="stCaptionContainer"],[data-testid="stCaptionContainer"] p { color:#65768d !important; }
.section-kicker { color:#657c96; }
[data-testid="stMetric"] { border-color:rgba(46,70,105,.14); background:linear-gradient(145deg,rgba(255,255,255,.95),rgba(239,244,251,.96)); box-shadow:0 12px 28px rgba(34,54,86,.07),inset 0 1px 0 rgba(255,255,255,.95); }
[data-testid="stMetric"]:before { opacity:.9; }
[data-testid="stMetricLabel"] { color:#64758c; }
[data-testid="stMetricValue"] { color:#1d2d45; }
div[data-testid="stVerticalBlockBorderWrapper"],[data-testid="stForm"] { border-color:rgba(47,71,106,.14) !important; background:linear-gradient(145deg,rgba(255,255,255,.91),rgba(242,246,251,.94)); box-shadow:0 12px 30px rgba(38,58,89,.06),inset 0 1px 0 rgba(255,255,255,.94); }
div.stButton > button:not([kind="primary"]),div[data-testid="stDownloadButton"] button:not([kind="primary"]),[data-testid="stFormSubmitButton"] button:not([kind="primary"]) { color:#263b55; background:linear-gradient(135deg,#ffffff,#edf2f8); border-color:rgba(53,78,115,.18); box-shadow:0 5px 15px rgba(36,56,88,.06); }
div.stButton > button[kind="primary"],div[data-testid="stDownloadButton"] button[kind="primary"],[data-testid="stFormSubmitButton"] button[kind="primary"] { color:#fff; }
[data-baseweb="input"] > div,[data-baseweb="textarea"] > div,[data-baseweb="select"] > div,[data-testid="stTextInput"] input,[data-testid="stNumberInput"] input,[data-testid="stDateInput"] input,textarea { color:#1d2d45; background:#fff; border-color:rgba(51,75,111,.20); box-shadow:inset 0 1px 2px rgba(29,45,69,.04); }
[data-baseweb="input"] input,[data-baseweb="textarea"] textarea { color:#1d2d45 !important; }
[data-baseweb="select"] > div { background:#fff; }
[role="listbox"],[role="option"] { color:#20334e; background:#fff; }
[data-testid="stFileUploader"] section { color:#334a65; border-color:rgba(29,139,147,.33); background:linear-gradient(145deg,rgba(255,255,255,.94),rgba(238,246,249,.95)); box-shadow:0 8px 20px rgba(36,54,83,.05); }
[data-testid="stTabs"] button[role="tab"] { color:#586d87; }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { color:#145c63; border-color:rgba(35,140,148,.28); background:linear-gradient(180deg,rgba(41,167,161,.09),transparent); }
[data-testid="stExpander"] { border-color:rgba(47,71,106,.14); background:linear-gradient(145deg,rgba(255,255,255,.93),rgba(241,245,251,.95)); box-shadow:0 8px 20px rgba(36,54,83,.04); }
[data-testid="stAlert"] { color:#31455f; border-color:rgba(55,82,124,.14); background:rgba(255,255,255,.86); box-shadow:0 7px 18px rgba(36,54,83,.04); }
[data-testid="stAlert"] p { color:#31455f; }
div[data-testid="stDataFrame"] { border-color:rgba(49,73,109,.15); background:rgba(255,255,255,.88); box-shadow:0 8px 22px rgba(36,54,83,.06); }
.stPlotlyChart { border-color:rgba(49,73,109,.15); background:linear-gradient(145deg,rgba(255,255,255,.92),rgba(241,245,251,.96)); box-shadow:0 10px 24px rgba(36,54,83,.06); }
pre,code { color:#24354d !important; border-color:rgba(49,73,109,.15) !important; background:rgba(232,238,247,.86) !important; }
a { color:#126f7a; }
a:hover { color:#0b525d; }
hr { border-color:rgba(49,73,109,.14) !important; }
.hero { color:#1c2b41; border-color:rgba(57,109,138,.18); background:radial-gradient(ellipse at 83% 5%,rgba(101,125,216,.13),transparent 35%),linear-gradient(116deg,rgba(255,255,255,.97),rgba(238,246,249,.97) 57%,rgba(241,243,251,.97)); box-shadow:0 20px 48px rgba(34,54,86,.10),inset 0 1px 0 rgba(255,255,255,.95); }
.hero h1,.auth-feature-title { color:#1b2c43; }
.hero .muted,.auth-feature-copy { color:#5c7088; }
.auth-feature { border-color:rgba(48,70,104,.13); background:linear-gradient(145deg,rgba(255,255,255,.85),rgba(238,243,249,.88)); }
.arch-node { border-color:rgba(48,120,133,.18); background:linear-gradient(145deg,rgba(255,255,255,.95),rgba(237,244,249,.97)); box-shadow:0 10px 24px rgba(36,54,83,.06); }
.arch-node .arch-title { color:#20334b; }
.arch-node .arch-copy { color:#536982; }
[data-testid="stSegmentedControl"] { border-color:rgba(48,70,104,.15); background:rgba(222,230,241,.74); }
[data-testid="stSegmentedControl"] button { color:#53657c; }
[data-testid="stSegmentedControl"] button[aria-pressed="true"] { color:#184c53; background:linear-gradient(135deg,#ffffff,#f2f6fb); border:1px solid rgba(41,122,129,.20); box-shadow:0 3px 9px rgba(35,57,84,.10); }
"""
DARK_PALETTE_RULES = """
:root { color-scheme:dark; accent-color:#a78bfa; --primary-color:#a78bfa; --primaryColor:#a78bfa; --ink:#f5f3ff; --muted:#aaa8c1; --line:rgba(186,174,255,.16); --panel:rgba(20,18,38,.80); --cyan:#78e4df; --blue:#8ebaff; --mint:#82e4c1; --violet:#a78bfa; }
html,body { color:#f5f3ff; background:#0a0a13; }
.stApp { color:var(--ink); background-color:#0a0a13; background-image:radial-gradient(ellipse at 8% -8%,rgba(116,75,220,.24),transparent 34%),radial-gradient(ellipse at 94% 4%,rgba(50,117,194,.19),transparent 34%),radial-gradient(ellipse at 56% 110%,rgba(25,149,135,.12),transparent 39%),linear-gradient(rgba(188,177,239,.022) 1px,transparent 1px),linear-gradient(90deg,rgba(188,177,239,.022) 1px,transparent 1px),linear-gradient(145deg,#0a0a13 0%,#111020 52%,#09121a 100%); background-size:auto,auto,auto,56px 56px,56px 56px,auto; }
section[data-testid="stSidebar"] { background:linear-gradient(180deg,rgba(17,15,31,.98),rgba(10,11,21,.99)); border-right-color:rgba(176,159,245,.15); }
.brand-icon { background:linear-gradient(145deg,#8e67f6,#457fdb 66%,#36a6ac); box-shadow:0 8px 26px rgba(127,93,229,.30),inset 0 1px 0 rgba(255,255,255,.25); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"][data-selected="true"] { background:linear-gradient(105deg,rgba(124,87,214,.24),rgba(62,129,175,.15)); border-color:rgba(178,155,255,.30); box-shadow:inset 3px 0 0 #b29aff,0 8px 22px rgba(0,0,0,.18); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"]:hover { background:linear-gradient(105deg,rgba(124,87,214,.30),rgba(62,129,175,.22)); border-color:rgba(178,155,255,.40); box-shadow:0 7px 20px rgba(92,66,166,.18),inset 0 1px 0 rgba(255,255,255,.07); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"]:hover p { color:#f4efff; }
.crypto-status { border-color:rgba(176,159,245,.17); background:linear-gradient(145deg,rgba(31,26,53,.84),rgba(17,22,37,.86)); }
.crypto-progress-card { border-color:rgba(181,158,255,.27); background:linear-gradient(135deg,rgba(34,29,57,.95),rgba(17,27,47,.96)); box-shadow:0 12px 30px rgba(0,0,0,.22),inset 0 1px 0 rgba(255,255,255,.06); }
.crypto-progress-orbit { border-color:rgba(185,160,255,.43); background:radial-gradient(circle,rgba(139,103,231,.22),rgba(18,27,46,.86) 70%); }
.crypto-progress-kicker { color:#b9a9e5; }
.crypto-progress-title { color:#f1edff; }
.crypto-progress-stage { color:#c1c8dc; }
.crypto-progress-chip { color:#d0c9e4; border-color:rgba(181,164,235,.20); background:rgba(141,123,188,.11); }
.hero { border-color:rgba(184,166,255,.24); background:radial-gradient(ellipse at 83% 5%,rgba(117,94,220,.24),transparent 36%),linear-gradient(116deg,#1c1833,#142237 58%,#15182d); }
.auth-feature { border-color:rgba(176,159,245,.17); background:linear-gradient(145deg,rgba(31,26,53,.78),rgba(17,22,37,.82)); }
.auth-feature-icon { color:#b9a1ff; }
[data-testid="stMetric"] { border-color:rgba(176,159,245,.17); background:linear-gradient(145deg,rgba(35,29,60,.89),rgba(16,22,38,.94)); }
[data-testid="stMetric"]:before { background:linear-gradient(90deg,#a78bfa,#76c7f4,#77e0cb,transparent); }
.page-hero { border-color:rgba(184,166,255,.23); background:radial-gradient(ellipse at 88% 5%,rgba(117,94,220,.27),transparent 37%),radial-gradient(ellipse at 4% 115%,rgba(22,157,151,.19),transparent 40%),linear-gradient(112deg,#1a1730 0%,#152235 56%,#15172d 100%); box-shadow:0 20px 54px rgba(0,0,0,.27),inset 0 1px 0 rgba(255,255,255,.075); }
.page-hero:before { border-color:rgba(188,174,255,.20); }
.page-eyebrow { color:#bab6d8; }
.page-title-accent { color:#c4aaff; }
.page-description { color:#c0bfd0; }
.page-live { color:#a9e6d3; border-color:rgba(107,218,180,.20); background:rgba(37,143,112,.13); }
.page-hero-art { color:#ece4ff; border-color:rgba(189,169,255,.45); background:linear-gradient(145deg,rgba(154,117,246,.25),rgba(63,154,196,.20)); box-shadow:0 0 48px rgba(139,101,231,.20),inset 0 0 24px rgba(106,166,232,.12),inset 0 1px 0 rgba(255,255,255,.18); }
div.stButton > button[kind="primary"],div[data-testid="stDownloadButton"] button[kind="primary"],[data-testid="stFormSubmitButton"] button[kind="primary"] { background:linear-gradient(105deg,#7655df 0%,#596dd8 55%,#2d9cae 100%); border-color:rgba(192,174,255,.43); box-shadow:0 9px 28px rgba(111,78,204,.28),inset 0 1px 0 rgba(255,255,255,.22); }
div.stButton > button:not([kind="primary"]),div[data-testid="stDownloadButton"] button:not([kind="primary"]),[data-testid="stFormSubmitButton"] button:not([kind="primary"]) { background:linear-gradient(135deg,rgba(43,38,68,.96),rgba(24,31,50,.98)); border-color:rgba(172,158,225,.22); }
div.stButton > button:hover,div[data-testid="stDownloadButton"] button:hover,[data-testid="stFormSubmitButton"] button:hover { border-color:rgba(194,174,255,.68); box-shadow:0 10px 29px rgba(0,0,0,.26),0 0 20px rgba(139,101,231,.16); }
[data-testid="stTextInput"] input:focus,[data-testid="stNumberInput"] input:focus,textarea:focus { border-color:rgba(181,157,255,.80); box-shadow:0 0 0 1px rgba(181,157,255,.27),0 0 18px rgba(119,90,209,.16); }
[data-testid="stSlider"] [role="slider"] { border-color:#b59aff; background:#b59aff; box-shadow:0 0 0 4px rgba(181,154,255,.16); }
[data-testid="stFileUploader"] section { border-color:rgba(173,151,244,.48); background:linear-gradient(145deg,rgba(25,24,46,.87),rgba(17,24,41,.85)); }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { color:#e1d7ff; border-bottom-color:#ad91ff; background:linear-gradient(180deg,rgba(135,101,223,.16),transparent); }
[data-testid="stExpander"] { border-color:rgba(176,159,245,.17); background:linear-gradient(145deg,rgba(25,22,44,.86),rgba(16,21,37,.84)); }
[data-testid="stProgress"] [role="progressbar"] > div { background:linear-gradient(90deg,#8c64eb,#5b9de2,#42c7b7); box-shadow:0 0 15px rgba(145,102,224,.24); }
div[data-testid="stVerticalBlockBorderWrapper"],[data-testid="stForm"] { border-color:rgba(176,159,245,.17) !important; background:linear-gradient(145deg,rgba(24,22,44,.80),rgba(15,21,37,.84)); }
div[data-testid="stDataFrame"],.stPlotlyChart { border-color:rgba(176,159,245,.18); }
.arch-node { border-color:rgba(174,153,242,.26); background:linear-gradient(145deg,rgba(33,28,56,.91),rgba(17,23,41,.94)); }
.arch-node .arch-kicker,.arch-arrow { color:#b9a4ff; }
[data-testid="stSegmentedControl"] button[aria-pressed="true"] { color:#f4eeff; background:linear-gradient(105deg,rgba(117,82,207,.88),rgba(67,99,175,.90)); }
[role="radiogroup"][aria-label="Appearance"] { padding:4px; border:1px solid rgba(176,159,245,.18); border-radius:13px; background:rgba(8,15,28,.54); }
[role="radiogroup"][aria-label="Appearance"] button[role="radio"] { min-height:36px; color:#c8c0df; border:1px solid transparent; border-radius:9px; background:transparent; }
[role="radiogroup"][aria-label="Appearance"] button[role="radio"][aria-checked="true"] { color:#f4eeff !important; background:linear-gradient(105deg,rgba(117,82,207,.88),rgba(67,99,175,.90)) !important; border:1px solid rgba(192,174,255,.52) !important; box-shadow:0 3px 10px rgba(0,0,0,.22),inset 0 1px 0 rgba(255,255,255,.10) !important; }
[role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"] > div > div:first-child { background:rgba(25,22,43,.85) !important; border-color:rgba(176,159,245,.26) !important; }
[role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"][data-selected="true"] > div > div:first-child { background:#a78bfa !important; border-color:#a78bfa !important; }
[role="tab"][aria-selected="true"] { color:#e1d7ff !important; border-bottom-color:#ad91ff !important; box-shadow:inset 0 -2px 0 #ad91ff; }
[data-testid="stMetricDelta"] { color:#c8bbe9; border-radius:99px; background:rgba(139,108,211,.13); }
a { color:#b5a1ff; text-decoration-color:rgba(181,161,255,.42); }
a:hover { color:#e1d7ff; }
"""
LIGHT_PALETTE_RULES = """
:root { color-scheme:light; accent-color:#7055bd; --primary-color:#7055bd; --primaryColor:#7055bd; --ink:#21213a; --muted:#63718a; --line:rgba(89,77,139,.15); --panel:rgba(255,255,255,.90); --cyan:#6251b5; --blue:#397bb5; --mint:#247d68; --violet:#7255c6; }
.stApp { background-image:radial-gradient(ellipse at 8% -8%,rgba(139,112,230,.15),transparent 34%),radial-gradient(ellipse at 94% 4%,rgba(68,137,205,.12),transparent 34%),radial-gradient(ellipse at 56% 110%,rgba(62,171,157,.08),transparent 39%),linear-gradient(rgba(90,78,146,.028) 1px,transparent 1px),linear-gradient(90deg,rgba(90,78,146,.028) 1px,transparent 1px),linear-gradient(145deg,#f8f7fc 0%,#f0eff8 52%,#f5f8fb 100%); }
section[data-testid="stSidebar"] { background:linear-gradient(180deg,rgba(252,251,255,.99),rgba(241,239,249,.99)); border-right-color:rgba(89,77,139,.14); }
.crypto-progress-card { border-color:rgba(103,82,172,.20); background:linear-gradient(135deg,rgba(255,255,255,.97),rgba(239,237,249,.97)); box-shadow:0 12px 26px rgba(57,48,102,.08),inset 0 1px 0 #fff; }
.crypto-progress-orbit { border-color:rgba(112,83,191,.35); background:radial-gradient(circle,rgba(133,103,209,.16),rgba(255,255,255,.92) 72%); }
.crypto-progress-symbol { color:#5f4b9d; }
.crypto-progress-node { color:#278a78; }
.crypto-progress-kicker { color:#62558a; }
.crypto-progress-title { color:#282744; }
.crypto-progress-stage { color:#59657e; }
.crypto-progress-track { background:rgba(97,96,138,.13); }
.crypto-progress-chip { color:#514875; border-color:rgba(103,82,172,.16); background:rgba(112,85,189,.07); }
.crypto-progress-separator { color:#737592; }
.crypto-progress-card[data-state="complete"] .crypto-progress-symbol,.crypto-progress-card[data-state="complete"] .crypto-progress-kicker { color:#28785f; }
.crypto-progress-card[data-state="error"] .crypto-progress-symbol { color:#b63853; }
[data-testid="stSidebar"] .brand-icon { background:linear-gradient(145deg,#7557d0,#4e83c5 66%,#35a29b); box-shadow:0 8px 24px rgba(104,79,181,.20),inset 0 1px 0 rgba(255,255,255,.40); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"][data-selected="true"] { color:#3f3475; background:linear-gradient(105deg,rgba(126,99,210,.14),rgba(73,135,185,.09)); border-color:rgba(113,91,184,.22); box-shadow:inset 3px 0 0 #7055c4,0 6px 18px rgba(60,53,103,.06); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"]:hover { background:linear-gradient(105deg,rgba(126,99,210,.16),rgba(73,135,185,.12)); border-color:rgba(113,91,184,.28); box-shadow:0 6px 17px rgba(76,66,128,.09),inset 0 1px 0 rgba(255,255,255,.72); }
[data-testid="stSidebar"] [role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"]:hover p { color:#413576; }
.page-hero { border-color:rgba(101,83,167,.19); background:radial-gradient(ellipse at 88% 5%,rgba(132,112,214,.13),transparent 37%),radial-gradient(ellipse at 4% 115%,rgba(61,172,160,.10),transparent 40%),linear-gradient(112deg,#fff 0%,#f5f2fc 56%,#eff4f9 100%); box-shadow:0 18px 42px rgba(50,44,90,.08),inset 0 1px 0 #fff; }
.page-eyebrow { color:#635d7e; }
.page-title-accent { color:#684bb9; }
.page-description { color:#58677e; }
.page-hero-art { color:#54458b; border-color:rgba(106,84,182,.28); background:linear-gradient(145deg,rgba(155,127,233,.16),rgba(77,165,190,.12)); box-shadow:0 0 32px rgba(105,83,182,.10),inset 0 1px 0 #fff; }
.hero { border-color:rgba(101,83,167,.19); background:radial-gradient(ellipse at 83% 5%,rgba(132,112,214,.13),transparent 37%),linear-gradient(116deg,#fff 0%,#f5f2fc 58%,#eff4f9 100%); }
.auth-feature { border-color:rgba(89,77,139,.14); background:linear-gradient(145deg,#fff,rgba(243,241,250,.96)); }
.auth-feature-icon { color:#7055bd; }
[data-testid="stMetric"] { border-color:rgba(89,77,139,.15); background:linear-gradient(145deg,#fff,rgba(242,240,250,.98)); }
[data-testid="stMetric"]:before { background:linear-gradient(90deg,#8566db,#5d8ed0,#54bba9,transparent); }
div.stButton > button[kind="primary"],div[data-testid="stDownloadButton"] button[kind="primary"],[data-testid="stFormSubmitButton"] button[kind="primary"] { background:linear-gradient(105deg,#7051c7 0%,#4c75c1 56%,#238f93 100%); border-color:rgba(111,84,190,.33); box-shadow:0 8px 23px rgba(91,68,166,.20),inset 0 1px 0 rgba(255,255,255,.24); }
div.stButton > button:not([kind="primary"]),div[data-testid="stDownloadButton"] button:not([kind="primary"]),[data-testid="stFormSubmitButton"] button:not([kind="primary"]) { color:#33405b; border-color:rgba(89,77,139,.16); background:linear-gradient(135deg,#fff,#f0eef7); }
[data-testid="stTextInput"] input:focus,[data-testid="stNumberInput"] input:focus,textarea:focus { border-color:rgba(115,86,199,.72); box-shadow:0 0 0 1px rgba(115,86,199,.20),0 0 16px rgba(115,86,199,.08); }
[data-testid="stSlider"] [role="slider"] { border-color:#7056c1; background:#7056c1; box-shadow:0 0 0 4px rgba(112,86,193,.12); }
[data-testid="stFileUploader"] section { border-color:rgba(111,86,190,.34); background:linear-gradient(145deg,rgba(255,255,255,.97),rgba(243,241,251,.96)); }
[data-testid="stTabs"] button[role="tab"][aria-selected="true"] { color:#574494; border-color:rgba(111,86,190,.28); background:linear-gradient(180deg,rgba(117,91,196,.08),transparent); }
[data-testid="stExpander"] { border-color:rgba(89,77,139,.15); background:linear-gradient(145deg,#fff,rgba(243,241,250,.98)); }
div[data-testid="stVerticalBlockBorderWrapper"],[data-testid="stForm"] { border-color:rgba(89,77,139,.15) !important; background:linear-gradient(145deg,rgba(255,255,255,.97),rgba(243,241,250,.97)); }
.arch-node { border-color:rgba(89,77,139,.17); background:linear-gradient(145deg,#fff,rgba(241,239,249,.97)); }
.arch-node .arch-kicker,.arch-arrow { color:#7055bd; }
[data-testid="stSegmentedControl"] button[aria-pressed="true"] { color:#453575; background:linear-gradient(135deg,#fff,#efedf8); border-color:rgba(105,81,184,.25); box-shadow:0 3px 9px rgba(60,51,101,.09); }
[role="radiogroup"][aria-label="Appearance"] { padding:4px; border:1px solid rgba(89,77,139,.16); border-radius:13px; background:rgba(226,223,239,.72); }
[role="radiogroup"][aria-label="Appearance"] button[role="radio"] { min-height:36px; color:#5d5873; border:1px solid transparent; border-radius:9px; background:transparent; }
[role="radiogroup"][aria-label="Appearance"] button[role="radio"][aria-checked="true"] { color:#453575 !important; background:linear-gradient(135deg,#fff,#efedf8) !important; border:1px solid rgba(105,81,184,.28) !important; box-shadow:0 3px 9px rgba(60,51,101,.10) !important; }
[role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"] > div > div:first-child { background:rgba(255,255,255,.8) !important; border-color:rgba(89,77,139,.25) !important; }
[role="radiogroup"][aria-label="Workspace"] label[data-testid="stRadioOption"][data-selected="true"] > div > div:first-child { background:#7055bd !important; border-color:#7055bd !important; }
[role="radiogroup"][aria-label="Appearance"] button[role="radio"][aria-checked="true"] { color:#453575 !important; background:linear-gradient(135deg,#fff,#efedf8) !important; border:1px solid rgba(105,81,184,.30) !important; box-shadow:0 3px 9px rgba(60,51,101,.10) !important; }
[role="tab"][aria-selected="true"] { color:#574494 !important; border-bottom-color:#7055bd !important; box-shadow:inset 0 -2px 0 #7055bd; }
[data-testid="stMetricDelta"] { color:#604b91; border-radius:99px; background:rgba(117,91,196,.10); }
a { color:#6248b3; text-decoration-color:rgba(98,72,179,.35); }
a:hover { color:#47318f; }
"""
if theme_mode == "Dark":
    st.markdown(f"<style>{DARK_PALETTE_RULES}</style>", unsafe_allow_html=True)
elif theme_mode == "Light":
    st.markdown(f"<style>{LIGHT_THEME_RULES}{LIGHT_PALETTE_RULES}</style>", unsafe_allow_html=True)
elif theme_mode == "System default":
    system_light_rules = (LIGHT_THEME_RULES + LIGHT_PALETTE_RULES +
        ".stPlotlyChart { border-color:rgba(176,159,245,.18); background:linear-gradient(145deg,rgba(27,23,47,.97),rgba(16,21,37,.99)); }")
    st.markdown("<style>" + DARK_PALETTE_RULES + "@media (prefers-color-scheme: light) {" +
                system_light_rules + "}</style>", unsafe_allow_html=True)

st.markdown("""
<style>
[data-testid="stSidebar"] [data-testid="stButton"] > button { width:100%; min-height:38px; justify-content:flex-start; padding:.52rem .78rem; border-radius:11px; text-align:left; font-size:.84rem; }
[data-testid="stSidebar"] [data-testid="stButton"] > button:not([kind="primary"]) { color:var(--ink); background:rgba(120,167,203,.045); border-color:transparent; box-shadow:none; }
[data-testid="stSidebar"] [data-testid="stButton"] > button[kind="primary"] { color:#f5ffff; background:linear-gradient(105deg,#168f9e 0%,#168fba 55%,#426fca 100%); border-color:rgba(100,216,202,.36); box-shadow:inset 3px 0 0 #b6fff0,0 8px 20px rgba(20,132,157,.17); }
[data-testid="stSidebar"] [data-testid="stButton"] > button:hover { transform:translateX(3px); border-color:rgba(100,216,202,.32); }
[data-testid="stSidebar"] [data-testid="stExpander"] { margin-top:5px; }
[data-testid="stSidebar"] [data-testid="stExpander"] summary { font-size:.81rem; font-weight:680; }
</style>
""", unsafe_allow_html=True)


SECURE_UPLOAD_PIPELINE = ["SHA-256 file digest", "SLH-DSA metadata signature", "AES-256-GCM payload", "X25519 + ML-KEM-768 DEK wrap", "Signed Merkle root"]
SECURE_DOWNLOAD_PIPELINE = ["SLH-DSA + Merkle verification", "X25519 + ML-KEM-768 DEK unwrap", "AES-256-GCM payload decrypt", "SHA-256 content check"]
PDF_ENCRYPT_PIPELINE = ["PDF validation", "ML-KEM-768 + X25519", "HKDF-SHA-256", "AES-256-GCM"]
PDF_DECRYPT_PIPELINE = ["Artifact validation", "ML-KEM-768 + X25519 decapsulation", "AES-256-GCM auth"]
PDF_LEGACY_ENCRYPT_PIPELINE = ["PDF validation", "Argon2id", "AES-256-GCM"]
PDF_LEGACY_DECRYPT_PIPELINE = ["Artifact validation", "Argon2id", "AES-256-GCM auth"]


def run_crypto_operation(title: str, pipeline: list[str], operation):
    """Render an animated live status panel while a synchronous crypto operation runs."""
    with st.status(f"{title} · preparing", expanded=True) as status:
        panel = st.empty()

        def update(stage: str, state: str = "running") -> None:
            safe_title = html_lib.escape(title)
            safe_stage = html_lib.escape(stage)
            pipeline_html = "<span class='crypto-progress-separator'>›</span>".join(
                f"<span class='crypto-progress-chip'>{html_lib.escape(step)}</span>" for step in pipeline)
            symbol = "✓" if state == "complete" else "!" if state == "error" else "🔐"
            kicker = "CRYPTOGRAPHIC PIPELINE · COMPLETE" if state == "complete" else (
                "CRYPTOGRAPHIC PIPELINE · STOPPED" if state == "error" else "CRYPTOGRAPHIC PIPELINE · LIVE")
            panel.markdown(
                f"<div class='crypto-progress-card' data-state='{state}' role='status' aria-live='polite'>"
                f"<div class='crypto-progress-orbit' aria-hidden='true'><span class='crypto-progress-symbol'>{symbol}</span>"
                f"<span class='crypto-progress-node'>◈</span></div><div class='crypto-progress-copy'>"
                f"<div class='crypto-progress-kicker'><span class='crypto-progress-live'></span>{kicker}</div>"
                f"<div class='crypto-progress-title'>{safe_title}</div>"
                f"<div class='crypto-progress-stage'>{safe_stage}</div>"
                f"<div class='crypto-progress-track' aria-hidden='true'><span></span></div>"
                f"<div class='crypto-progress-pipeline'>{pipeline_html}</div></div></div>",
                unsafe_allow_html=True,
            )
            status.update(label=f"{title} · {stage}", state=state, expanded=True)

        update("Preparing cryptographic operation")
        try:
            result = operation(lambda stage: update(stage))
        except Exception:
            update("Operation stopped safely; no unverified output was released", "error")
            raise
        update("Cryptographic operation complete", "complete")
        return result


def has_session() -> bool:
    return bool(st.session_state.get("user") and st.session_state.get("kek"))


def navigate_to(page_name: str) -> None:
    st.session_state.workspace_page = page_name


def auth_screen():
    st.markdown(f"""<div class="hero"><div class="eyebrow">Post-quantum secure data exchange</div>
      <h1 style="margin:.35rem 0">{APP_NAME}</h1><div class="muted">Encrypted cloud storage · authenticated sharing · verifiable integrity</div></div>""",
      unsafe_allow_html=True)
    col1, col2 = st.columns([1.1, .9], gap="large")
    with col1:
        st.subheader("Welcome to the secure workspace")
        st.markdown("Create an account or sign in to manage encrypted files, issue recipient-specific key envelopes, and verify signed integrity proofs.")
        st.info("Academic demonstration: post-quantum primitives are real, while the overall application has not undergone a security audit.")
        st.markdown(f"<div class='auth-feature-grid'><div class='auth-feature'><div class='auth-feature-icon'>◈</div><div class='auth-feature-title'>File encryption</div><div class='auth-feature-copy'>AES-256-GCM with a fresh key per version</div></div><div class='auth-feature'><div class='auth-feature-icon'>⇄</div><div class='auth-feature-title'>Hybrid key exchange</div><div class='auth-feature-copy'>X25519 + {KEM_ALGORITHM}</div></div><div class='auth-feature'><div class='auth-feature-icon'>✓</div><div class='auth-feature-title'>Digital signatures</div><div class='auth-feature-copy'>{SIGNATURE_ALGORITHM}</div></div></div>", unsafe_allow_html=True)
    with col2:
        login_tab, register_tab = st.tabs(["Sign in", "Create account"])
        with login_tab:
            if DEMO_LOGIN_ENABLED:
                st.info("The local demo workspace is ready. Continue instantly, or sign in with another account below.")
                if st.button("Open demo workspace", type="primary", width="stretch", key="open_demo_workspace"):
                    result = authenticate_user(conn, DEMO_USERNAME, DEMO_PASSWORD)
                    if result:
                        user, kek = result
                        ensure_x25519_keypair(conn, user["user_id"], kek)
                        st.session_state.user, st.session_state.kek = user, kek
                        audit(conn, user["user_id"], "auth.login", "success", "user", user["user_id"],
                              {"method": "built_in_demo"})
                        st.rerun()
                    else:
                        st.error("The default demo login is unavailable. Use a registered account or check the local demo configuration.")
                st.caption("Shared demo access is for local academic use. Disable it before exposing the app to a network.")
            else:
                st.caption("The built-in demo account is disabled by `PQCS_ENABLE_DEMO_LOGIN=0`.")
            with st.form("login_form"):
                username = st.text_input("Username")
                password = st.text_input("Password", type="password")
                submit = st.form_submit_button("Unlock workspace", type="primary", width="stretch")
            if submit:
                result = authenticate_user(conn, username, password)
                if not result:
                    st.error("Sign-in failed. Check your credentials or contact the local administrator.")
                else:
                    user, kek = result
                    ensure_x25519_keypair(conn, user["user_id"], kek)
                    st.session_state.user, st.session_state.kek = user, kek
                    audit(conn, user["user_id"], "auth.login", "success", "user", user["user_id"], {})
                    st.rerun()
        with register_tab:
            with st.form("register_form"):
                username = st.text_input("Choose a username", key="register_username")
                password = st.text_input("Create password (12+ characters)", type="password", key="register_password")
                confirm = st.text_input("Confirm password", type="password")
                submit = st.form_submit_button("Create secure account", type="primary", width="stretch")
            if submit:
                if password != confirm:
                    st.error("Passwords do not match.")
                else:
                    try:
                        user_id, kek = register_user(conn, username, password)
                        row = conn.execute("SELECT user_id,username,role,created_at FROM users WHERE user_id=?", (user_id,)).fetchone()
                        st.session_state.user = dict(row)
                        st.session_state.kek = kek
                        audit(conn, user_id, "auth.register", "success", "user", user_id, {})
                        st.success("Account and post-quantum key pairs created.")
                        st.rerun()
                    except ValueError as exc:
                        st.error(str(exc))


if not has_session():
    auth_screen()
    st.stop()

user = st.session_state.user
user_id = user["user_id"]
kek = st.session_state.kek


def fmt_bytes(value: int) -> str:
    if value < 1024:
        return f"{value} B"
    if value < 1024**2:
        return f"{value/1024:.1f} KB"
    return f"{value/1024**2:.2f} MB"


def file_options(rows):
    return {f"{r['filename']} · v{r['current_version']} · {str(r['file_id'])[:8]}": r["file_id"] for r in rows}


def toast_error(error):
    st.error(str(error) if isinstance(error, (ValueError, PermissionError, FileIntegrityError)) else "The operation could not be completed safely. Check the audit log for details.")


def render_page_header(page: str, username: str) -> None:
    page_number = PAGE_ORDER.index(page) + 1
    if page == "Overview":
        title = f"Good to see you, <span class='page-title-accent'>{html_lib.escape(username)}</span>."
    else:
        title = html_lib.escape(page)
    description = html_lib.escape(PAGE_DESCRIPTIONS[page])
    st.markdown(
        f"<div class='page-hero'><div class='page-hero-copy'>"
        f"<div class='page-eyebrow'><span class='live-dot'></span>QUANTUMSHARE &nbsp; / &nbsp; WORKSPACE &nbsp; · &nbsp; {page_number:02d} / {len(PAGE_ORDER):02d}</div>"
        f"<div class='page-title'>{title}</div><div class='page-description'>{description}</div>"
        f"</div><div class='page-hero-side'><div class='page-live'><span class='live-dot'></span>LOCAL SESSION</div>"
        f"<div class='page-hero-art' aria-hidden='true'>{PAGE_ICONS[page]}</div></div></div>",
        unsafe_allow_html=True,
    )


def render_crypto_method_cards(items: list[tuple[str, str, str]]) -> None:
    columns = st.columns(len(items), gap="medium")
    for index, (column, (heading, algorithm, detail)) in enumerate(zip(columns, items), start=1):
        with column:
            with st.container(border=True):
                st.caption(f"STEP {index:02d}")
                st.markdown(f"**{heading}**")
                st.markdown(f"`{algorithm}`")
                st.caption(detail)


with st.sidebar:
    st.markdown("<div class='brand-lockup'><div class='brand-icon'>Q</div><div><div class='brand-name'>QuantumShare</div><div class='brand-subtitle'>POST-QUANTUM WORKSPACE</div></div></div>", unsafe_allow_html=True)
    st.markdown(f"<div class='user-chip'>Signed in as <strong>{user['username']}</strong></div>", unsafe_allow_html=True)
    st.divider()
    if st.session_state.get("workspace_page") not in PAGE_ORDER:
        st.session_state.workspace_page = "Overview"
    page = st.session_state.workspace_page
    st.markdown("<div class='section-kicker'>MAIN WORKSPACE</div>", unsafe_allow_html=True)
    for page_name in PRIMARY_NAV_PAGES:
        st.button(f"{PAGE_ICONS[page_name]}   {page_name}",
            key=f"workspace_nav_{PAGE_ORDER.index(page_name)}",
            help=PAGE_DESCRIPTIONS[page_name],
            type="primary" if page == page_name else "secondary", width="stretch",
            on_click=navigate_to, args=(page_name,))
    for group_name, group_pages in SECONDARY_NAV_GROUPS:
        with st.expander(group_name, expanded=page in group_pages):
            for page_name in group_pages:
                st.button(f"{PAGE_ICONS[page_name]}   {page_name}",
                    key=f"workspace_nav_{PAGE_ORDER.index(page_name)}",
                    help=PAGE_DESCRIPTIONS[page_name],
                    type="primary" if page == page_name else "secondary", width="stretch",
                    on_click=navigate_to, args=(page_name,))
    st.divider()
    st.markdown("<div class='section-kicker'>APPEARANCE</div>", unsafe_allow_html=True)
    theme_choice = st.segmented_control("Appearance", THEME_OPTIONS,
        key="theme_mode", label_visibility="collapsed")
    st.caption("System follows your device appearance setting.")
    if theme_choice in THEME_OPTIONS and theme_choice != stored_theme:
        with conn:
            conn.execute("INSERT INTO settings(setting_key,setting_value) VALUES('appearance_theme',?) "
                         "ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value",
                         (theme_choice,))
        stored_theme = theme_choice
    st.divider()
    st.markdown("<div class='section-kicker'>CRYPTOGRAPHIC STACK</div><div class='crypto-status'><div class='crypto-row'><span class='crypto-led'></span>SLH-DSA · FIPS 205</div><div class='crypto-row'><span class='crypto-led'></span>X25519 + ML-KEM-768</div><div class='crypto-row'><span class='crypto-led'></span>HKDF-SHA-256 · AES-256-GCM</div></div>", unsafe_allow_html=True)
    if st.button("Log out", width="stretch"):
        audit(conn, user_id, "auth.logout", "success", "user", user_id, {})
        for transient in ("download_payload", "historical_download_payload", "restore_notice",
                          "received_share_payload", "attack_results", "bench_results",
                          "workspace_page"):
            st.session_state.pop(transient, None)
        conn.close()
        st.session_state.pop("db_conn", None)
        del st.session_state["kek"]
        del st.session_state["user"]
        st.rerun()

if page != "My storage":
    st.session_state.pop("historical_download_payload", None)

render_page_header(page, user["username"])


if page == "Overview":
    files = list_files(conn, user_id)
    owned = [f for f in files if f["is_owner"]]
    summary = storage_summary(conn, user_id)
    verified_count = conn.execute("SELECT COUNT(DISTINCT object_id) FROM audit_logs WHERE actor_id=? AND action='file.download' AND outcome='success'", (user_id,)).fetchone()[0]
    threats = conn.execute("SELECT COUNT(*) FROM security_events WHERE actor_id=? AND detected=1", (user_id,)).fetchone()[0]
    shared_count = conn.execute("SELECT COUNT(*) FROM file_shares WHERE recipient_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)", (user_id, now_iso())).fetchone()[0]
    user_count = conn.execute("SELECT COUNT(*) FROM users WHERE disabled=0").fetchone()[0]
    latest_audit = conn.execute("SELECT created_at,corrupted_blocks FROM storage_audits WHERE actor_id=? ORDER BY created_at DESC LIMIT 1", (user_id,)).fetchone()
    st.markdown("<div class='section-kicker'>LIVE WORKSPACE METRICS</div>", unsafe_allow_html=True)
    metric_cols = st.columns(6)
    for col, label, value, delta in zip(metric_cols,
        ["▤  Stored files", "◈  Encrypted objects", "♙  Users", "✓  Verified downloads", "⇄  Active shares", "⌬  Detected events"],
        [len(owned), len(owned), user_count, verified_count, shared_count, threats],
        ["owned", "AES-256-GCM", "registered", "successful", "received", "recorded"]):
        col.metric(label, value, delta, delta_color="off")
    st.markdown("<div class='section-kicker'>QUICK ACTIONS</div>", unsafe_allow_html=True)
    action_cols = st.columns(3, gap="medium")
    action_cols[0].button("↑  Encrypt and upload", type="primary", width="stretch",
                          on_click=navigate_to, args=("Secure upload",))
    action_cols[1].button("⇄  Share a file", width="stretch",
                          on_click=navigate_to, args=("Secure sharing",))
    action_cols[2].button("≋  Compare algorithms", width="stretch",
                          on_click=navigate_to, args=("Algorithm comparison",))
    left, right = st.columns([1.1, .9], gap="large")
    with left:
        with st.container(border=True):
            st.subheader("Recent secure objects")
            if owned:
                st.dataframe([{"File": x["filename"], "Version": x["current_version"], "Size": fmt_bytes(x["size_bytes"]),
                               "SHA-256": x["sha256"][:20] + "…", "Updated": x["updated_at"][:19]} for x in owned[:8]],
                             width="stretch", hide_index=True)
            else:
                st.info("Upload your first file to start a signed, encrypted collection.")
    with right:
        with st.container(border=True):
            st.subheader("Security posture")
            st.markdown("**Post-quantum signatures** · SLH-DSA-SHA2-128f")
            st.progress(1.0, text="Key material encrypted at rest")
            st.markdown("**Recipient key exchange** · X25519 + ML-KEM-768")
            st.progress(1.0, text="Hybrid recipient envelopes verified before sharing")
            st.markdown("**Integrity ledger** · Signed SHA-256 Merkle root")
            snapshot = conn.execute("SELECT epoch,leaf_count,root_hash FROM merkle_roots WHERE collection_id=? ORDER BY epoch DESC LIMIT 1", (user_id,)).fetchone()
            st.code(f"epoch={snapshot['epoch']} · leaves={snapshot['leaf_count']}\nroot={snapshot['root_hash'][:48] + '…'}" if snapshot else "No collection root yet")
            st.caption(f"Storage backend: {getattr(STORAGE_BACKEND, 'backend_name', type(STORAGE_BACKEND).__name__)}")
            st.caption(f"Latest storage audit: {latest_audit['created_at'][:19] if latest_audit else 'none'} · "
                       f"issues={latest_audit['corrupted_blocks'] if latest_audit else '—'}")
    st.markdown("<div class='section-kicker'>SECURITY ACTIVITY</div>", unsafe_allow_html=True)
    st.subheader("Recent security events")
    events = conn.execute("SELECT event_type,severity,description,created_at,detected FROM security_events WHERE actor_id=? ORDER BY created_at DESC LIMIT 5", (user_id,)).fetchall()
    st.dataframe([dict(e) for e in events] if events else [{"event_type":"No events", "severity":"info", "description":"Security events will appear here.", "created_at":"—", "detected":0}], width="stretch", hide_index=True)

elif page == "Architecture":
    st.caption("A local, layered design for authenticated post-quantum file sharing and integrity verification.")
    st.warning("Deployment boundary: this academic build runs as one Streamlit process with local SQLite and filesystem storage. It is not a hosted or independently audited cloud service.")

    node_cols = st.columns([1, .18, 1, .18, 1, .18, 1], gap="small", vertical_alignment="top")
    nodes = [
        (0, "01 · CLIENT", "Streamlit workspace", "Login, upload, download, sharing controls, PDF tools, and research measurements."),
        (2, "02 · SERVICES", "Identity & policy", "Argon2id authentication, session key, ownership checks, expiry, revocation, and audit events."),
        (4, "03 · CRYPTO", "Cryptographic core", "AES-256-GCM payloads; X25519 + ML-KEM-768 envelopes; SLH-DSA signatures; SHA-256 Merkle integrity."),
        (6, "04 · STORAGE", "SQLite + object adapter", "SQLite stores metadata and wrapped keys. Local simulation or configured S3 stores encrypted bytes."),
    ]
    for index, kicker, title, copy in nodes:
        with node_cols[index]:
            st.markdown(f"<div class='arch-node'><div class='arch-kicker'>{kicker}</div><div class='arch-title'>{title}</div><div class='arch-copy'>{copy}</div></div>", unsafe_allow_html=True)
    for arrow_index in (1, 3, 5):
        with node_cols[arrow_index]:
            st.markdown("<div class='arch-arrow'>→</div>", unsafe_allow_html=True)

    st.markdown("#### Cryptographic responsibilities")
    primitive_cols = st.columns(4, gap="medium")
    for col, heading, body in zip(primitive_cols,
        ["File confidentiality", "Hybrid key exchange", "Authenticity", "Tamper evidence"],
        ["A fresh DEK encrypts each file version with AES-256-GCM; metadata is authenticated as AAD.",
         "Ephemeral X25519 and ML-KEM-768 secrets feed HKDF-SHA-256 for recipient-specific DEK envelopes.",
         "SLH-DSA signs file metadata and collection roots; public-key certificates are checked before sharing.",
         "SHA-256 content digests, signed snapshots, and block commitments support integrity checks."]):
        with col:
            with st.container(border=True):
                st.markdown(f"**{heading}**")
                st.caption(body)

    st.markdown("#### Upload and sharing path")
    flow = st.columns(3, gap="medium")
    flow_steps = [
        ("1 · Encrypt and store", "The app hashes and signs metadata, creates a new DEK, encrypts the bytes, and persists ciphertext plus version records."),
        ("2 · Grant recipient access", "The owner checks recipient keys and establishes the hybrid X25519 + ML-KEM-768 envelope."),
        ("3 · Verify before release", "The app checks authorization, freshness, signatures, Merkle proofs, AEAD, and digest before download."),
    ]
    for col, (heading, body) in zip(flow, flow_steps):
        with col:
            with st.container(border=True):
                st.markdown(f"**{heading}**")
                st.write(body)

    with st.expander("Trust boundaries and research limitations"):
        st.markdown("""
        - **Browser to app:** Streamlit handles login and file bytes in the running process. This demo does not configure production TLS, rate limiting, or hardened session storage.
        - **App to storage:** the local administrator controls SQLite, objects, and default checkpoints. Separate the checkpoint for stronger rollback detection.
        - **Recipient boundary:** a recipient can retain plaintext after a successful download; revocation cannot erase prior copies.
        - **Algorithm boundary:** ML-KEM and SLH-DSA are standardized, while this application and package combination are not independently audited or validated for compliance.
        """)

elif page == "Trust authority":
    root_path = trust_root_path()
    trust_dir = root_path.parent
    st.markdown("The trust authority is a separate offline administration workflow. Its encrypted SLH-DSA private key is held in a protected file and is never placed in the user database or displayed here.")
    st.code("python -m security.trust_authority init --directory data/trust\n"
            "python -m security.trust_authority init-revocations --directory data/trust  # for older authority directories only\n"
            "python -m security.trust_authority issue --directory data/trust --subject-type storage-service --subject-id local-storage-v1 --public-key-hex <hex> --algorithm 'SLH-DSA-SHA2-128f (FIPS 205)' > certificate.json\n"
            "python -m security.trust_authority verify --directory data/trust --certificate certificate.json\n"
            "python -m security.trust_authority revoke --directory data/trust --certificate certificate.json")
    if root_path.is_file():
        try:
            root_document = json.loads(root_path.read_text(encoding="utf-8"))
            if not isinstance(root_document, dict):
                raise ValueError("Invalid trust root document")
            root_valid = verify_root(root_document)
            root_public = bytes.fromhex(root_document["public_key"])
            st.success("Trust root self-signature is valid." if root_valid else "Trust root is invalid.")
            st.code(f"Root ID: {root_document.get('root_id')}\nAlgorithm: {root_document.get('algorithm')}\n"
                    f"Public key SHA-256: {hashlib.sha256(root_public).hexdigest()}\n"
                    f"Root file: {root_path}")
            st.caption("Verify this root fingerprint through a separate trusted channel before relying on certificates.")
            st.download_button("Export trust root", json.dumps(root_document, sort_keys=True, indent=2),
                               file_name="trust-root.json", mime="application/json")
            revocation_path = revocation_list_path()
            revocations = None
            revocation_read_error = False
            try:
                if revocation_path.is_file():
                    revocations = json.loads(revocation_path.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                revocation_read_error = True
            revocations_valid = bool(
                root_valid and revocations is not None and
                verify_revocation_list(revocations, root_document)
            )
            if revocation_read_error:
                st.error("The configured revocation list could not be read. Certificate verification is blocked.")
            elif revocations_valid:
                st.success(f"Signed revocation list is valid · {len(revocations['revocations'])} revoked certificate(s).")
                st.caption(f"Revocation list: {revocation_path}")
                st.download_button("Export signed revocation list",
                    json.dumps(revocations, sort_keys=True, indent=2),
                    file_name="revocations.json", mime="application/json")
            else:
                st.error("A valid signed revocation list is required before certificates can be trusted.")
            upload = st.file_uploader("Verify an authority-issued certificate", type=["json"], key="trust_cert_upload")
            if upload:
                try:
                    cert = json.loads(upload.getvalue())
                    if not isinstance(cert, dict):
                        raise ValueError("Invalid certificate document")
                    valid = (root_valid and revocations_valid and
                             verify_certificate(cert, root_document, revocations))
                    st.success("Certificate signature, algorithm, validity, root, and revocation checks passed." if valid
                               else "Certificate is invalid, expired, unsupported, or revoked.")
                    st.json({key: cert.get(key) for key in ("certificate_id", "subject_type", "subject_id",
                        "algorithm", "protocol_version", "not_before", "not_after", "root_fingerprint_sha256")})
                    if valid and st.button("Add verified certificate to local catalog"):
                        with conn:
                            conn.execute("""INSERT OR REPLACE INTO trust_certificates
                              (certificate_id,subject_type,subject_id,algorithm,protocol_version,certificate_json,revoked_at,created_at)
                              VALUES(?,?,?,?,?,?,NULL,?)""", (cert["certificate_id"], cert["subject_type"],
                              cert["subject_id"], cert["algorithm"], cert["protocol_version"],
                              json.dumps(cert, sort_keys=True), now_iso()))
                        st.success("Verified certificate added to the local catalog.")
                except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                    st.error("Certificate file is not valid JSON in the supported format.")
            st.subheader("Offline certificate request")
            account_keys = {}
            for key in conn.execute("""SELECT key_id,purpose,algorithm,version,public_key
              FROM cryptographic_keys WHERE user_id=? AND active=1""", (user_id,)).fetchall():
                account_keys[f"{key['purpose']} v{key['version']} · {key['key_id'][:8]}"] = dict(key)
            for key in conn.execute("""SELECT key_id,algorithm,version,public_key
              FROM hybrid_x25519_keys WHERE user_id=? AND active=1""", (user_id,)).fetchall():
                account_keys[f"x25519 v{key['version']} · {key['key_id'][:8]}"] = {
                    **dict(key), "purpose": "x25519"}
            with st.form("trust_request_form"):
                subject_type = st.selectbox("Certificate subject type", [
                    "storage-service", "key-management-service", "verification-service",
                    "account-signature-key", "account-kem-key", "account-x25519-key"])
                account_purpose = {"account-signature-key": "signature",
                    "account-kem-key": "kem", "account-x25519-key": "x25519"}.get(subject_type)
                if account_purpose:
                    eligible = {label: row for label, row in account_keys.items()
                                if row["purpose"] == account_purpose}
                    key_label = st.selectbox("Active account key to certify", list(eligible) or ["No active matching key"])
                    account_key = eligible.get(key_label)
                    subject_id = account_key["key_id"] if account_key else ""
                    algorithm = account_key["algorithm"] if account_key else ""
                    public_bytes = bytes(account_key["public_key"]) if account_key else b""
                    st.caption(f"Account key ID: {subject_id or 'unavailable'}")
                else:
                    subject_id = st.text_input("Service identifier", value="local-service-v1")
                    algorithm = st.selectbox("Public-key algorithm", [SIGNATURE_ALGORITHM, KEM_ALGORITHM, "X25519"])
                    public_hex = st.text_input("Service public key (hexadecimal)")
                    public_bytes = b""
                days = st.number_input("Certificate validity in days", min_value=1, max_value=3650, value=365)
                build_request = st.form_submit_button("Prepare offline issuance command",
                    disabled=bool(account_purpose and not account_key))
            if build_request:
                try:
                    if not account_purpose:
                        public_bytes = bytes.fromhex(public_hex.strip())
                    if not subject_id.strip() or not public_bytes:
                        raise ValueError
                    command = (f"python -m security.trust_authority issue --directory {shlex.quote(str(trust_dir))} "
                               f"--subject-type {shlex.quote(subject_type)} --subject-id {shlex.quote(subject_id.strip())} "
                               f"--algorithm {shlex.quote(algorithm)} --validity-days {int(days)} "
                               f"--public-key-hex {public_bytes.hex()} > certificate.json")
                    st.code(command)
                    st.info("Run this on the offline administration device after verifying the key request. The authority passphrase is prompted interactively.")
                except ValueError:
                    st.error("Enter a valid non-empty hexadecimal public key.")
            catalog = conn.execute("SELECT certificate_json,created_at FROM trust_certificates ORDER BY created_at DESC").fetchall()
            if catalog:
                st.subheader("Imported trust certificates")
                catalog_view = []
                for row in catalog:
                    try:
                        item = json.loads(row["certificate_json"])
                        if not isinstance(item, dict):
                            raise ValueError("Invalid certificate record")
                        item_valid = (revocations_valid and
                                      verify_certificate(item, root_document, revocations))
                        catalog_view.append({"certificate_id": item.get("certificate_id"),
                            "subject_type": item.get("subject_type"), "subject_id": item.get("subject_id"),
                            "algorithm": item.get("algorithm"), "protocol_version": item.get("protocol_version"),
                            "status": "Valid" if item_valid else "Invalid, expired, or revoked",
                            "imported_at": row["created_at"]})
                    except (ValueError, TypeError, json.JSONDecodeError):
                        catalog_view.append({"status": "Invalid certificate record", "imported_at": row["created_at"]})
                st.dataframe(catalog_view, width="stretch", hide_index=True)
            st.info("To enforce authority-issued account-key certificates in uploads, shares, and downloads, set PQCS_REQUIRE_AUTHORITY_CERTS=1 and set PQCS_TRUST_ROOT_FINGERPRINT to the fingerprint verified out of band. Strict mode requires a pinned root, a valid signed revocation list, and valid, unrevoked certificates for account keys.")
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
            st.error("Trust root files could not be read safely.")
    else:
        st.info(f"No trust root is initialized. Run the offline initialization command; its private key file will be created under {trust_dir} with restrictive file permissions.")

elif page == "Secure upload":
    st.markdown("Each upload is hashed, signed, encrypted, and added to the signed integrity collection. Here are the algorithms used at each step.")
    render_crypto_method_cards([
        ("Encrypt file contents", "AES-256-GCM", "A fresh 32-byte data-encryption key (DEK) encrypts each file version."),
        ("Protect the DEK", "X25519 + ML-KEM-768 → HKDF-SHA-256", "Both shared secrets derive a 32-byte wrapping key; AES-256-GCM wraps the DEK."),
        ("Sign and verify integrity", "SHA-256 + SLH-DSA + Merkle", "SHA-256 fingerprints the content; SLH-DSA signs metadata and the collection root."),
    ])
    st.caption("X25519 and ML-KEM-768 establish the wrapping key. AES-256-GCM encrypts the actual file bytes.")
    limit_row = conn.execute("SELECT setting_value FROM settings WHERE setting_key='upload_limit_mib'").fetchone()
    upload_limit = int(limit_row[0]) if limit_row else MAX_UPLOAD_BYTES // (1024 * 1024)
    with st.form("upload_form", clear_on_submit=True):
        item = st.file_uploader("Choose any document or binary file", help=f"Maximum size: {upload_limit} MiB")
        submit = st.form_submit_button("Encrypt and store", type="primary")
    if submit:
        if not item:
            st.warning("Choose a file first.")
        elif item.size > upload_limit * 1024 * 1024:
            st.error(f"This file exceeds the current {upload_limit} MiB upload limit.")
        else:
            try:
                file_bytes = item.getvalue()
                file_id, version = run_crypto_operation(
                    "Encrypting and storing your file", SECURE_UPLOAD_PIPELINE,
                    lambda progress: upload_file(
                        conn, user_id, kek, item.name, file_bytes,
                        item.type or "application/octet-stream", STORAGE_BACKEND,
                        progress_callback=progress,
                    ),
                )
                st.success(f"Encrypted {item.name} as version {version}. File ID: {file_id}")
            except Exception as exc:
                toast_error(exc)
    st.caption("Only encrypted object bytes are persisted through the configured storage adapter. Uploads are capped at 50 MiB in the service layer.")

elif page == "My storage":
    st.info("Verified download: SLH-DSA and Merkle checks → hybrid X25519 + ML-KEM-768 DEK recovery → AES-256-GCM decryption → SHA-256 content check.")
    with st.expander("How decryption and verification work"):
        render_crypto_method_cards([
            ("Verify before release", "SLH-DSA + SHA-256 Merkle proof", "The file metadata signature, signed root, and inclusion proof must validate."),
            ("Recover the DEK", "X25519 + ML-KEM-768 → HKDF-SHA-256", "Decapsulation derives the wrapping key, which authenticates and unwraps the DEK."),
            ("Decrypt file contents", "AES-256-GCM", "The DEK decrypts and authenticates the stored ciphertext and metadata."),
            ("Check plaintext", "SHA-256", "The plaintext digest must match the signed file version record."),
        ])
    if notice := st.session_state.pop("restore_notice", None):
        st.success(notice)
    rows = list_files(conn, user_id)
    query = st.text_input("Search files", placeholder="Filter by filename or SHA-256")
    if query.strip():
        needle = query.casefold()
        rows = [r for r in rows if needle in r["filename"].casefold() or needle in r["sha256"].casefold()]
    if not rows:
        st.session_state.pop("historical_download_payload", None)
        st.info("No files are available to this account yet.")
    else:
        st.dataframe([{"File":r["filename"], "Owner":"you" if r["is_owner"] else r["owner_id"][:8],
                       "Version":r["current_version"], "Size":fmt_bytes(r["size_bytes"]),
                       "SHA-256":r["sha256"], "Updated":r["updated_at"][:19]} for r in rows],
                     width="stretch", hide_index=True)
        options = file_options(rows)
        label = st.selectbox("Choose an object", list(options), key="storage_select")
        selected = next(r for r in rows if r["file_id"] == options[label])
        col1, col2 = st.columns([1,1])
        with col1:
            if st.button("Verify and prepare download", type="primary"):
                try:
                    content, checks, meta = run_crypto_operation(
                        "Verifying and decrypting your file", SECURE_DOWNLOAD_PIPELINE,
                        lambda progress: download_verified(
                            conn, user_id, kek, options[label], STORAGE_BACKEND,
                            progress_callback=progress,
                        ),
                    )
                    st.session_state.download_payload = (content, checks, meta)
                except Exception as exc:
                    st.session_state.pop("download_payload", None)
                    toast_error(exc)
        payload = st.session_state.get("download_payload")
        if payload and payload[2]["filename"] == label.split(" · v")[0]:
            content, checks, meta = payload
            st.success("All integrity checks passed. Plaintext is ready for download.")
            st.download_button("Download verified file", content, file_name=meta["filename"], mime=meta["content_type"], type="primary")
            st.caption("✓ " + " · ✓ ".join(checks.keys()))
        with col2:
            if selected["is_owner"] and st.button("Delete object", type="secondary"):
                try:
                    delete_file(conn, user_id, kek, options[label], STORAGE_BACKEND)
                    st.session_state.pop("download_payload", None)
                    st.session_state.pop("historical_download_payload", None)
                    st.success("Object and stored ciphertext versions deleted.")
                    st.rerun()
                except Exception as exc:
                    toast_error(exc)

        if selected["is_owner"]:
            current_suite = conn.execute("""SELECT metadata_version,protocol_version,algorithm_suite
              FROM file_versions WHERE file_id=? AND version=?""",
              (selected["file_id"], selected["current_version"])).fetchone()
            is_current_suite = bool(current_suite and current_suite["metadata_version"] == 2 and
                current_suite["protocol_version"] == 2 and
                current_suite["algorithm_suite"] == "X25519+ML-KEM-768+HKDF-SHA-256+AES-256-GCM")
            with st.expander("Cryptographic suite migration", expanded=False):
                st.caption("Upgrading a legacy object verifies its current version, then appends a newly encrypted version with the active suite. The original signed ciphertext remains in history.")
                st.code(f"Metadata version: {current_suite['metadata_version'] if current_suite else 'missing'}\n"
                        f"Protocol version: {current_suite['protocol_version'] if current_suite else 'missing'}\n"
                        f"Suite: {current_suite['algorithm_suite'] if current_suite else 'missing'}")
                if st.button("Upgrade current object to the active suite", disabled=is_current_suite,
                             key=f"suite_migrate_{selected['file_id']}"):
                    try:
                        new_version = migrate_file_crypto_suite(conn, user_id, kek,
                            selected["file_id"], STORAGE_BACKEND)
                        st.success(f"Suite migration completed as version {new_version}; previous versions remain available.")
                        st.rerun()
                    except Exception as exc:
                        toast_error(exc)

        with st.expander("Version history & recovery", expanded=False):
            try:
                versions = list_file_versions(conn, user_id, selected["file_id"])
                st.markdown("Each version keeps its signed metadata and encrypted object. Historical downloads are checked against the signed Merkle snapshot that contains that version.")
                st.dataframe([{"Version": row["version"],
                               "Status": "Current" if row["is_current"] else "Historical",
                               "Created": row["created_at"][:19],
                               "Name": row["filename"],
                               "Size": fmt_bytes(row["size_bytes"]),
                               "SHA-256": row["sha256"][:18] + "…",
                               "Key available": "Yes" if row["has_envelope"] else "No"}
                              for row in versions], width="stretch", hide_index=True)
                st.caption("Only versions marked Yes in Key available can be decrypted by this account.")
                decryptable = [row for row in versions if row["has_envelope"]]
                if not decryptable:
                    st.info("No version has a key envelope available to this account.")
                else:
                    version_labels = {f"v{row['version']} · {row['created_at'][:19]} · {row['filename']}": row
                                      for row in decryptable}
                    version_label = st.selectbox("Choose a version", list(version_labels),
                                                 key=f"history_version_select_{selected['file_id']}")
                    chosen_version = version_labels[version_label]
                    history_col1, history_col2 = st.columns([1, 1])
                    with history_col1:
                        if st.button("Verify and prepare version", type="primary", key="history_verify"):
                            try:
                                content, checks, meta = run_crypto_operation(
                                    "Verifying and decrypting the selected version", SECURE_DOWNLOAD_PIPELINE,
                                    lambda progress: download_version_verified(
                                        conn, user_id, kek, selected["file_id"], chosen_version["version"],
                                        STORAGE_BACKEND, progress_callback=progress,
                                    ),
                                )
                                st.session_state.historical_download_payload = {
                                    "file_id": selected["file_id"], "version": chosen_version["version"],
                                    "content": content, "checks": checks, "meta": meta}
                            except Exception as exc:
                                st.session_state.pop("historical_download_payload", None)
                                toast_error(exc)
                    if selected["is_owner"]:
                        with history_col2:
                            if st.button("Restore as new current version", type="secondary",
                                         key="history_restore", disabled=bool(chosen_version["is_current"])):
                                try:
                                    restore_pipeline = ["Verify and decrypt old version", *SECURE_UPLOAD_PIPELINE]
                                    restored = run_crypto_operation(
                                        "Restoring as a newly encrypted version", restore_pipeline,
                                        lambda progress: restore_version(
                                            conn, user_id, kek, selected["file_id"],
                                            chosen_version["version"], STORAGE_BACKEND,
                                            progress_callback=progress,
                                        ),
                                    )
                                    st.session_state.pop("historical_download_payload", None)
                                    st.session_state.pop("download_payload", None)
                                    st.session_state["restore_notice"] = (
                                        f"Restored as version {restored}. Earlier signed versions remain in the history.")
                                    st.rerun()
                                except Exception as exc:
                                    toast_error(exc)
                    history_payload = st.session_state.get("historical_download_payload")
                    if (history_payload and (history_payload["file_id"] != selected["file_id"] or
                            history_payload["version"] != chosen_version["version"])):
                        st.session_state.pop("historical_download_payload", None)
                        history_payload = None
                    if (history_payload and history_payload["file_id"] == selected["file_id"] and
                            history_payload["version"] == chosen_version["version"]):
                        meta = history_payload["meta"]
                        st.success(f"Version {meta['version']} passed signature, Merkle, authenticated decryption, and SHA-256 checks.")
                        st.download_button("Download verified historical version", history_payload["content"],
                                           file_name=meta["filename"], mime=meta["content_type"],
                                           key=f"history-download-{selected['file_id']}-{meta['version']}")
                        passed = [name for name, value in history_payload["checks"].items() if value is True]
                        st.caption("✓ " + " · ✓ ".join(passed))
                    st.caption("Restoring appends a fresh encrypted and signed version; it does not rewrite or erase the original history.")
            except Exception as exc:
                toast_error(exc)

elif page == "Shared with me":
    st.markdown("Review incoming access grants and download active files only after signature, ciphertext, digest, and Merkle checks pass.")
    received = [dict(row) for row in list_received_shares(conn, user_id)]
    active_received = [row for row in received if row["status"] == "Active"]
    status_cols = st.columns(4)
    status_cols[0].metric("Active grants", len(active_received), delta_color="off")
    status_cols[1].metric("Expired", sum(row["status"] == "Expired" for row in received), delta_color="off")
    status_cols[2].metric("Revoked", sum(row["status"] == "Revoked" for row in received), delta_color="off")
    status_cols[3].metric("File deleted", sum(row["status"] == "Deleted" for row in received), delta_color="off")

    if not received:
        st.info("No files have been shared with this account yet. Ask an owner to add your username to a secure share.")
    else:
        filter_col, search_col = st.columns([.8, 1.2])
        status_filter = filter_col.selectbox("Grant status", ["All", "Active", "Expired", "Revoked", "Deleted"])
        share_search = search_col.text_input("Search incoming shares", placeholder="Filename or owner")
        visible_shares = received if status_filter == "All" else [row for row in received if row["status"] == status_filter]
        if share_search.strip():
            needle = share_search.casefold()
            visible_shares = [row for row in visible_shares
                              if needle in row["filename"].casefold() or needle in row["owner_username"].casefold()]
        st.dataframe([{"File": row["filename"], "Shared by": row["owner_username"], "Status": row["status"],
                       "Version": row["current_version"], "Size": fmt_bytes(row["size_bytes"] or 0),
                       "Granted": row["granted_at"][:19], "Expires": (row["expires_at"] or "No expiry")[:19],
                       "SHA-256": (row["sha256"] or "")[:20] + "…"} for row in visible_shares],
                     width="stretch", hide_index=True)

        downloadable_shares = [row for row in visible_shares if row["status"] == "Active"]
        if downloadable_shares:
            active_options = {f"{row['filename']} · from {row['owner_username']} · v{row['current_version']}": row
                              for row in downloadable_shares}
            selected_label = st.selectbox("Choose an active shared file", list(active_options), key="received_share_select")
            selected_share = active_options[selected_label]
            if st.button("Verify and prepare download", type="primary"):
                st.session_state.pop("received_share_payload", None)
                try:
                    content, checks, meta = run_crypto_operation(
                        "Verifying a shared file", SECURE_DOWNLOAD_PIPELINE,
                        lambda progress: download_verified(
                            conn, user_id, kek, selected_share["file_id"], STORAGE_BACKEND,
                            progress_callback=progress,
                        ),
                    )
                    st.session_state.received_share_payload = (selected_share["file_id"], content, checks, meta)
                except Exception as exc:
                    toast_error(exc)
            payload = st.session_state.get("received_share_payload")
            if payload and payload[0] == selected_share["file_id"]:
                _, content, checks, meta = payload
                st.success(f"Integrity checks passed for {meta['filename']} · version {meta['version']}.")
                st.download_button("Download verified file", content, file_name=meta["filename"],
                                   mime=meta["content_type"], type="primary")
                st.caption("✓ " + " · ✓ ".join(checks.keys()))
        elif active_received:
            st.info("The current filters hide your active shares. Clear the search or choose Active to prepare a download.")
        else:
            st.info("There are no active grants to download. Expired and revoked entries remain visible for your records.")

elif page == "Signature verification":
    rows = list_files(conn, user_id)
    if not rows:
        st.info("Upload or receive a shared object to verify it.")
    else:
        options = file_options(rows)
        label = st.selectbox("Signed file", list(options), key="sig_select")
        st.caption("Verification checks the original SHA-256 content digest and the domain-separated SLH-DSA signature over file identity, owner, version, name, media type, size, and digest.")
        if st.button("Run signature and integrity verification", type="primary"):
            try:
                _, checks, meta = run_crypto_operation(
                    "Verifying the signed file and its contents", SECURE_DOWNLOAD_PIPELINE,
                    lambda progress: download_verified(
                        conn, user_id, kek, options[label], STORAGE_BACKEND,
                        progress_callback=progress,
                    ),
                )
                st.success(f"Signature is valid for {meta['filename']} · version {meta['version']}.")
                for name, passed in checks.items():
                    st.write(f"{'✅' if passed else '❌'} {name}")
            except Exception as exc:
                toast_error(exc)

elif page == "Merkle integrity":
    rows = list_files(conn, user_id)
    owner_ids = sorted({r["owner_id"] for r in rows})
    if not owner_ids:
        st.info("No collection is available yet.")
    else:
        owner_labels = {conn.execute("SELECT username FROM users WHERE user_id=?", (oid,)).fetchone()[0]:oid for oid in owner_ids}
        owner_name = st.selectbox("Collection", list(owner_labels), key="merkle_owner")
        owner_id = owner_labels[owner_name]
        root = conn.execute("SELECT * FROM merkle_roots WHERE collection_id=? ORDER BY epoch DESC LIMIT 1", (owner_id,)).fetchone()
        if root:
            c1,c2,c3=st.columns(3); c1.metric("Epoch",root["epoch"]); c2.metric("Current leaves",root["leaf_count"]); c3.metric("Root signature", "SLH-DSA")
            st.code(root["root_hash"], language=None)
            root_key = conn.execute("SELECT public_key FROM cryptographic_keys WHERE key_id=?",(root["signature_key_id"],)).fetchone()
            from services.file_service import _root_message
            from crypto_core.pqc import verify
            valid = bool(root_key and verify_public_key_certificate(conn,root["signature_key_id"]) and verify(
                root_key[0], _root_message(owner_id, root["epoch"], root["root_hash"], root["leaf_count"],
                    snapshot_version=root["snapshot_version"],
                    created_at=root["created_at"] if root["snapshot_version"] >= 2 else None,
                    previous_root_hash=root["previous_root_hash"], algorithm=root["algorithm"],
                    signature_algorithm=root["signature_algorithm"]), root["signature"]))
            st.success("Collection root signature is valid." if valid else "Collection root signature is INVALID.") if valid else st.error("Collection root signature is INVALID.")
            owned_rows = [r for r in rows if r["owner_id"] == owner_id]
            if owned_rows:
                choices=file_options(owned_rows); selected=st.selectbox("Verify a current inclusion proof",list(choices),key="proof_select")
                if st.button("Verify file signature, root, and proof",type="primary"):
                    try:
                        _,checks,meta=run_crypto_operation(
                            "Verifying the signed Merkle collection", SECURE_DOWNLOAD_PIPELINE,
                            lambda progress: download_verified(
                                conn,user_id,kek,choices[selected],STORAGE_BACKEND,
                                progress_callback=progress,
                            ),
                        )
                        st.success(f"Inclusion proof is valid for {meta['filename']}.")
                        st.json(checks)
                    except Exception as exc: toast_error(exc)
            snapshots = conn.execute("""SELECT epoch,root_hash,leaf_count,created_at,snapshot_version
              FROM merkle_roots WHERE collection_id=? ORDER BY epoch""", (owner_id,)).fetchall()
            st.subheader("Signed snapshot history")
            st.dataframe([dict(item) for item in snapshots], width="stretch", hide_index=True)
            if len(snapshots) >= 2:
                old_epochs = [item["epoch"] for item in snapshots[:-1]]
                from_epoch = st.selectbox("Earlier snapshot epoch", old_epochs, key=f"consistency_from_{owner_id}")
                latest_epoch = snapshots[-1]["epoch"]
                if st.button("Generate and verify snapshot consistency proof", key=f"consistency_{owner_id}"):
                    try:
                        st.session_state[f"consistency_report_{owner_id}"] = create_snapshot_consistency_proof(
                            conn, owner_id, int(from_epoch), int(latest_epoch))
                    except Exception as exc:
                        st.session_state.pop(f"consistency_report_{owner_id}", None)
                        toast_error(exc)
                report = st.session_state.get(f"consistency_report_{owner_id}")
                if report and report["old_epoch"] == from_epoch and report["new_epoch"] == latest_epoch:
                    if verify_snapshot_consistency_report(report):
                        st.success(f"Append-only consistency verified from epoch {from_epoch} to {latest_epoch}.")
                    else:
                        st.error("Snapshot consistency proof is invalid.")
                    st.json(report)
                    st.caption("This proves the signed snapshot log grew consistently. It does not claim that mutable file collections themselves are append-only.")
        else:
            st.info("No signed root has been created for this collection.")
    st.markdown("For **n** current file records, the owner signs one Merkle root per collection epoch. A client verifies one file with its SHA-256 leaf, an O(log n) sibling path, and the root signature.")

elif page == "Probabilistic auditing":
    st.markdown("Audits sample encrypted storage blocks and verify them against an SLH-DSA-signed SHA-256 commitment tree. This is a randomized storage audit, separate from the file collection inclusion proof.")
    rows = list_files(conn, user_id)
    choices = file_options(rows)
    if not choices:
        st.info("Upload or receive a shared object before running a storage audit.")
    else:
        selected_label = st.selectbox("Object to audit", list(choices), key="storage_audit_object")
        selected_file = choices[selected_label]
        versions = list_file_versions(conn, user_id, selected_file)
        version_labels = {f"v{item['version']} · {item['size_bytes']:,} bytes": item["version"] for item in versions}
        selected_version_label = st.selectbox("Object version", list(version_labels), key="storage_audit_version")
        selected_version = version_labels[selected_version_label]
        audit_manifest = conn.execute("""SELECT block_count FROM storage_audit_manifests
          WHERE file_id=? AND version=?""", (selected_file, selected_version)).fetchone()
        selected_block_count = int(audit_manifest["block_count"]) if audit_manifest else 0
        controls = st.columns(4)
        sample_count = controls[0].selectbox("Sampled blocks", RESEARCH_SAMPLE_COUNTS, index=0)
        reproducible = controls[1].checkbox("Use fixed seed", value=False)
        seed = controls[2].number_input("Seed", min_value=0, max_value=2147483647, value=7, disabled=not reproducible)
        assumed_corrupt = controls[3].number_input("Assumed corrupt blocks", min_value=0,
            max_value=selected_block_count, value=0,
            help="This limit comes from the selected version's signed manifest.")
        if not audit_manifest:
            st.warning("This version has no signed storage-audit manifest. Re-upload it as a new version to create an auditable commitment tree.")
        if st.button("Audit sampled storage blocks", type="primary", disabled=not audit_manifest):
            try:
                report = audit_object(conn, selected_file, selected_version, STORAGE_BACKEND,
                    sample_count=int(sample_count), seed=int(seed) if reproducible else None,
                    actor_id=user_id, assumed_corrupted_blocks=int(assumed_corrupt))
                st.session_state.storage_audit_report = report
            except Exception as exc:
                toast_error(exc)
        report = st.session_state.get("storage_audit_report")
        if report and report["file_id"] == selected_file and report["version"] == selected_version:
            (st.error if report["detected"] else st.success)(
                f"Audit {'detected a storage problem' if report['detected'] else 'passed'} · "
                f"{report['sampled_blocks']} blocks · {report['audit_time_ms']:.2f} ms")
            st.json(report)
        st.subheader("Repeatable sampling experiment")
        st.caption("The experiment below uses a synthetic block population. It does not change stored objects. Each trial selects corrupted positions and sampled positions uniformly without replacement, using the explicit research seed.")
        exp_cols = st.columns(4)
        population = exp_cols[0].number_input("Population blocks", min_value=1, max_value=1000000, value=10000, step=100)
        corruptions = exp_cols[1].number_input("Corrupted blocks", min_value=0, max_value=1000000, value=100, step=10)
        trials = exp_cols[2].number_input("Independent trials", min_value=1, max_value=10000, value=100, step=10)
        experiment_seed = exp_cols[3].number_input("Fixed experiment seed", min_value=0, max_value=2147483647, value=2026)
        if corruptions > population:
            st.error("Corrupted blocks cannot exceed the population.")
        elif st.button("Run sampling study", disabled=corruptions > population):
            try:
                results = run_sampling_experiments(int(population), int(corruptions),
                    trials=int(trials), seed=int(experiment_seed), sample_counts=RESEARCH_SAMPLE_COUNTS)
                config = {"population_blocks": int(population), "corrupted_blocks": int(corruptions),
                          "trials": int(trials), "seed": int(experiment_seed),
                          "sample_counts": list(RESEARCH_SAMPLE_COUNTS)}
                study = {"config": config, "environment": {"python": __import__("platform").python_version()},
                         "results": results}
                with conn:
                    conn.execute("""INSERT INTO research_experiments
                      (experiment_id,experiment_type,config_json,results_json,environment_json,created_at)
                      VALUES(?,?,?,?,?,?)""", (secrets.token_hex(16), "probabilistic_audit",
                      json.dumps(config, sort_keys=True), json.dumps(results, sort_keys=True),
                      json.dumps(study["environment"], sort_keys=True), now_iso()))
                st.session_state.prob_audit_experiment = study
            except Exception as exc:
                toast_error(exc)
        study = st.session_state.get("prob_audit_experiment")
        if study:
            st.dataframe(study["results"], width="stretch", hide_index=True)
            probability_fig = px.line(
                study["results"], x="sampled_blocks",
                y=["theoretical_detection_probability", "empirical_detection_probability"],
                markers=True, title="Theoretical and measured detection probability",
                labels={"sampled_blocks": "Blocks sampled", "value": "Detection probability",
                        "variable": "Estimate"},
            )
            probability_fig.update_yaxes(range=[0, 1], tickformat=".0%")
            probability_fig.update_layout(template=CHART_TEMPLATE,
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(probability_fig, width="stretch")
            csv_buffer = io.StringIO()
            writer = csv.DictWriter(csv_buffer, fieldnames=list(study["results"][0].keys()))
            writer.writeheader(); writer.writerows(study["results"])
            st.download_button("Export audit experiment CSV", csv_buffer.getvalue(),
                file_name="probabilistic_audit_experiment.csv", mime="text/csv")
            st.caption("Theoretical probability uses 1 − C(N−c,k)/C(N,k), calculated with stable log arithmetic. Empirical probability varies with the selected trial count and seed. A 460-block sample does not imply a fixed 99% detection rate; the probability depends on the population and assumed corruption count.")
        history = conn.execute("SELECT created_at,file_id,version,requested_samples,sampled_blocks,corrupted_blocks,audit_json FROM storage_audits WHERE actor_id=? ORDER BY created_at DESC LIMIT 50", (user_id,)).fetchall()
        st.subheader("Recent storage audit reports")
        st.dataframe([dict(item) for item in history], width="stretch", hide_index=True) if history else st.caption("No storage audits have been recorded yet.")

elif page == "Key management":
    st.markdown("Secret keys are encrypted in SQLite with a key derived from your account password. The password-derived key exists only in this signed-in Streamlit session.")
    for purpose, algorithm in [("signature",SIGNATURE_ALGORITHM),("kem",KEM_ALGORITHM)]:
        active = active_key(conn,user_id,purpose)
        st.markdown(f"#### {algorithm}")
        st.code(f"Active key ID: {active['key_id']}\nVersion: {active['version']}\nPublic-key SHA-256: {hashlib.sha256(active['public_key']).hexdigest()}\nCertificate chain: {'valid' if verify_public_key_certificate(conn,active['key_id']) else 'INVALID'}")
    x_key = active_x25519_key(conn, user_id)
    st.markdown("#### X25519")
    st.code(f"Active key ID: {x_key['key_id']}\nVersion: {x_key['version']}\nPublic-key SHA-256: {hashlib.sha256(x_key['public_key']).hexdigest()}\nCertificate chain: {'valid' if verify_x25519_key_certificate(conn,x_key['key_id']) else 'INVALID'}")
    key_rows=conn.execute("SELECT purpose,algorithm,version,active,created_at,key_id FROM cryptographic_keys WHERE user_id=? ORDER BY created_at DESC",(user_id,)).fetchall()
    st.dataframe([dict(k) for k in key_rows],width="stretch",hide_index=True)
    st.warning("Rotating signature keys cross-signs the new key with the prior key. Existing files retain their historical signature key references.")
    if st.button("Rotate SLH-DSA, ML-KEM, and X25519 keys",type="primary"):
        try:
            ids=rotate_keys(conn,user_id,kek)
            audit(conn,user_id,"keys.rotate","success","user",user_id,{"signature_key_id":ids[0],"kem_key_id":ids[1]})
            st.success("New key versions created and certified.")
            st.rerun()
        except Exception as exc: toast_error(exc)

elif page == "Secure sharing":
    rows=list_files(conn,user_id); owned=[r for r in rows if r["is_owner"]]
    if not owned:
        st.info("Only files you own can be shared. Upload a file first.")
    else:
        options=file_options(owned); label=st.selectbox("File to share",list(options),key="share_file")
        other_users=conn.execute("SELECT user_id,username FROM users WHERE user_id<>? AND disabled=0 ORDER BY username",(user_id,)).fetchall()
        with st.form("share_form"):
            recipient=st.selectbox("Registered recipient",[r["username"] for r in other_users] or ["No other accounts"])
            expires=st.checkbox("Set an expiry time")
            expiry_date=st.date_input("Expiry date (UTC)",key="share_expiry") if expires else None
            submit=st.form_submit_button("Create authenticated share",type="primary",disabled=not other_users)
        if submit and other_users:
            try:
                expires_at=datetime.combine(expiry_date,time(23,59),timezone.utc).isoformat() if expiry_date else None
                share_id=grant_share(conn,user_id,kek,options[label],recipient,expires_at)
                st.success(f"Share created with the X25519 + ML-KEM-768 hybrid envelope. Ref: {share_id[:8]}")
                st.rerun()
            except Exception as exc: toast_error(exc)
        shares=list_active_shares(conn,user_id,options[label])
        st.subheader("Access grants")
        if shares:
            for share in shares:
                cols=st.columns([1.2,1,1,1,.7])
                cols[0].write(f"**{share['username']}**")
                cols[1].write("Revoked" if share["revoked_at"] else "Active")
                cols[2].write((share["expires_at"] or "No expiry")[:19])
                cols[3].write(share["created_at"][:19])
                if not share["revoked_at"] and cols[4].button("Revoke",key=f"revoke_{share['share_id']}"):
                    try:
                        version=revoke_share(conn,user_id,kek,options[label],share["recipient_id"],STORAGE_BACKEND)
                        st.success(f"Share revoked; current version re-encrypted as v{version} with a fresh DEK.")
                        st.rerun()
                    except Exception as exc: toast_error(exc)
        else: st.caption("No sharing grants have been created for this file.")
        active_recipients = [share for share in shares if not share["revoked_at"]]
        st.subheader("DEK-only key migration")
        migration_targets = [("Owner account", user_id)] + [(item["username"], item["recipient_id"]) for item in active_recipients]
        target_label = st.selectbox("Envelope recipient", [x[0] for x in migration_targets], key="migration_recipient")
        file_versions = list_file_versions(conn, user_id, options[label])
        migration_versions = {f"v{item['version']} · {item['created_at'][:19]}": item["version"] for item in file_versions}
        version_label = st.selectbox("Envelope version", list(migration_versions), key="migration_version")
        if st.button("Re-wrap DEK under active hybrid keys"):
            try:
                recipient_id = next(x[1] for x in migration_targets if x[0] == target_label)
                migrate_recipient_envelope(conn, user_id, kek, options[label],
                                           migration_versions[version_label], recipient_id)
                st.success("DEK envelope migrated. The encrypted payload and object version were preserved.")
            except Exception as exc: toast_error(exc)
        st.caption("Revocation rotates the current file key and removes this recipient's stored envelopes. It cannot erase plaintext the recipient downloaded earlier.")

elif page == "Attack lab":
    st.markdown("These demonstrations operate on synthetic in-memory material or policy checks. They do not corrupt stored files.")
    rows=list_files(conn,user_id); options=file_options(rows)
    file_label=st.selectbox("Policy-check target",["Synthetic missing file",*options.keys()])
    file_id=options.get(file_label)
    chosen=st.multiselect("Attack demonstrations",list(ATTACKS),default=list(ATTACKS))
    if st.button("Run selected demonstrations",type="primary",disabled=not chosen):
        results=[]
        progress=st.progress(0)
        for index,attack in enumerate(chosen):
            result=run_attack(conn,user_id,attack,file_id)
            results.append(result); progress.progress((index+1)/len(chosen))
        st.session_state.attack_results=results
    for result in st.session_state.get("attack_results",[]):
        with st.container(border=True):
            st.markdown(f"### {'🟢' if result['detected'] else '🔴'} {result['attack']} · {result['result']}")
            st.write(result["description"])
            st.caption(result["explanation"])

elif page == "Performance":
    st.markdown("Performance measurements use the current host and selected input. The upload comparison encrypts and decrypts the exact file bytes using X25519-only, ML-KEM-768-only, and the hybrid suite, then verifies each round trip.")
    st.subheader("Live hybrid comparison on an uploaded file")
    st.caption("This compares the production hybrid key-establishment primitives against single-algorithm experimental baselines while encrypting the same uploaded file. Timings and throughput are measured now on this machine.")
    performance_file = st.file_uploader("File to benchmark (up to 50 MiB)",
                                        key="performance_live_file_upload")
    file_run_col, warmup_col = st.columns(2)
    performance_repetitions = file_run_col.slider("Measured runs per mode", 1, 10, 3,
                                                   key="performance_live_file_repetitions")
    performance_warmups = warmup_col.slider("Warm-up runs per mode", 0, 3, 1,
                                             key="performance_live_file_warmups")
    uploaded_file_bytes = (performance_file.getvalue() if performance_file and
                           performance_file.size <= MAX_UPLOAD_BYTES else None)
    uploaded_file_digest = hashlib.sha256(uploaded_file_bytes).hexdigest() if uploaded_file_bytes else None
    if st.button("Compare key suites on this file", type="primary", disabled=not performance_file):
        if performance_file.size > MAX_UPLOAD_BYTES:
            st.session_state.pop("performance_live_file_key_report", None)
            st.error(f"Files must be {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB or smaller.")
        else:
            with st.spinner("Encrypting and decrypting the uploaded file in memory on this machine…"):
                try:
                    live_report = run_uploaded_file_key_comparison(
                        uploaded_file_bytes, performance_file.name,
                        int(performance_repetitions), int(performance_warmups))
                    st.session_state.performance_live_file_key_report = {
                        "file_sha256": uploaded_file_digest,
                        "file_name": performance_file.name,
                        "repetitions": int(performance_repetitions),
                        "warmups": int(performance_warmups),
                        **live_report,
                    }
                except Exception as exc:
                    st.session_state.pop("performance_live_file_key_report", None)
                    toast_error(exc)

    live_report = st.session_state.get("performance_live_file_key_report")
    live_report_matches = bool(live_report and performance_file and
        uploaded_file_digest == live_report["file_sha256"] and
        performance_file.name == live_report["file_name"] and
        int(performance_repetitions) == live_report["repetitions"] and
        int(performance_warmups) == live_report["warmups"])
    if live_report_matches:
        live_rows = live_report["results"]
        live_columns = ["mode", "recipient_keygen_ms", "recipient_public_key_bytes",
            "establishment_message_bytes", "encrypt_median_ms", "encrypt_mean_ms",
            "encrypt_throughput_mib_s", "decrypt_median_ms", "decrypt_mean_ms",
            "decrypt_throughput_mib_s", "encrypted_artifact_bytes", "roundtrip_ok"]
        st.dataframe([{key: row[key] for key in live_columns} for row in live_rows],
                     width="stretch", hide_index=True)
        by_mode = {row["mode"]: row for row in live_rows}
        x_row = by_mode["X25519 only (classical)"]
        kem_row = by_mode["ML-KEM-768 only (post-quantum)"]
        hybrid_row = by_mode["Hybrid X25519 + ML-KEM-768"]
        latency_deltas = []
        for operation in ("encrypt", "decrypt"):
            hybrid_ms = hybrid_row[f"{operation}_median_ms"]
            for baseline_name, baseline in (("X25519-only", x_row), ("ML-KEM-only", kem_row)):
                baseline_ms = baseline[f"{operation}_median_ms"]
                delta_ms = hybrid_ms - baseline_ms
                delta_pct = delta_ms / baseline_ms * 100 if baseline_ms else 0.0
                latency_deltas.append({"Operation": operation.title(), "Baseline": baseline_name,
                    "Baseline median ms": baseline_ms, "Hybrid median ms": hybrid_ms,
                    "Hybrid minus baseline ms": delta_ms, "Difference percent": delta_pct})
        st.markdown("#### Hybrid latency against each single-algorithm baseline")
        st.dataframe(latency_deltas, width="stretch", hide_index=True)
        chart_rows = [
            {"Mode": row["mode"], "Operation": operation, "Mean ms": row[column]}
            for row in live_rows
            for operation, column in (("Encrypt", "encrypt_mean_ms"), ("Decrypt", "decrypt_mean_ms"))
        ]
        live_fig = px.bar(chart_rows, x="Operation", y="Mean ms", color="Mode", barmode="group",
                          title="Live file encryption and decryption time")
        live_fig.update_layout(template=CHART_TEMPLATE, paper_bgcolor="rgba(0,0,0,0)",
                               plot_bgcolor="rgba(0,0,0,0)")
        st.plotly_chart(live_fig, width="stretch")
        parameters = live_report["parameters"]
        parameter_rows = [
            {"Parameter": "X25519 public / ephemeral public key", "Value": f"{parameters['x25519_public_key_bytes']} / {parameters['x25519_ephemeral_public_bytes']} bytes"},
            {"Parameter": "ML-KEM-768 public key / ciphertext", "Value": f"{parameters['mlkem_public_key_bytes']} / {parameters['mlkem_ciphertext_bytes']} bytes"},
            {"Parameter": "X25519 / ML-KEM shared secret", "Value": f"{parameters['x25519_shared_secret_bytes']} / {parameters['mlkem_shared_secret_bytes']} bytes"},
            {"Parameter": "Hybrid suite", "Value": parameters["hybrid_suite"]},
            {"Parameter": "KDF / HKDF salt", "Value": f"{parameters['kdf']} / {parameters['hkdf_salt_bytes']} bytes"},
            {"Parameter": "Wrapping key / data key", "Value": f"{parameters['wrapping_key_bytes']} / {parameters['data_key_bytes']} bytes"},
            {"Parameter": "AES-GCM nonce / tag", "Value": f"{parameters['aes_gcm_nonce_bytes']} / {parameters['aes_gcm_tag_bytes']} bytes"},
            {"Parameter": "Timed scope", "Value": parameters["timed_scope"]},
        ]
        with st.expander("File and cryptographic parameters", expanded=True):
            st.dataframe(parameter_rows, width="stretch", hide_index=True)
        live_csv = io.StringIO()
        live_writer = csv.DictWriter(live_csv, fieldnames=list(live_rows[0].keys()))
        live_writer.writeheader()
        live_writer.writerows(live_rows)
        st.download_button("Download this live file benchmark CSV", live_csv.getvalue(),
                           file_name="uploaded_file_hybrid_comparison.csv", mime="text/csv")
        first_live = live_rows[0]
        st.caption(f"File: {live_report['config']['filename']} · {first_live['file_bytes']:,} bytes ({first_live['file_mib']:.3f} MiB) · measured {live_report['config']['measured_at_utc']} UTC · {live_report['config']['repetitions']} runs and {live_report['config']['warmups']} warm-ups · {live_report['environment']['platform']} · {live_report['environment']['architecture']} · {live_report['environment']['cpu_count']} CPUs. Recipient key generation is measured separately; encryption includes fresh key establishment and full-file AES-GCM, while decryption includes decapsulation/agreement, DEK unwrap, and full-file AES-GCM. The uploaded file and generated artifacts are not saved. These are in-memory comparison envelopes; single-algorithm baselines are experimental and are not used by normal file storage.")
        slower_comparisons = [row for row in latency_deltas if row["Hybrid minus baseline ms"] > 0]
        if slower_comparisons:
            slower_text = ", ".join(f"{row['Operation'].lower()} vs {row['Baseline']}" for row in slower_comparisons)
            st.caption(f"Hybrid was slower in this run for: {slower_text}. That extra cost comes from doing both X25519 and ML-KEM-768 key establishment and combining both secrets. The table shows the measured gap for this file and host; AES-GCM processes the same uploaded bytes in all three modes.")
        else:
            st.caption("Hybrid was not slower than either baseline in these measured medians. It still performs both X25519 and ML-KEM-768 key establishment and combines both secrets; this file's AES-GCM work, host load, and run-to-run variation can offset the added cost.")
    elif live_report and performance_file:
        st.info("The uploaded file or run settings changed since the previous measurement. Run the comparison again to measure the current selection.")
    elif performance_file:
        st.info("This comparison measures the exact uploaded file with all three key suites. Results appear here after the run completes.")
    else:
        st.info("Upload any file up to 50 MiB to compare X25519-only, ML-KEM-768-only, and hybrid file encryption on this host.")
    st.divider()

    st.markdown("The remaining studies measure cryptographic operations and workloads locally. The RSA-2048 rows are a classical reference only; they are not used for application signing or key exchange.")
    left,right,measure_col=st.columns(3)
    payload_kib=left.slider("Payload size (KiB)",1,2048,64,step=1)
    leaves=right.slider("Merkle records / aggregation count",2,64,16,step=2)
    primitive_repetitions=measure_col.slider("Independent primitive repetitions",1,20,3)
    if st.button("Run actual crypto benchmarks",type="primary"):
        with st.spinner("Measuring cryptographic operations on this machine…"):
            try:
                primitive = run_primitive_benchmark(payload_size_kib=int(payload_kib),
                    merkle_leaves=int(leaves), repetitions=int(primitive_repetitions))
                primitive["experiment_id"] = persist_experiment(conn, primitive, "primitive_benchmarks")
                st.session_state.primitive_benchmark = primitive
                st.session_state.bench_results = primitive["summaries"]
            except Exception as exc: toast_error(exc)
    results=st.session_state.get("bench_results",[])
    if results:
        display = [{"Operation": row["operation"], "Mean ms": row["mean_ms"],
                    "Median ms": row["median_ms"], "p95 ms": row["p95_ms"],
                    "p99 ms": row["p99_ms"], "95% CI ms": [row["ci95_low_ms"], row["ci95_high_ms"]],
                    "Memory peak mean bytes": row["memory_peak_mean_bytes"],
                    "Input bytes": row["input_bytes"], "Output bytes": row["output_bytes"],
                    "Status": row["status"]} for row in results]
        st.dataframe(display,width="stretch",hide_index=True)
        fig=px.bar(display,x="Operation",y="Median ms",color="Operation",title="Measured median operation latency",labels={"Median ms":"Milliseconds","Operation":"Operation"})
        fig.update_layout(showlegend=False,template=CHART_TEMPLATE,paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,0,0,0)",xaxis_tickangle=-28)
        st.plotly_chart(fig,width="stretch")
        individual=next((r for r in results if "individual records" in r["operation"]),None)
        aggregated=next((r for r in results if "one Merkle root" in r["operation"]),None)
        if individual and aggregated:
            st.info(f"For {leaves} records, actual signature bytes were {individual['output_bytes']:,} individually versus {aggregated['output_bytes']:,} for one signed root. The proof still adds O(log n) sibling hashes per inclusion check.")
        primitive = st.session_state.get("primitive_benchmark")
        if primitive:
            st.caption(f"{primitive['config']['repetitions']} independent runs · Python {primitive['environment']['python']} · {primitive['experiment_id']}. Confidence bounds use a normal 95% interval and are descriptive for small samples.")
            raw_path = Path(primitive["raw_csv_path"])
            if raw_path.is_file():
                st.download_button("Export raw primitive measurements", raw_path.read_bytes(),
                    file_name=raw_path.name, mime="text/csv")
        st.caption("Peak Python allocation uses tracemalloc and excludes native-library allocations. Each run uses fresh cryptographic keys from the library CSPRNG.")
    else: st.info("Run the benchmark to record measurements from this machine.")
    st.divider()
    st.subheader("Supplementary key-establishment benchmark")
    st.caption("This isolates key setup without a file payload. Use the uploaded-file comparison above for hybrid encryption/decryption performance on real input bytes.")
    bench_left, bench_right = st.columns(2)
    hybrid_repetitions = bench_left.slider("Independent handshake repetitions", 1, 30, 5)
    use_order_seed = bench_right.checkbox("Fix randomized run order", value=True)
    hybrid_seed = bench_right.number_input("Run-order seed", min_value=0, max_value=2147483647,
                                           value=2026, disabled=not use_order_seed)
    if st.button("Run hybrid comparison", type="primary"):
        try:
            comparison = run_hybrid_comparison(int(hybrid_repetitions),
                                               int(hybrid_seed) if use_order_seed else None)
            comparison["experiment_id"] = persist_experiment(conn, comparison)
            st.session_state.hybrid_comparison = comparison
        except Exception as exc:
            toast_error(exc)
    comparison = st.session_state.get("hybrid_comparison")
    if comparison:
        flat = [{"configuration": row["mode"], "production": row["production_configuration"],
                 "keygen median ms": row["keygen_ms"]["median_ms"],
                 "encapsulation/agreement median ms": row["encapsulation_agreement_ms"]["median_ms"],
                 "decapsulation/agreement median ms": row["decapsulation_agreement_ms"]["median_ms"],
                 "secret derivation median ms": row["secret_derivation_ms"]["median_ms"],
                 "total median ms": row["total_handshake_latency_ms"]["median_ms"],
                 "total p99 ms": row["total_handshake_latency_ms"]["p99_ms"],
                 "total CI95 ms": [row["total_handshake_latency_ms"]["ci95_low_ms"],
                                   row["total_handshake_latency_ms"]["ci95_high_ms"]],
                 "public key bytes": row["public_key_bytes"],
                 "ciphertext bytes": row["ciphertext_bytes"],
                 "crypto component bytes": row["crypto_component_bytes"],
                 "serialized envelope bytes": row["serialized_envelope_bytes"]} for row in comparison["results"]]
        st.dataframe(flat, width="stretch", hide_index=True)
        st.caption(f"Measured at {comparison['config']['created_at']} · {comparison['config']['repetitions']} repetitions · Python {comparison['environment']['python']} · {comparison['environment']['platform']} · experiment {comparison['experiment_id']}. Baselines are experimental and not used by file storage. Envelope size includes canonical JSON serialization plus DEK wrapping; reported total latency excludes AES-GCM wrapping and serialization.")
        with st.expander("Parameters measured in this run", expanded=True):
            parameters = comparison["parameters"]
            parameter_rows = [
                {"Parameter": "Classical baseline", "Value": parameters["classical_baseline"]},
                {"Parameter": "Post-quantum baseline", "Value": parameters["post_quantum_baseline"]},
                {"Parameter": "Production hybrid suite", "Value": parameters["hybrid_suite"]},
                {"Parameter": "X25519 public / ephemeral key", "Value": f"{parameters['x25519_public_key_bytes']} / {parameters['x25519_ephemeral_public_key_bytes']} bytes"},
                {"Parameter": "ML-KEM public key / ciphertext", "Value": f"{parameters['mlkem_public_key_bytes']} / {parameters['mlkem_ciphertext_bytes']} bytes"},
                {"Parameter": "X25519 / ML-KEM shared secret", "Value": f"{parameters['x25519_shared_secret_bytes']} / {parameters['mlkem_shared_secret_bytes']} bytes"},
                {"Parameter": "KDF and salt", "Value": f"{parameters['hkdf']} · {parameters['hkdf_salt_bytes']} byte salt"},
                {"Parameter": "Derived wrapping key / wrapped data key", "Value": f"{parameters['derived_wrapping_key_bytes']} / {parameters['wrapped_data_key_bytes']} bytes"},
                {"Parameter": "AES-GCM nonce / tag", "Value": f"{parameters['aes_gcm_nonce_bytes']} / {parameters['aes_gcm_tag_bytes']} bytes"},
                {"Parameter": "Timed scope", "Value": parameters["timed_scope"]},
                {"Parameter": "Run order", "Value": f"Randomized · seed {comparison['config']['seed']}" if comparison["config"]["seed"] is not None else "Randomized · unseeded"},
            ]
            st.dataframe(parameter_rows, width="stretch", hide_index=True)

        by_mode = {row["mode"]: row for row in comparison["results"]}
        hybrid = by_mode["Hybrid X25519 + ML-KEM-768"]
        classical = by_mode["X25519 only"]
        hybrid_ms = hybrid["total_handshake_latency_ms"]["median_ms"]
        classical_ms = classical["total_handshake_latency_ms"]["median_ms"]
        delta_ms = hybrid_ms - classical_ms
        delta_pct = (delta_ms / classical_ms * 100) if classical_ms else 0.0
        direction = "slower" if delta_ms >= 0 else "faster"
        stage_specs = [
            ("Key generation", "keygen_ms"),
            ("Encapsulation / agreement", "encapsulation_agreement_ms"),
            ("Decapsulation / agreement", "decapsulation_agreement_ms"),
            ("Secret derivation", "secret_derivation_ms"),
        ]
        stage_deltas = [{"Stage": label,
                         "X25519-only median ms": classical[key]["median_ms"],
                         "Hybrid median ms": hybrid[key]["median_ms"],
                         "Hybrid minus X25519 ms": hybrid[key]["median_ms"] - classical[key]["median_ms"]}
                        for label, key in stage_specs]
        largest_stage_gap = max(stage_deltas, key=lambda row: row["Hybrid minus X25519 ms"])
        st.markdown("#### Why hybrid can take longer")
        st.write(f"In this run, the hybrid median was **{hybrid_ms:.4f} ms**, {abs(delta_ms):.4f} ms ({abs(delta_pct):.1f}%) {direction} than the X25519-only classical baseline at **{classical_ms:.4f} ms**.")
        st.dataframe(stage_deltas, width="stretch", hide_index=True)
        st.caption(f"Largest stage gap in this run: {largest_stage_gap['Stage']} at {largest_stage_gap['Hybrid minus X25519 ms']:+.4f} ms versus X25519-only. Hybrid performs both X25519 agreement and ML-KEM-768 encapsulation/decapsulation, then derives a wrapping key from both secrets and the bound context. X25519-only does one agreement. The hybrid extra work is mainly the ML-KEM operations and combining both secrets; exact overhead changes with this machine, process load, and run-to-run noise. The displayed total times key generation, agreement/encapsulation, decapsulation, and derivation only; AES-GCM wrapping and JSON serialization are outside that total. Confidence bounds use a normal 95% interval and are descriptive for small sample counts.")
        csv_buffer = io.StringIO()
        fields = [key for key in flat[0] if key != "total CI95 ms"] + ["total CI95 low ms", "total CI95 high ms"]
        writer = csv.DictWriter(csv_buffer, fieldnames=fields)
        writer.writeheader()
        for row in flat:
            writer.writerow({**{key: value for key, value in row.items() if key != "total CI95 ms"},
                "total CI95 low ms": row["total CI95 ms"][0],
                "total CI95 high ms": row["total CI95 ms"][1]})
        st.download_button("Export hybrid comparison CSV", csv_buffer.getvalue(),
            file_name="hybrid_key_establishment_comparison.csv", mime="text/csv")
        st.json(comparison["results"])
    st.divider()
    st.subheader("Streaming object workload")
    st.caption("Synthetic local-scratch experiment for 4 KB, 1 MB, and 1 GB objects. It streams bounded chunks, signs metadata, measures collection Merkle batches and signed block sampling, and verifies the encrypted round trip. It does not upload to a configured S3 service.")
    selected_sizes = st.multiselect("Object sizes", list(TARGET_FILE_SIZES), default=["4 KB"])
    size_values = tuple(TARGET_FILE_SIZES[name] for name in selected_sizes)
    workload_cols = st.columns(4)
    workload_objects = workload_cols[0].number_input("Objects per size", min_value=1, max_value=100000, value=1, step=1)
    workload_repetitions = workload_cols[1].number_input("Independent repetitions", min_value=1, max_value=100, value=1, step=1)
    workload_batch = workload_cols[2].number_input("Merkle batch size", min_value=1, max_value=10000, value=1000, step=100)
    workload_audit = workload_cols[3].number_input("Sample blocks per object", min_value=1, max_value=1000, value=10, step=1)
    workload_seed = st.number_input("Reproducibility seed", min_value=0, max_value=2147483647, value=2026, key="workload_seed")
    estimated_work = sum(size_values) * int(workload_objects) * int(workload_repetitions)
    st.caption(f"Configured plaintext processed: {fmt_bytes(estimated_work)}. Work is sequential; the largest object is held as a scratch file and read in bounded chunks.")
    if estimated_work > 10 * 1024**3:
        st.warning("This configuration processes more than 10 GiB of synthetic payload and may run for a long time.")
    if st.button("Run streaming workload", type="primary", disabled=not selected_sizes):
        try:
            workload = run_streaming_workload(file_sizes=size_values, object_count=int(workload_objects),
                repetitions=int(workload_repetitions), batch_size=int(workload_batch),
                audit_samples=int(workload_audit), seed=int(workload_seed))
            workload["experiment_id"] = persist_experiment(conn, workload, "streaming_object_workload")
            st.session_state.streaming_workload = workload
        except Exception as exc:
            toast_error(exc)
    workload = st.session_state.get("streaming_workload")
    if workload:
        rows = []
        for item in workload["results"]:
            row = {"size_bytes": item["size_bytes"], "objects": item["total_objects"],
                   "upload MiB/s": item["upload_throughput_mib_s"],
                   "download MiB/s": item["download_throughput_mib_s"],
                   "estimated storage overhead bytes/object": item["estimated_storage_overhead_bytes_per_object"]}
            for metric in ("upload_encrypt_ms", "download_decrypt_ms", "sign_ms", "verify_ms",
                           "merkle_update_ms", "merkle_batch_ms", "merkle_finalize_ms",
                           "audit_ms", "end_to_end_ms"):
                summary = item["metrics"][metric]
                for statistic in ("median_ms", "p95_ms", "p99_ms", "mean_ms", "stddev_ms", "ci95_low_ms", "ci95_high_ms"):
                    row[f"{metric} {statistic}"] = summary[statistic]
            rows.append(row)
        st.dataframe(rows, width="stretch", hide_index=True)
        st.caption(f"Experiment {workload['experiment_id']} · Python peak {workload['python_peak_bytes']:,} bytes (tracemalloc; excludes native allocations) · raw CSV: {workload['raw_csv_path']}")
        csv_path = Path(workload["raw_csv_path"])
        if csv_path.is_file() and csv_path.stat().st_size <= 25 * 1024 * 1024:
            st.download_button("Export raw workload CSV", csv_path.read_bytes(),
                file_name=csv_path.name, mime="text/csv")
    st.divider()
    st.subheader("Snapshot recovery and resilience")
    st.caption("Runs in temporary SQLite, object-storage, and checkpoint directories. The experiment snapshots two object versions, simulates node loss, restores ciphertext and Merkle metadata, then checks rollback and snapshot-tamper rejection. It does not modify your workspace files.")
    resilience_cols = st.columns(2)
    resilience_repetitions = resilience_cols[0].number_input(
        "Independent recovery trials", min_value=1, max_value=10, value=1, step=1)
    resilience_seed = resilience_cols[1].number_input(
        "Recovery experiment seed", min_value=0, max_value=2147483647, value=2026)
    if st.button("Run isolated recovery experiment", type="primary"):
        try:
            resilience = run_snapshot_resilience_experiment(
                repetitions=int(resilience_repetitions), seed=int(resilience_seed))
            resilience["experiment_id"] = persist_experiment(conn, resilience, "snapshot_resilience")
            st.session_state.snapshot_resilience = resilience
        except Exception as exc:
            toast_error(exc)
    resilience = st.session_state.get("snapshot_resilience")
    if resilience:
        st.dataframe([{"trial": trial["trial"], **trial["statuses"], **trial["timings_ms"]}
                      for trial in resilience["trials"]], width="stretch", hide_index=True)
        st.caption(f"Experiment {resilience['experiment_id']} · isolated local execution · raw CSV: {resilience['raw_csv_path']}")
        recovery_csv = Path(resilience["raw_csv_path"])
        if recovery_csv.is_file():
            st.download_button("Export recovery experiment CSV", recovery_csv.read_bytes(),
                file_name=recovery_csv.name, mime="text/csv")

elif page == "Algorithm comparison":
    st.markdown("Compare **RSA** with every ML-KEM, ML-DSA, and SLH-DSA parameter set available in the installed PQCrypto package. This page generates fresh ephemeral keys and measures operations on this machine; it does not change the algorithms used by file storage.")
    controls_left, controls_right = st.columns([1.4, 1])
    with controls_left:
        rsa_sizes = st.multiselect("RSA baseline key sizes (bits)", [2048, 3072, 4096], default=[2048, 3072])
    with controls_right:
        repetitions = st.slider("Measured repetitions", min_value=1, max_value=10, value=3)
    warmups = st.slider("Warm-up repetitions (excluded from results)", min_value=0, max_value=3, value=1)
    st.caption("ML-KEM reports encapsulation/decapsulation. RSA, ML-DSA, and SLH-DSA report signing/verification. Key lengths are encoded byte lengths; RSA also reports modulus bits.")
    if st.button("Run full parameter comparison", type="primary", disabled=not rsa_sizes):
        with st.spinner("Generating temporary keys and measuring all selected variants…"):
            try:
                st.session_state.algorithm_comparison_results = run_algorithm_comparison(
                    repetitions, tuple(rsa_sizes), warmups)
                st.session_state.algorithm_comparison_repetitions = repetitions
                st.session_state.algorithm_comparison_warmups = warmups
            except Exception as exc:
                st.session_state.pop("algorithm_comparison_results", None)
                toast_error(exc)
    comparison = st.session_state.get("algorithm_comparison_results", [])
    if comparison:
        families = ["All families"] + sorted({row["family"] for row in comparison})
        family_filter = st.selectbox("Filter results", families)
        visible = comparison if family_filter == "All families" else [row for row in comparison if row["family"] == family_filter]
        summary_columns = ["family", "parameter_set", "security_category", "repetitions", "warmups",
            "keygen_ms", "keygen_median_ms", "keygen_stddev_ms", "keygen_ci95_low_ms", "keygen_ci95_high_ms",
            "keygen_python_peak_bytes", "key_bits", "public_key_bytes", "private_key_bytes",
            "encapsulation_ms", "encapsulation_median_ms", "encapsulation_stddev_ms",
            "encapsulation_ci95_low_ms", "encapsulation_ci95_high_ms",
            "decapsulation_ms", "decapsulation_median_ms", "decapsulation_stddev_ms",
            "decapsulation_ci95_low_ms", "decapsulation_ci95_high_ms",
            "sign_ms", "sign_median_ms", "sign_stddev_ms", "sign_ci95_low_ms", "sign_ci95_high_ms",
            "verify_ms", "verify_median_ms", "verify_stddev_ms", "verify_ci95_low_ms", "verify_ci95_high_ms",
            "ciphertext_bytes", "shared_secret_bytes", "signature_bytes", "status"]
        sorted_visible = sorted(visible, key=lambda row: (row["family"], row["parameter_set"]))
        st.dataframe([{key: row[key] for key in summary_columns} for row in sorted_visible], width="stretch", hide_index=True)

        family_counts = {}
        for row in visible:
            family_counts[row["family"]] = family_counts.get(row["family"], 0) + 1
        family_chart_rows = [{"family": family, "parameter sets": count}
                             for family, count in sorted(family_counts.items())]
        keygen_scatter_rows = [{
            "parameter_set": row["parameter_set"], "family": row["family"],
            "security_category": row["security_category"],
            "public_key_bytes": row["public_key_bytes"],
            "private_key_bytes": row["private_key_bytes"], "keygen_ms": row["keygen_ms"],
        } for row in visible if row["keygen_ms"] is not None and row["keygen_ms"] > 0
            and row["public_key_bytes"] is not None and row["private_key_bytes"] is not None]
        pie_col, scatter_col = st.columns([.85, 1.4], gap="large")
        with pie_col:
            family_fig = px.pie(family_chart_rows, names="family", values="parameter sets",
                                hole=.58, title="Selected parameter sets by family")
            family_fig.update_traces(textposition="inside", textinfo="label+percent",
                                     marker_line_color="rgba(255,255,255,.25)", marker_line_width=1)
            family_fig.update_layout(template=CHART_TEMPLATE, paper_bgcolor="rgba(0,0,0,0)",
                                     plot_bgcolor="rgba(0,0,0,0)", showlegend=False)
            st.plotly_chart(family_fig, width="stretch")
        with scatter_col:
            if keygen_scatter_rows:
                keygen_scatter_fig = px.scatter(keygen_scatter_rows,
                    x="public_key_bytes", y="keygen_ms", size="private_key_bytes",
                    color="family", hover_name="parameter_set",
                    hover_data={"security_category": True, "private_key_bytes": True},
                    log_x=True, log_y=True, size_max=34,
                    title="Key-generation time vs encoded key size",
                    labels={"public_key_bytes": "Public-key bytes (log scale)",
                            "keygen_ms": "Key-generation mean (ms, log scale)",
                            "family": "Algorithm family", "private_key_bytes": "Private-key bytes"})
                keygen_scatter_fig.update_layout(template=CHART_TEMPLATE,
                    paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
                st.plotly_chart(keygen_scatter_fig, width="stretch")
        st.caption("Both charts follow the selected family filter. Hover over a key-generation point to see its parameter set, security category, and encoded private-key size.")

        csv_stream = io.StringIO()
        writer = csv.DictWriter(csv_stream, fieldnames=list(comparison[0].keys()))
        writer.writeheader()
        writer.writerows(comparison)
        st.download_button("Download full results as CSV", csv_stream.getvalue(),
                           file_name="quantumshare_algorithm_comparison.csv", mime="text/csv")

        first = comparison[0]
        with st.expander("Run provenance and measurement method"):
            st.json({key: first[key] for key in ("run_id", "measured_at_utc", "python_version",
                "python_implementation", "platform", "architecture", "processor", "cpu_count",
                "pqcrypto_version", "cryptography_version", "repetitions", "warmups", "order_randomized",
                "total_comparison_ms")})
            st.caption("The CSV includes raw timing samples as JSON plus mean, median, sample standard deviation, and a two-sided 95% Student-t interval (n ≥ 2). Warm-ups are excluded. Run order is recorded. Intervals assume approximately independent samples and are exploratory at these sample counts; use controlled repeated runs for publication-grade claims.")

        keygen_rows = [row for row in visible if row["keygen_ms"] is not None]
        keygen_col, sizes_col = st.columns(2)
        with keygen_col:
            if keygen_rows:
                keygen_fig = px.bar(keygen_rows, x="parameter_set", y="keygen_ms", color="family",
                                    title="Average key generation time", labels={"keygen_ms":"Milliseconds", "parameter_set":"Parameter set"})
                keygen_fig.update_layout(template=CHART_TEMPLATE, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", xaxis_tickangle=-35)
                st.plotly_chart(keygen_fig, width="stretch")
        with sizes_col:
            size_rows = [{"parameter_set": row["parameter_set"], "key_type": key_type,
                          "bytes": row[key]} for row in keygen_rows
                         for key_type, key in (("Public key", "public_key_bytes"), ("Private key", "private_key_bytes"))]
            if size_rows:
                size_fig = px.bar(size_rows, x="parameter_set", y="bytes", color="key_type", barmode="group",
                                  title="Encoded public and private key sizes", labels={"bytes":"Bytes", "parameter_set":"Parameter set"})
                size_fig.update_layout(template=CHART_TEMPLATE, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", xaxis_tickangle=-35)
                st.plotly_chart(size_fig, width="stretch")

        operation_rows = [{"parameter_set": row["parameter_set"], "operation": operation,
                           "time_ms": row[column]} for row in visible
                          for operation, column in (("Sign", "sign_ms"), ("Verify", "verify_ms"),
                                                    ("Encapsulate", "encapsulation_ms"), ("Decapsulate", "decapsulation_ms"))
                          if row[column] is not None]
        if operation_rows:
            operation_fig = px.bar(operation_rows, x="parameter_set", y="time_ms", color="operation", barmode="group",
                                   title="Average signature and key-exchange operation times",
                                   labels={"time_ms":"Milliseconds", "parameter_set":"Parameter set"})
            operation_fig.update_layout(template=CHART_TEMPLATE, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", xaxis_tickangle=-35)
            st.plotly_chart(operation_fig, width="stretch")
        st.info("NIST security categories classify parameter sets; they are not direct bit-for-bit comparisons with RSA modulus sizes. Timings vary with hardware, load, thermal state, and library build.")
        st.caption("Key-generation memory is Python-traced peak allocation only; native cryptographic-library memory may not be counted.")
        st.caption("Private keys are generated only in memory for this comparison, used for the measured operations, then discarded. Private-key material is never written to the database or CSV; only its encoded byte length is reported.")
    else:
        st.info("Run the comparison to measure key generation, encoded key lengths, signatures, and key-exchange operations.")

elif page == "PDF encrypt / decrypt":
    st.markdown("Encrypt a PDF to your account or a manually managed recipient key and download a `.qenc` artifact. Decryption requires the matching private keys.")
    st.info("Default mode uses ML-KEM-768 plus X25519 and HKDF-SHA-256 to protect a fresh random 256-bit file key. AES-256-GCM encrypts the PDF bytes. ML-KEM-768 is NIST security Category 3; the file key is never encrypted directly with a public-key primitive.")
    st.caption("The `.qenc` extension marks the download as an encrypted QuantumShare file so PDF readers do not treat it as a normal PDF. The extension is only a label; the app checks the internal format header. Older `.qcsenc` and `.qsec` files remain selectable for legacy decryption.")
    st.caption("Choose automatic account keys or a portable manual hybrid key bundle for asymmetric `.qenc` encryption. Manual passphrase mode remains available for portable legacy `.qcsenc` files.")
    encrypt_tab, decrypt_tab, vault_tab, manual_key_tab, research_tab = st.tabs(
        ["Encrypt PDF", "Decrypt encrypted file", "Legacy recovery vault", "Manual key bundle", "Research benchmark"]
    )
    with encrypt_tab:
        encrypt_key_mode = st.selectbox(
            "Encryption mode",
            ["Automatic hybrid account keys", "Manual hybrid key bundle", "Automatic legacy recovery vault", "Manual passphrase (legacy)"],
            key="pdf_encrypt_key_mode_v3",
        )
        if encrypt_key_mode == "Automatic hybrid account keys":
            st.caption("Uses this account's ML-KEM-768 and X25519 public keys. Only the matching private keys can unwrap the fresh AES-256 file key.")
        elif encrypt_key_mode == "Manual hybrid key bundle":
            st.caption("Encrypts asymmetrically to a portable `.qkey` bundle. Verify its public-key fingerprint with the recipient through a separate trusted channel before encrypting.")
            manual_recipient_upload = st.file_uploader("Recipient manual key bundle (.qkey)",
                type=["qkey"], key="pdf_manual_recipient_key")
            manual_recipient_info = None
            fingerprint_confirmed = False
            if manual_recipient_upload:
                if manual_recipient_upload.size > MANUAL_KEY_MAX_BYTES:
                    st.error("The manual key bundle exceeds the supported size.")
                else:
                    try:
                        manual_recipient_info = inspect_manual_key_bundle(manual_recipient_upload.getvalue())
                        st.code(manual_recipient_info["fingerprint_sha256"], language=None)
                        fingerprint_confirmed = st.checkbox(
                            "I verified this fingerprint with the intended recipient",
                            key="pdf_manual_recipient_fp_" + manual_recipient_info["fingerprint_sha256"])
                    except EncryptedPdfError as exc:
                        st.error(str(exc))
        elif encrypt_key_mode == "Automatic legacy recovery vault":
            st.caption("Creates the older passphrase-based `.qcsenc` format with a random recovery secret saved in this account vault.")
        else:
            st.caption("Manual key mode accepts a passphrase of at least 20 characters and derives an AES-256 key with Argon2id. This portable legacy symmetric format does not use asymmetric keys.")
        with st.form("standalone_pdf_encrypt", clear_on_submit=True):
            pdf_upload = st.file_uploader("Choose a PDF file", type=["pdf"], key="standalone_pdf_input")
            if encrypt_key_mode == "Manual passphrase (legacy)":
                enc_passphrase = st.text_input("Passphrase (at least 20 random characters)", type="password", key="standalone_pdf_pass")
                enc_confirm = st.text_input("Confirm passphrase", type="password", key="standalone_pdf_confirm")
            encrypt_clicked = st.form_submit_button("Encrypt PDF", type="primary",
                disabled=(encrypt_key_mode == "Manual hybrid key bundle" and
                          (not manual_recipient_info or not fingerprint_confirmed)))
        if encrypt_clicked:
            if not pdf_upload:
                st.warning("Choose a PDF file first.")
            elif pdf_upload.size > 50 * 1024 * 1024:
                st.error("PDF files must be 50 MiB or smaller.")
            elif encrypt_key_mode == "Manual passphrase (legacy)" and enc_passphrase != enc_confirm:
                st.error("The passphrases do not match.")
            elif encrypt_key_mode == "Manual passphrase (legacy)" and len(enc_passphrase) < 20:
                st.error("Use a manual passphrase with at least 20 characters.")
            else:
                try:
                    safe_name = pdf_upload.name.replace("\\", "/").rsplit("/", 1)[-1]
                    pdf_bytes = pdf_upload.getvalue()
                    account_hybrid_mode = encrypt_key_mode == "Automatic hybrid account keys"
                    manual_hybrid_mode = encrypt_key_mode == "Manual hybrid key bundle"
                    hybrid_mode = account_hybrid_mode or manual_hybrid_mode
                    automatic_vault = encrypt_key_mode == "Automatic legacy recovery vault"
                    recovery_secret = (secrets.token_urlsafe(32) if automatic_vault else
                                       enc_passphrase if encrypt_key_mode == "Manual passphrase (legacy)" else None)
                    encrypt_pipeline = (list(PDF_ENCRYPT_PIPELINE) if hybrid_mode else
                                        list(PDF_LEGACY_ENCRYPT_PIPELINE))
                    if automatic_vault:
                        encrypt_pipeline.append("Legacy account recovery vault")

                    def encrypt_and_save_recovery_key(progress):
                        if hybrid_mode:
                            if manual_hybrid_mode:
                                key_info = manual_recipient_info
                                recipient_id = key_info["recipient_id"]
                                kem_key_id, kem_public_key = key_info["kem_key_id"], bytes.fromhex(key_info["kem_public_key"])
                                x25519_key_id, x25519_public_key = key_info["x25519_key_id"], bytes.fromhex(key_info["x25519_public_key"])
                            else:
                                kem_row = active_key(conn, user_id, "kem")
                                x25519_row = ensure_x25519_keypair(conn, user_id, kek)
                                if (not verify_public_key_certificate(conn, kem_row["key_id"]) or
                                        not verify_x25519_key_certificate(conn, x25519_row["key_id"])):
                                    raise EncryptedPdfError("The account's hybrid public keys failed certificate validation.")
                                recipient_id = user_id
                                kem_key_id, kem_public_key = kem_row["key_id"], kem_row["public_key"]
                                x25519_key_id, x25519_public_key = x25519_row["key_id"], x25519_row["public_key"]
                            return encrypt_pdf_hybrid(
                                pdf_bytes, safe_name, recipient_id,
                                kem_key_id=kem_key_id, kem_public_key=kem_public_key,
                                x25519_key_id=x25519_key_id, x25519_public_key=x25519_public_key,
                                progress_callback=progress,
                            )
                        artifact = encrypt_pdf(
                            pdf_bytes, safe_name, recovery_secret,
                            progress_callback=progress,
                        )
                        if automatic_vault:
                            progress("Wrapping the legacy recovery secret with your account key")
                            store_recovery_secret(conn, user_id, kek, artifact, recovery_secret)
                        return artifact

                    encrypted_artifact = run_crypto_operation(
                        "Encrypting your PDF", encrypt_pipeline, encrypt_and_save_recovery_key,
                    )
                    output_extension = ".qenc" if hybrid_mode else ".qcsenc"
                    output_name = safe_name.rsplit(".", 1)[0] + output_extension
                    audit(conn, user_id, "pdf.encrypt", "success", "pdf_artifact", None,
                          {"input_bytes": pdf_upload.size, "encrypted_bytes": len(encrypted_artifact),
                           "key_mode": "hybrid_account_keys" if account_hybrid_mode else
                                       "manual_hybrid_key_bundle" if manual_hybrid_mode else
                                       "legacy_account_vault" if automatic_vault else "legacy_manual"})
                    if account_hybrid_mode:
                        st.success("PDF encrypted to this account's hybrid public keys. Keep the `.qenc` file and retain access to this account's private keys for decryption.")
                    elif manual_hybrid_mode:
                        st.success("PDF encrypted to the manual hybrid key bundle. Send the `.qenc` file to its recipient; they need the matching `.qkey` file and its passphrase to decrypt it.")
                    elif automatic_vault:
                        st.success("Legacy PDF encrypted. Its recovery secret is saved in this account vault; upload this exact `.qcsenc` artifact while signed into this account to decrypt automatically.")
                    else:
                        st.success("Legacy PDF encrypted. Download the `.qcsenc` artifact and keep your passphrase safe.")
                    st.download_button("Download encrypted PDF", encrypted_artifact,
                        file_name=output_name, mime="application/octet-stream", type="primary", on_click="ignore")
                except EncryptedPdfError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    logging.getLogger(__name__).exception("Unexpected PDF encryption failure")
                    st.error("PDF encryption failed. No artifact was created.")
                    st.caption(
                        f"Diagnostic: {type(exc).__name__}. Check the Streamlit server log for details."
                    )
    with decrypt_tab:
        decrypt_key_mode = st.selectbox(
            "Decryption mode",
            ["Automatic hybrid account keys", "Manual hybrid key bundle", "Automatic legacy recovery vault", "Manual passphrase (legacy)"],
            key="pdf_decrypt_key_mode_v3",
        )
        if decrypt_key_mode == "Automatic hybrid account keys":
            st.caption("Use this mode for new `.qenc` artifacts. The artifact must name this account and match its stored ML-KEM and X25519 private keys.")
        elif decrypt_key_mode == "Manual hybrid key bundle":
            st.caption("Use the `.qkey` bundle created in the Manual key bundle tab and enter its passphrase. Both private keys are checked against the public keys before decryption.")
        elif decrypt_key_mode == "Automatic legacy recovery vault":
            st.caption("Use this mode for older `.qcsenc` artifacts whose recovery secret was saved in this account vault.")
        else:
            st.caption("Enter the same manual passphrase used to encrypt the legacy `.qcsenc` or `.qsec` file.")
        with st.form("standalone_pdf_decrypt", clear_on_submit=True):
            encrypted_upload = st.file_uploader(
                "Choose an encrypted PDF file", type=["qenc", "qcsenc", "qsec"],
                key="standalone_enc_input")
            if decrypt_key_mode == "Manual hybrid key bundle":
                manual_private_bundle_upload = st.file_uploader("Your encrypted private key bundle (.qkey)",
                    type=["qkey"], key="pdf_manual_private_bundle")
                manual_bundle_passphrase = st.text_input("Key bundle passphrase", type="password",
                    key="pdf_manual_bundle_passphrase")
            elif decrypt_key_mode == "Manual passphrase (legacy)":
                dec_passphrase = st.text_input("Decryption passphrase", type="password", key="standalone_dec_pass")
            decrypt_clicked = st.form_submit_button("Decrypt PDF", type="primary",
                disabled=(decrypt_key_mode == "Manual hybrid key bundle" and
                          (not manual_private_bundle_upload or len(manual_bundle_passphrase) < 20)))
        if decrypt_clicked:
            if not encrypted_upload:
                st.warning("Choose an encrypted file first.")
            elif encrypted_upload.size > 50 * 1024 * 1024 + 64 * 1024:
                st.error("This encrypted file exceeds the supported 50 MiB PDF limit.")
            else:
                try:
                    encrypted_bytes = encrypted_upload.getvalue()
                    hybrid_artifact = encrypted_bytes.startswith(HYBRID_PDF_MAGIC)
                    account_hybrid_mode = decrypt_key_mode == "Automatic hybrid account keys"
                    manual_hybrid_mode = decrypt_key_mode == "Manual hybrid key bundle"
                    hybrid_mode = account_hybrid_mode or manual_hybrid_mode
                    automatic_vault = decrypt_key_mode == "Automatic legacy recovery vault"
                    if hybrid_artifact != hybrid_mode:
                        raise EncryptedPdfError(
                            "Choose a hybrid key mode for `.qenc` files, or a legacy mode for `.qcsenc` / `.qsec` files."
                        )
                    decrypt_pipeline = (list(PDF_DECRYPT_PIPELINE) if hybrid_mode else
                                        list(PDF_LEGACY_DECRYPT_PIPELINE))

                    def decrypt_with_saved_or_manual_key(progress):
                        if hybrid_mode:
                            header = inspect_hybrid_pdf_artifact(encrypted_bytes)
                            if manual_hybrid_mode:
                                if manual_private_bundle_upload.size > MANUAL_KEY_MAX_BYTES:
                                    raise EncryptedPdfError("The manual key bundle exceeds the supported size.")
                                manual_keys = unlock_manual_key_bundle(
                                    manual_private_bundle_upload.getvalue(), manual_bundle_passphrase)
                                if (header["recipient_id"] != manual_keys["recipient_id"] or
                                        header["kem_key_id"] != manual_keys["kem_key_id"] or
                                        header["x25519_key_id"] != manual_keys["x25519_key_id"]):
                                    raise EncryptedPdfError("The selected `.qkey` bundle does not match this `.qenc` artifact.")
                                return decrypt_pdf_hybrid(
                                    encrypted_bytes, manual_keys["recipient_id"],
                                    kem_key_id=manual_keys["kem_key_id"],
                                    kem_public_key=bytes.fromhex(manual_keys["kem_public_key"]),
                                    kem_private_key=manual_keys["kem_private_key"],
                                    x25519_key_id=manual_keys["x25519_key_id"],
                                    x25519_public_key=bytes.fromhex(manual_keys["x25519_public_key"]),
                                    x25519_private_key=manual_keys["x25519_private_key"],
                                    progress_callback=progress,
                                )
                            if header["recipient_id"] != user_id:
                                raise EncryptedPdfError("This `.qenc` artifact was encrypted for a different account.")
                            kem_row = conn.execute(
                                "SELECT * FROM cryptographic_keys WHERE user_id=? AND key_id=? AND purpose='kem'",
                                (user_id, header["kem_key_id"]),
                            ).fetchone()
                            x25519_row = conn.execute(
                                "SELECT * FROM hybrid_x25519_keys WHERE user_id=? AND key_id=?",
                                (user_id, header["x25519_key_id"]),
                            ).fetchone()
                            if not kem_row or not x25519_row:
                                raise EncryptedPdfError("The account private keys named by this artifact are unavailable.")
                            if (not verify_public_key_certificate(conn, kem_row["key_id"]) or
                                    not verify_x25519_key_certificate(conn, x25519_row["key_id"])):
                                raise EncryptedPdfError("The account's hybrid public keys failed certificate validation.")
                            kem_private = private_key(conn, user_id, kek, kem_row["key_id"])
                            x25519_private = private_x25519_key(conn, user_id, kek, x25519_row["key_id"])
                            return decrypt_pdf_hybrid(
                                encrypted_bytes, user_id,
                                kem_key_id=kem_row["key_id"], kem_public_key=kem_row["public_key"],
                                kem_private_key=kem_private,
                                x25519_key_id=x25519_row["key_id"], x25519_public_key=x25519_row["public_key"],
                                x25519_private_key=x25519_private,
                                progress_callback=progress,
                            )
                        if automatic_vault:
                            progress("Matching the exact artifact in your account vault")
                            recovery_secret = load_recovery_secret(conn, user_id, kek, encrypted_bytes)
                            if recovery_secret is None:
                                raise EncryptedPdfError(
                                    "No legacy account-vault recovery key matches this artifact. Switch to Manual passphrase if it was encrypted elsewhere."
                                )
                            progress("Unlocking the saved recovery secret with your account key")
                            passphrase = recovery_secret
                        else:
                            passphrase = dec_passphrase
                        return decrypt_pdf(encrypted_bytes, passphrase, progress_callback=progress)

                    pdf_bytes, restored_name = run_crypto_operation(
                        "Authenticating and decrypting your PDF", decrypt_pipeline,
                        decrypt_with_saved_or_manual_key,
                    )
                    audit(conn, user_id, "pdf.decrypt", "success", "pdf_artifact", None,
                          {"encrypted_bytes": encrypted_upload.size, "restored_bytes": len(pdf_bytes),
                           "key_mode": "hybrid_account_keys" if account_hybrid_mode else
                                       "manual_hybrid_key_bundle" if manual_hybrid_mode else
                                       "legacy_account_vault" if automatic_vault else "legacy_manual"})
                    st.success("The encrypted artifact was authenticated and decrypted. Your PDF is ready.")
                    st.download_button("Download restored PDF", pdf_bytes, file_name=restored_name,
                                       mime="application/pdf", type="primary", on_click="ignore")
                except (EncryptedPdfError, PdfRecoveryKeyError) as exc:
                    audit(conn, user_id, "pdf.decrypt", "failure", "pdf_artifact", None,
                          {"reason": str(exc)[:200]})
                    st.error(str(exc))
                except Exception:
                    st.error("PDF decryption failed. No plaintext was released.")
    with vault_tab:
        st.markdown("Review recovery keys for older passphrase-based `.qcsenc` artifacts. New automatic and manual hybrid `.qenc` artifacts use their matching private keys and do not add a recovery-vault row.")
        recovery_entries = list_recovery_keys(conn, user_id)
        st.metric("Recoverable PDF artifacts", len(recovery_entries))
        if not recovery_entries:
            st.info("No automatic-vault PDF artifacts have been saved for this account yet.")
        else:
            st.dataframe(
                [{"Artifact SHA-256 prefix": row["artifact_sha256"][:20] + "…",
                  "Saved (UTC)": row["created_at"]}
                 for row in recovery_entries],
                width="stretch", hide_index=True,
            )
            fingerprints = [row["artifact_sha256"] for row in recovery_entries]
            saved_at = {row["artifact_sha256"]: row["created_at"] for row in recovery_entries}
            selected_fingerprint = st.selectbox(
                "Choose a recovery key to forget",
                fingerprints,
                format_func=lambda value: f"{value[:20]}… · {saved_at[value]}",
                key="pdf_vault_selected_fingerprint",
            )
            st.warning(
                "Removing a recovery key is permanent. The matching automatic-vault artifact "
                "will no longer be decryptable from this account. The downloaded encrypted file is not deleted."
            )
            confirm_forget = st.checkbox(
                "I understand this artifact may become unrecoverable",
                key="pdf_vault_confirm_forget",
            )
            if st.button("Forget selected recovery key", type="secondary",
                         disabled=not confirm_forget, key="pdf_vault_forget_button"):
                if delete_recovery_key(conn, user_id, selected_fingerprint):
                    audit(conn, user_id, "pdf.recovery_key.delete", "success",
                          "pdf_recovery_key", selected_fingerprint[:16],
                          {"artifact_sha256_prefix": selected_fingerprint[:16]})
                    st.session_state.pop("pdf_vault_confirm_forget", None)
                    st.success("Recovery key removed from this account vault.")
                    st.rerun()
                else:
                    st.error("That recovery key is no longer in this account vault. Refresh and try again.")
    with manual_key_tab:
        st.markdown("Create a portable hybrid recipient key pair for manual `.qenc` encryption. The `.qkey` file contains ML-KEM-768 and X25519 public keys plus private keys encrypted with your passphrase using Argon2id and AES-256-GCM.")
        st.warning("Keep the `.qkey` file and passphrase together in a secure backup. Anyone with both can decrypt files encrypted to this key. Verify the displayed fingerprint out of band before another person encrypts a file to your public key.")
        with st.form("manual_hybrid_key_create", clear_on_submit=True):
            manual_key_passphrase = st.text_input("Key bundle passphrase (at least 20 random characters)",
                type="password", key="manual_key_create_passphrase")
            manual_key_confirm = st.text_input("Confirm key bundle passphrase", type="password",
                key="manual_key_create_confirm")
            create_manual_key = st.form_submit_button("Generate manual hybrid key bundle", type="primary")
        if create_manual_key:
            if manual_key_passphrase != manual_key_confirm:
                st.error("The key bundle passphrases do not match.")
            elif len(manual_key_passphrase) < 20:
                st.error("Use a key bundle passphrase with at least 20 characters.")
            else:
                try:
                    with st.spinner("Generating and protecting the ML-KEM-768 and X25519 private keys…"):
                        bundle, public_info = create_manual_key_bundle(manual_key_passphrase)
                    st.session_state.manual_hybrid_key_bundle = bundle
                    st.session_state.manual_hybrid_public_info = public_info
                    st.success("Manual hybrid key bundle created. The passphrase is not saved by the app.")
                except EncryptedPdfError as exc:
                    st.error(str(exc))
        saved_manual_bundle = st.session_state.get("manual_hybrid_key_bundle")
        saved_manual_public = st.session_state.get("manual_hybrid_public_info")
        if saved_manual_bundle and saved_manual_public:
            st.markdown("**Public-key fingerprint — verify this value with the recipient before using the key:**")
            st.code(saved_manual_public["fingerprint_sha256"], language=None)
            st.download_button("Download protected `.qkey` bundle", saved_manual_bundle,
                file_name="quantumshare-manual-hybrid-key.qkey", mime="application/octet-stream",
                type="primary", on_click="ignore")
    with research_tab:
        st.subheader("Live comparison using an uploaded PDF")
        st.markdown("Upload the PDF you want to compare. The app measures the legacy Argon2id passphrase path against hybrid ML-KEM-768 + X25519 account-key encryption, on this machine, now. File bytes and artifacts stay in memory and are not saved by the comparison.")
        live_pdf = st.file_uploader("PDF file for the live comparison", type=["pdf"], key="pdf_live_compare_upload")
        live_left, live_right = st.columns(2)
        with live_left:
            live_repetitions = st.slider("Live measured runs per mode", min_value=1, max_value=10, value=3, key="pdf_live_compare_reps")
        with live_right:
            live_warmups = st.slider("Live warm-up runs per mode", min_value=0, max_value=3, value=1, key="pdf_live_compare_warmups")
        if st.button("Compare encryption on this PDF", type="primary", disabled=not live_pdf):
            if live_pdf.size > 50 * 1024 * 1024:
                st.error("PDF files must be 50 MiB or smaller.")
                st.session_state.pop("pdf_uploaded_comparison_results", None)
            else:
                with st.spinner("Measuring encryption and decryption for both modes on the uploaded PDF…"):
                    try:
                        st.session_state.pdf_uploaded_comparison_results = run_uploaded_pdf_comparison(
                            live_pdf.getvalue(), live_pdf.name, live_repetitions, live_warmups)
                    except Exception as exc:
                        st.session_state.pop("pdf_uploaded_comparison_results", None)
                        toast_error(exc)
        live_results = st.session_state.get("pdf_uploaded_comparison_results", [])
        if live_results:
            live_columns = ["mode", "file_mib", "repetitions", "warmups", "encrypted_artifact_bytes",
                "storage_overhead_bytes", "encrypt_mean_ms", "encrypt_median_ms",
                "encrypt_throughput_mib_s", "decrypt_mean_ms", "decrypt_median_ms",
                "decrypt_throughput_mib_s", "roundtrip_ok"]
            st.dataframe([{key: row[key] for key in live_columns} for row in live_results],
                         width="stretch", hide_index=True)
            live_csv = io.StringIO()
            live_writer = csv.DictWriter(live_csv, fieldnames=list(live_results[0].keys()))
            live_writer.writeheader()
            live_writer.writerows(live_results)
            st.download_button("Download live PDF comparison CSV", live_csv.getvalue(),
                               file_name="quantumshare_uploaded_pdf_comparison.csv", mime="text/csv")
            live_chart_rows = [
                {"mode": row["mode"], "operation": operation, "milliseconds": row[column]}
                for row in live_results
                for operation, column in (("Encrypt", "encrypt_mean_ms"), ("Decrypt", "decrypt_mean_ms"))
            ]
            live_chart = px.bar(live_chart_rows, x="operation", y="milliseconds", color="mode",
                                barmode="group", title="Measured encryption and decryption time",
                                labels={"milliseconds": "Mean milliseconds", "mode": "Encryption mode"})
            live_chart.update_layout(template=CHART_TEMPLATE, paper_bgcolor="rgba(0,0,0,0)",
                                     plot_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(live_chart, width="stretch")
            st.caption("Timings are local to this run and machine. Recipient key generation is reported separately and excluded from file-operation timings because account keys already exist during normal use. The PDF content is round-trip checked before results are shown.")
        else:
            st.info("Choose a PDF and run the comparison to measure that file with both encryption modes.")

        st.divider()
        st.subheader("Synthetic size study")
        st.markdown("This separate study generates in-memory PDF-like payloads of selected sizes to compare the legacy Argon2id + AES-GCM path over repeatable size settings.")
        bench_left, bench_right = st.columns(2)
        with bench_left:
            benchmark_sizes = st.multiselect("Synthetic PDF sizes (MiB)", [1, 5, 10, 25, 50], default=[1, 5])
        with bench_right:
            pdf_repetitions = st.slider("Measured runs per size", min_value=1, max_value=10, value=3, key="pdf_bench_reps")
        pdf_warmups = st.slider("Warm-up runs (excluded)", min_value=0, max_value=3, value=1, key="pdf_bench_warmups")
        if st.button("Run PDF encryption study", type="primary", disabled=not benchmark_sizes):
            with st.spinner("Generating synthetic payloads and measuring full encrypt/decrypt cycles…"):
                try:
                    st.session_state.pdf_crypto_benchmark_results = run_pdf_crypto_benchmark(
                        tuple(benchmark_sizes), pdf_repetitions, pdf_warmups)
                except Exception as exc:
                    st.session_state.pop("pdf_crypto_benchmark_results", None)
                    toast_error(exc)
        pdf_results = st.session_state.get("pdf_crypto_benchmark_results", [])
        if pdf_results:
            pdf_columns = ["size_mib", "pdf_bytes", "repetitions", "warmups", "encrypted_artifact_bytes",
                "storage_overhead_bytes", "encrypt_mean_ms", "encrypt_median_ms", "encrypt_stddev_ms",
                "encrypt_ci95_low_ms", "encrypt_ci95_high_ms", "encrypt_throughput_mib_s",
                "decrypt_mean_ms", "decrypt_median_ms", "decrypt_stddev_ms", "decrypt_ci95_low_ms",
                "decrypt_ci95_high_ms", "decrypt_throughput_mib_s", "encrypt_python_peak_bytes",
                "decrypt_python_peak_bytes"]
            st.dataframe([{key: row[key] for key in pdf_columns} for row in pdf_results], width="stretch", hide_index=True)
            csv_stream = io.StringIO()
            writer = csv.DictWriter(csv_stream, fieldnames=list(pdf_results[0].keys()))
            writer.writeheader(); writer.writerows(pdf_results)
            st.download_button("Download PDF study CSV", csv_stream.getvalue(),
                               file_name="quantumshare_pdf_crypto_study.csv", mime="text/csv")
            throughput_rows = [{"size_mib": row["size_mib"], "operation": operation,
                                "mib_s": row[column]} for row in pdf_results
                for operation, column in (("Encrypt", "encrypt_throughput_mib_s"), ("Decrypt", "decrypt_throughput_mib_s"))]
            throughput_rows.sort(key=lambda row: row["size_mib"])
            throughput_fig = px.line(throughput_rows, x="size_mib", y="mib_s", color="operation", markers=True,
                                     title="End-to-end PDF throughput", labels={"size_mib":"Synthetic payload size (MiB)", "mib_s":"MiB/s"})
            throughput_fig.update_layout(template=CHART_TEMPLATE, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(throughput_fig, width="stretch")
            first_pdf_result = pdf_results[0]
            with st.expander("PDF benchmark provenance and method"):
                st.json({key: first_pdf_result[key] for key in ("run_id", "measured_at_utc", "python_version",
                    "python_implementation", "platform", "architecture", "processor", "cpu_count",
                    "argon2_version", "cryptography_version", "kdf_profile", "cipher", "order_randomized")})
                st.caption("Payload generation is excluded. Encryption and decryption timings include Argon2id and AES-GCM. The original bytes and artifacts are round-trip checked; memory figures use Python tracemalloc and exclude native allocations.")
        else:
            st.info("Choose synthetic sizes and run the study. The 50 MiB option can require substantial memory and several seconds per repetition.")

elif page == "Audit log":
    logs=conn.execute("SELECT action,object_type,object_id,outcome,detail,created_at FROM audit_logs WHERE actor_id=? ORDER BY created_at DESC LIMIT 250",(user_id,)).fetchall()
    if logs:
        st.dataframe([{"Time":r["created_at"],"Action":r["action"],"Object":r["object_type"] or "—",
                       "Reference":(r["object_id"] or "")[:12],"Outcome":r["outcome"],"Detail":json.loads(r["detail"])} for r in logs],
                     width="stretch",hide_index=True)
    else: st.info("No audit events have been recorded yet.")
    events=conn.execute("SELECT event_type,severity,detected,description,created_at FROM security_events WHERE actor_id=? ORDER BY created_at DESC LIMIT 100",(user_id,)).fetchall()
    st.subheader("Security events")
    st.dataframe([dict(e) for e in events] if events else [],width="stretch",hide_index=True)

elif page == "Settings":
    st.markdown("These settings apply to this local SQLite and object-store deployment.")
    setting=conn.execute("SELECT setting_value FROM settings WHERE setting_key='upload_limit_mib'").fetchone()
    current_limit=int(setting[0]) if setting else MAX_UPLOAD_BYTES//(1024*1024)
    with st.form("settings_form"):
        limit=st.slider("Maximum upload size (MiB)",1,50,current_limit)
        st.text_input("SQLite database",str(DB_PATH),disabled=True)
        st.text_input("Storage backend",getattr(STORAGE_BACKEND, "backend_name", type(STORAGE_BACKEND).__name__),disabled=True)
        save=st.form_submit_button("Save settings",type="primary")
    if save:
        with conn:
            conn.execute("INSERT INTO settings(setting_key,setting_value) VALUES('upload_limit_mib',?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value",(str(limit),))
        audit(conn,user_id,"settings.update","success","settings","upload_limit_mib",{"value":limit})
        st.success("Upload limit saved.")
    st.subheader("Cryptographic policy")
    st.dataframe([{"Purpose":"Signature","Algorithm":SIGNATURE_ALGORITHM,"Standard":"NIST FIPS 205"},
                  {"Purpose":"Key encapsulation","Algorithm":KEM_ALGORITHM,"Standard":"NIST FIPS 203"},
                  {"Purpose":"Key agreement","Algorithm":"X25519","Standard":"RFC 7748"},
                  {"Purpose":"File encryption","Algorithm":"AES-256-GCM","Standard":"NIST SP 800-38D"},
                  {"Purpose":"Key derivation","Algorithm":"HKDF-SHA-256","Standard":"RFC 5869"}],width="stretch",hide_index=True)
    if getattr(STORAGE_BACKEND, "backend_name", "") == "local-simulation":
        st.warning("Local simulated object storage is not a managed cloud service. Back up the database, encrypted objects, and protected checkpoint separately. Production deployment requires an independent security review and hardened secret/session management.")
