"""
HawkEye-AI — Advanced SOC & AI/ML Analyst Dashboard

Features:
  - 🚨 SOC Alert Triage with Severity Color-Coding & AI Explanations
  - 🎯 MITRE ATT&CK & CIA Triad Impact Classification (Step 1)
  - 📊 AI / ML Model Benchmark & False-Positive Analysis (Step 2)
  - 🛡️ One-Click Incident Response Playbook & Firewall Rule Generator (Step 3)
  - 🗺️ Global GeoIP Threat Intelligence & Attack Origin Map (Bonus)
  - 🔐 Cryptographic Log Integrity Verification & Tamper Detection Demo

Run:
    streamlit run dashboard/app.py
"""

import os
import sys
import json
import hashlib
from html import escape
from ipaddress import ip_address
from pathlib import Path
import pandas as pd
import streamlit as st

try:
    import pydeck as pdk
except ImportError:
    pdk = None

# Add project root to path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from dashboard.review import dismissed_alerts, set_dismissed
from auth.roles import get_role_permissions
from pipeline.score import score_components, risk_score
from pipeline.threat_intel import map_mitre_and_cia
from pipeline.playbooks import generate_playbook
from pipeline.explain import cached_explanation, explain_alert
from cloud.aws_remediation import AWSRemediationEngine
from cloud.aws_s3 import archive_alerts_to_s3
# ---------------------------------------------------------------------------
# Page Configuration
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="HawkEye-AI | SOC & AI/ML Intelligence Dashboard",
    page_icon="🦅",
    layout="wide",
    initial_sidebar_state="auto",
)

# ---------------------------------------------------------------------------
# Custom CSS for SOC-style dark theme enhancements
# ---------------------------------------------------------------------------
st.markdown("""
<style>
    [data-testid="stMainBlockContainer"] {padding-top:4rem;}
    .triage-metrics {display:grid;grid-template-columns:repeat(auto-fit,minmax(min(8.5rem,100%),1fr));gap:.65rem;margin-bottom:1rem;}
    .triage-metrics .metric-card {padding:.8rem .5rem;}
    .alert-card, .metric-card { overflow-wrap: anywhere; }
    .alert-facts {display:grid; grid-template-columns:repeat(auto-fit,minmax(min(9rem,100%),1fr)); gap:.75rem; font-size:.9rem;}
    .main-header {flex-wrap:wrap;gap:.6rem;}
    :focus-visible {outline: 3px solid #38bdf8; outline-offset:2px;}
    @media(max-width:700px){ .main-header {padding:1rem!important;} }

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
    }

    /* Main Header */
    .main-header {
        background: linear-gradient(135deg, #131722 0%, #0a0d14 100%);
        border: 1px solid #232936;
        border-radius: 12px;
        padding: 1.4rem 2rem;
        margin-bottom: 1.2rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    .main-header h1 {
        margin: 0;
        font-size: 1.8rem;
        font-weight: 700;
        background: linear-gradient(90deg, #ff4b4b, #ff8c42);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    .main-header p {
        margin: 0;
        color: #8892a4;
        font-size: 0.9rem;
    }

    /* Metric cards */
    .metric-card {
        background: linear-gradient(135deg, #1a1f2e 0%, #121622 100%);
        border: 1px solid #262e40;
        border-radius: 10px;
        padding: 1.1rem 1.3rem;
        text-align: center;
        transition: border-color 0.3s ease, transform 0.2s ease;
    }
    .metric-card:hover {
        border-color: #ff4b4b;
        transform: translateY(-2px);
    }
    .metric-card .metric-value {
        font-size: 1.9rem;
        font-weight: 700;
        margin: 0;
    }
    .metric-card .metric-label {
        font-size: 0.75rem;
        color: #8892a4;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin: 0;
    }

    /* CIA Badges */
    .cia-badge-c {
        background: rgba(56, 189, 248, 0.15);
        color: #38bdf8;
        border: 1px solid rgba(56, 189, 248, 0.35);
        padding: 3px 8px;
        border-radius: 6px;
        font-size: 0.78rem;
        font-weight: 600;
    }
    .cia-badge-i {
        background: rgba(251, 146, 60, 0.15);
        color: #fb923c;
        border: 1px solid rgba(251, 146, 60, 0.35);
        padding: 3px 8px;
        border-radius: 6px;
        font-size: 0.78rem;
        font-weight: 600;
    }
    .cia-badge-a {
        background: rgba(192, 132, 252, 0.15);
        color: #c084fc;
        border: 1px solid rgba(192, 132, 252, 0.35);
        padding: 3px 8px;
        border-radius: 6px;
        font-size: 0.78rem;
        font-weight: 600;
    }

    /* MITRE Badge */
    .mitre-badge {
        background: rgba(255, 75, 75, 0.12);
        color: #ff6b6b;
        border: 1px solid rgba(255, 75, 75, 0.3);
        padding: 3px 8px;
        border-radius: 6px;
        font-size: 0.78rem;
        font-weight: 600;
        text-decoration: none;
    }

    /* GeoIP Badge */
    .geo-badge {
        background: rgba(74, 222, 128, 0.1);
        color: #4ade80;
        border: 1px solid rgba(74, 222, 128, 0.3);
        padding: 3px 8px;
        border-radius: 6px;
        font-size: 0.78rem;
    }

    /* Alert row styling */
    .alert-card {
        background: #151926;
        border: 1px solid #232a3b;
        border-radius: 9px;
        padding: 1.1rem;
        margin-bottom: 0.8rem;
    }

    /* Confusion Matrix Box */
    .cm-box {
        border-radius: 8px;
        padding: 1.2rem;
        text-align: center;
        margin: 0.3rem;
    }
    .cm-tp { background: rgba(34, 197, 94, 0.15); border: 1px solid #22c55e; }
    .cm-tn { background: rgba(59, 130, 246, 0.15); border: 1px solid #3b82f6; }
    .cm-fp { background: rgba(239, 68, 68, 0.15); border: 1px solid #ef4444; }
    .cm-fn { background: rgba(245, 158, 11, 0.15); border: 1px solid #f59e0b; }

    /* Hide default Streamlit footer */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Data Loading
# ---------------------------------------------------------------------------
ALERT_PATH = Path(__file__).resolve().parents[1] / "alerts.json"


@st.cache_data(max_entries=3)
def load_alerts(file_version):
    """Cache only the current revision of the pipeline export."""
    raw = ALERT_PATH.read_bytes()
    data = json.loads(raw)
    records = data["alerts"]
    if not isinstance(records, list) or not isinstance(data.get("metadata", {}), dict):
        raise ValueError("Invalid batch format")
    frame = pd.DataFrame(records)
    if not frame.empty:
        if "severity" not in frame or not frame["severity"].isin(range(1, 6)).all():
            raise ValueError("Invalid incident severity")
    return frame, data.get("metadata", {}), hashlib.sha256(raw).hexdigest()


SEVERITY_LABELS = {
    1: "🟢 Low",
    2: "🟡 Medium",
    3: "🟠 High",
    4: "🔴 Critical",
    5: "🔴 CRITICAL",
}

SEVERITY_COLORS = {
    1: "#4ade80",
    2: "#facc15",
    3: "#fb923c",
    4: "#ef4444",
    5: "#dc2626",
}


# ---------------------------------------------------------------------------
# Main App
# ---------------------------------------------------------------------------
def main():
    batch_error = None
    try:
        info = ALERT_PATH.stat()
        alerts_df, metadata, batch = load_alerts((info.st_mtime_ns, info.st_size))
    except FileNotFoundError:
        batch_error = "No incident batch yet. Run python main.py to generate alerts.json."
    except (OSError, TypeError, ValueError, KeyError):
        batch_error = "The incident batch could not be read. Check alerts.json, then retry."
    if batch_error:
        alerts_df, metadata, batch = pd.DataFrame(), {}, ""
    dismissed = dismissed_alerts(batch)

    # ---- Sidebar ----
    with st.sidebar:
        st.markdown("## 🦅 HawkEye-AI")
        st.caption("Shared analyst workspace")
        st.markdown("---")

        # Role Selector
        role = st.selectbox(
            "Demo role",
            options=["admin", "viewer"],
            index=0,
            help="Admin can dismiss alerts, execute mitigations, and export data.",
        )
        permissions = get_role_permissions(role)
        # Filters
        st.markdown("### 🔍 Triage Filters")

        revision = st.session_state.get("filter_revision", 0)
        severity_range = st.slider(
            "Severity Range", key=f"severity_range_{revision}",
            min_value=1,
            max_value=5,
            value=(1, 5),
            help="Filter alerts by severity level.",
        )

        cia_filter = st.selectbox(
            "CIA Triad Filter", key=f"cia_filter_{revision}",
            options=["All", "Confidentiality", "Integrity", "Availability"],
            index=0,
            help="Filter by primary impact dimension on the CIA Triad.",
        )

        search_query = st.text_input(
            "Search Telemetry", key=f"telemetry_search_{revision}",
            placeholder="IP, port, service, attack category...",
        )

        st.markdown("---")

    # ---- Header ----
    st.markdown(
        '<div class="main-header">'
        '<div>'
        '<h1>🦅 HawkEye-AI — Security Operations Center</h1>'
        '<p>Autonomous Anomaly Detection, MITRE ATT&CK Mapping & AI Incident Response</p>'
        '</div>'
        '</div>',
        unsafe_allow_html=True,
    )

    if alerts_df.empty:
        alerts_df = pd.DataFrame(columns=["severity"])

    # Apply filters
    filtered_df = alerts_df.copy()
    filtered_df = filtered_df[
        (filtered_df["severity"] >= severity_range[0])
        & (filtered_df["severity"] <= severity_range[1])
    ]

    if cia_filter != "All" and "cia_impact" in filtered_df.columns:
        filtered_df = filtered_df[filtered_df["cia_impact"] == cia_filter]

    if search_query.strip() and not filtered_df.empty:
        fields = ["src", "dst", "service", "protocol", "label", "src_city", "src_country",
                  "mitre_technique_id", "mitre_technique_name", "port", "src_port", "dst_port"]
        mask = filtered_df.filter(items=fields).astype(str).apply(
            lambda row: row.str.contains(search_query.strip(), case=False, regex=False).any(), axis=1
        )
        filtered_df = filtered_df[mask]

    matches = filtered_df
    filtered_df = matches[~matches.index.isin(dismissed)]

    def triage():
        if batch_error:
            st.error(batch_error)
            st.button("Retry")
            return
        if alerts_df.empty:
            st.info("This batch contains no flagged incidents.")
        # Top KPI Metrics Row
        total_processed = metadata.get("total_logs_processed", len(alerts_df))
        active_alerts = len(filtered_df)
        critical_alerts = len(filtered_df[filtered_df["severity"] >= 4])
        high_alerts = len(filtered_df[filtered_df["severity"] == 3])
        avg_reputation = (
            round(filtered_df["threat_reputation_score"].mean(), 1)
            if "threat_reputation_score" in filtered_df.columns and not filtered_df.empty
            else None
        )

        metrics = [
            ("Logs ingested", total_processed, "#38bdf8"),
            ("Active matches", active_alerts, "#ff4b4b"),
            ("Critical · Sev 4–5", critical_alerts, "#ef4444"),
            ("High · Sev 3", high_alerts, "#fb923c"),
            ("Mean threat score", f"{avg_reputation}%" if avg_reputation is not None else "—", "#eab308"),
        ]
        cards = "".join(
            f'<div class="metric-card"><p class="metric-value" style="color:{color}">{escape(str(value))}</p>'
            f'<p class="metric-label">{label}</p></div>' for label, value, color in metrics
        )
        st.markdown(f'<div class="triage-metrics">{cards}</div>', unsafe_allow_html=True)
        if "review_notice" in st.session_state:
            st.success(st.session_state.pop("review_notice"))
        queue = st.radio("Incident queue", ["Active", "Dismissed"], horizontal=True)
        reviewing_dismissed = queue == "Dismissed"
        queue_df = matches[matches.index.isin(dismissed)] if reviewing_dismissed else filtered_df
        col_ctrl1, col_ctrl2 = st.columns([2, 1])
        with col_ctrl1:
            st.markdown("### Incident review")
        with col_ctrl2:
            sort_options = ["Severity (High to Low)", "Severity (Low to High)"]
            if "anomaly_score" in alerts_df:
                sort_options.append("Anomaly Magnitude")
            if "timestamp" in alerts_df:
                sort_options.append("Timestamp")
            sort_by = st.selectbox("Sort alerts by", sort_options)

        if queue_df.empty:
            st.info(f"No {queue.lower()} incidents match. Adjust the filters or switch queues.")
            if search_query or cia_filter != "All" or severity_range != (1, 5):
                def clear_filters():
                    st.session_state.filter_revision = revision + 1
                st.button("Clear filters", on_click=clear_filters)
        else:
            if sort_by == "Severity (High to Low)":
                display_df = queue_df.sort_values("severity", ascending=False)
            elif sort_by == "Severity (Low to High)":
                display_df = queue_df.sort_values("severity", ascending=True)
            elif sort_by == "Anomaly Magnitude":
                display_df = queue_df.sort_values("anomaly_score", ascending=True)
            else:
                display_df = queue_df.sort_values("timestamp", ascending=False)

            st.caption(f"{len(display_df)} {queue.lower()} incidents")
            def incident_label(i):
                incident = display_df.loc[i]
                return (f"#{i} · Severity {incident['severity']} · "
                        f"{incident.get('src', 'Unknown source')} → {incident.get('dst', 'Unknown target')}")

            idx = st.selectbox("Inspect incident", display_df.index.tolist(), format_func=incident_label)
            row = display_df.loc[idx]

            sev = int(row.get("severity", 1))
            sev_color = SEVERITY_COLORS.get(sev, "#8892a4")
            sev_label = SEVERITY_LABELS.get(sev, f"Sev-{sev}")

            cia = row.get("cia_impact", "Confidentiality")
            cia_class = "cia-badge-c" if cia == "Confidentiality" else ("cia-badge-i" if cia == "Integrity" else "cia-badge-a")

            mitre_id = row.get("mitre_technique_id", "T1499")
            mitre_name = row.get("mitre_technique_name", "Endpoint Threat")
            mitre_url = row.get("mitre_url", "https://attack.mitre.org/")

            src_ip = row.get("src", "N/A")
            dst_ip = row.get("dst", "N/A")
            country = row.get("src_country", "Unknown")
            city = row.get("src_city", "Unknown")
            asn = row.get("src_asn", "Unknown ASN")
            threat_score = row.get("threat_reputation_score", 50)

            with st.container():
                st.markdown(
                    f"""
                    <div class="alert-card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.6rem;">
                            <div>
                                <span style="color:{sev_color}; font-weight:700; font-size:1.05rem; margin-right:10px;">{sev_label}</span>
                                <span class="{cia_class}">CIA: {escape(str(cia))}</span>
                                <a href="{escape(mitre_url) if str(mitre_url).startswith('https://attack.mitre.org/') else 'https://attack.mitre.org/'}" target="_blank" class="mitre-badge" style="margin-left:6px;">🛡️ MITRE {escape(str(mitre_id))}: {escape(str(mitre_name))}</a>
                                <span class="geo-badge" style="margin-left:6px;">🌐 {escape(str(city))}, {escape(str(country))} ({escape(str(asn))})</span>
                            </div>
                            <div>
                                <span style="font-size:0.85rem; color:#8892a4;">Threat Rep: <strong style="color:#ef4444;">{escape(str(threat_score))}%</strong></span>
                            </div>
                        </div>
                        <div class="alert-facts">
                            <div><strong>Source:</strong> <code>{escape(str(src_ip))}</code></div>
                            <div><strong>Destination:</strong> <code>{escape(str(dst_ip))}</code></div>
                            <div><strong>Protocol / service:</strong> {escape(str(row.get('protocol', 'tcp')).upper())} / {escape(str(row.get('service', 'http')))}</div>
                            <div><strong>Transfer:</strong> {row.get('bytes_sent', 0):,} B sent</div>
                            <div><strong>Anomaly Score:</strong> <code style="color:#ff6b6b;">{row.get('anomaly_score', 0):.4f}</code></div>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                # Expandable Actions & Explanations
                exp_col1, exp_col2 = st.columns([1, 1])

                with exp_col1:
                    # Check session state override first
                    current_exp = st.session_state.get(f"exp_{batch}_{idx}", row.get("explanation", ""))
                    if not current_exp or "[LLM unavailable]" in current_exp:
                        current_exp = cached_explanation(row) or ""
                    is_fallback = not current_exp or "[LLM unavailable]" in current_exp

                    with st.expander(f"🤖 AI Analyst Explanation", expanded=not is_fallback):
                        if is_fallback:
                            st.caption("No saved explanation for this incident.")
                            if st.button("✨ Generate Explanation with Gemini", key=f"btn_exp_{idx}", width="stretch"):
                                with st.spinner("Analyzing telemetry with Gemini..."):
                                    new_explanation = explain_alert(row)
                                    st.session_state[f"exp_{batch}_{idx}"] = new_explanation
                                    if "[LLM unavailable]" in new_explanation:
                                        st.warning("Gemini is unavailable. Review the incident evidence or retry.")
                                    else:
                                        st.rerun()
                        else:
                            st.markdown(
                                f'<div style="background:#0f172a; border-left:3px solid #38bdf8; border-radius:6px; padding:0.8rem 1rem;">'
                                f'<span style="font-size:0.75rem; font-weight:600; color:#38bdf8; text-transform:uppercase; letter-spacing:0.05em;">Google Gemini Analysis</span>'
                                f'<p style="font-size:0.92rem; line-height:1.5; color:#e2e8f0; margin:0.4rem 0 0 0;">{escape(current_exp)}</p>'
                                f'</div>',
                                unsafe_allow_html=True,
                            )

                with exp_col2:
                    playbook = row.get("playbook", {})
                    if playbook:
                        with st.expander("🛡️ Incident Response Playbook & Firewall Rules", expanded=False):
                            st.markdown("##### 1. Linux Kernel Firewall (`iptables`) Rule")
                            st.code(playbook.get("iptables", ""), language="bash")

                            st.markdown("##### 2. AWS Cloud Security Group Revocation")
                            st.code(playbook.get("aws_cli", ""), language="bash")

                            st.markdown("##### 3. Snort / Suricata IDS Signature")
                            st.code(playbook.get("snort_rule", ""), language="c")

                            st.markdown("##### 4. NIST SP 800-61 Incident Response Workflow")
                            for step in playbook.get("steps", []):
                                st.write(f"• **{step.get('phase')}:** {step.get('action')}")

                            if permissions.get("can_dismiss", False):
                                st.download_button(
                                    label="💾 Download Remediation Script (.sh)",
                                    data=playbook.get("remediation_script", ""),
                                    file_name=f"remediate_{src_ip}.sh",
                                    mime="text/x-sh",
                                    key=f"dl_script_{idx}",
                                )

                if permissions.get("can_dismiss", False):
                    verb = "Restore" if reviewing_dismissed else "Dismiss"
                    if st.button(f"{verb} alert #{idx}", key=f"{verb}_{batch}_{idx}"):
                        set_dismissed(batch, idx, not reviewing_dismissed)
                        st.session_state.review_notice = f"Alert #{idx} moved to the {'active' if reviewing_dismissed else 'dismissed'} queue."
                        st.rerun()

                st.markdown("<hr style='border-color:#1e2433; margin:0.4rem 0 0.8rem 0;'>", unsafe_allow_html=True)

            # Export
            if permissions.get("can_export", False):
                st.download_button(
                    label="📥 Export Triage Report (CSV)",
                    data=display_df.to_csv(index=False),
                    file_name="hawkeye_alerts_export.csv",
                    mime="text/csv",
                )

    # -----------------------------------------------------------------------
    # TAB: AWS Cloud Telemetry & SOAR
    # -----------------------------------------------------------------------
    def cloud():
        st.markdown("### Cloud operations simulator")
        st.caption("Sample AWS environment · Practice containment and review the simulated receipt.")

        # Cloud Architecture KPIs
        c_kpi1, c_kpi2, c_kpi3, c_kpi4 = st.columns(4)
        with c_kpi1:
            st.markdown(
                '<div class="metric-card">'
                '<p class="metric-value" style="color:#38bdf8;">3 VPCs</p>'
                '<p class="metric-label">Monitored Cloud VPCs</p>'
                '</div>',
                unsafe_allow_html=True,
            )
        with c_kpi2:
            st.markdown(
                '<div class="metric-card">'
                '<p class="metric-value" style="color:#a855f7;">4 Regions</p>'
                '<p class="metric-label">us-east-1, ap-south-1, eu-west-1, us-west-2</p>'
                '</div>',
                unsafe_allow_html=True,
            )
        with c_kpi3:
            st.markdown(
                '<div class="metric-card">'
                '<p class="metric-value" style="color:#ef4444;">i-0a87612f</p>'
                '<p class="metric-label">Flagged Workload (EC2)</p>'
                '</div>',
                unsafe_allow_html=True,
            )
        with c_kpi4:
            st.markdown(
                '<div class="metric-card">'
                '<p class="metric-value" style="color:#22c55e;">Zero-Trust</p>'
                '<p class="metric-label">Quarantine SG Ready</p>'
                '</div>',
                unsafe_allow_html=True,
            )

        st.markdown("<br>", unsafe_allow_html=True)

        col_cloud_left, col_cloud_right = st.columns([1.1, 0.9])

        with col_cloud_left:
            st.markdown("#### 📡 Cloud Threat Intelligence & Ingested Telemetry")
            st.markdown("""
            The sample environment illustrates two telemetry sources:
            - **AWS VPC Flow Logs (v2)**: Capturing inter-subnet traffic, dropped ingress packets, and suspicious outbound tunnels.
            - **AWS CloudTrail Management Events**: Monitoring IAM privilege escalations, unauthorized security group alterations, and sensitive S3 bucket policy mutations.
            """)

            # Sample or Filtered Cloud Incidents
            cloud_incidents_data = [
                {
                    "Incident": "S3 Data Exfiltration",
                    "Target Resource": "arn:aws:s3:::hawkeye-finance-records-2026",
                    "Source Workload": "i-0a87612f0b9e812d4 (us-east-1)",
                    "Threat Vector": "T1530: Cloud Storage Exfiltration",
                    "Severity": "🔴 Critical (Sev 5)",
                    "Status": "ACTIVE",
                },
                {
                    "Incident": "EC2 Cryptomining (Stratum Pool)",
                    "Target Resource": "i-0f987213bc45a6789 (ap-south-1)",
                    "Source Workload": "EC2 Worker Subnet (Port 3333)",
                    "Threat Vector": "T1496: Cloud Resource Hijacking",
                    "Severity": "🔴 Critical (Sev 4)",
                    "Status": "ACTIVE",
                },
                {
                    "Incident": "Permissive SG Ingress 0.0.0.0/0",
                    "Target Resource": "sg-07e15fa8c9b421a10 (vpc-07e15fa8)",
                    "Source Workload": "Port 22/3389 Ingress Probe",
                    "Threat Vector": "T1562.007: Disable Cloud Tools",
                    "Severity": "🟠 High (Sev 3)",
                    "Status": "INVESTIGATING",
                },
                {
                    "Incident": "IAM Privilege Escalation Attempt",
                    "Target Resource": "arn:aws:iam::123456789012:user/developer-temp",
                    "Source Workload": "AttachUserPolicy (AdministratorAccess)",
                    "Threat Vector": "T1078.004: Cloud IAM Accounts",
                    "Severity": "🟠 High (Sev 3)",
                    "Status": "INVESTIGATING",
                },
            ]
            st.dataframe(pd.DataFrame(cloud_incidents_data), width="stretch", hide_index=True)

            st.markdown("#### 🛡️ CIS AWS Foundations Benchmark Compliance")
            c1, c2 = st.columns(2)
            with c1:
                st.success("✅ **CIS 1.4**: Root account MFA enabled and active")
                st.success("✅ **CIS 3.1**: CloudTrail enabled across all AWS regions")
                st.success("✅ **CIS 3.9**: VPC Flow Logs active on all 3 VPCs")
            with c2:
                st.warning("⚠️ **CIS 4.1**: Security Group allows 0.0.0.0/0 on port 22")
                st.warning("⚠️ **CIS 2.1**: S3 bucket public access block missing on 1 bucket")
                st.info("ℹ️ **CIS 1.16**: IAM access keys rotated within 90 days")

        with col_cloud_right:
            st.markdown("#### ⚡ Interactive AWS Cloud SOAR Remediation")
            st.caption("Choose a containment action and target to generate a dry-run receipt.")

            remediation_engine = AWSRemediationEngine()

            action_type = st.selectbox(
                "Select AWS Containment Action",
                [
                    "🛡️ EC2 Instance Isolation (Quarantine Security Group)",
                    "🔐 Deactivate Compromised IAM Access Key",
                    "🪣 Lockdown S3 Bucket (Enforce Public Access Block)",
                    "🚫 Block Attacker via VPC Network ACL Ingress Rule",
                ],
            )


            if "EC2" in action_type:
                target_ec2 = st.text_input("Target EC2 Instance ID", value="i-0a87612f0b9e812d4")
                target_vpc = st.text_input("VPC ID", value="vpc-07e15fa8c9b421a10")
            elif "IAM" in action_type:
                target_user = st.text_input("IAM Username", value="developer-temp")
                target_key = st.text_input("AWS Access Key ID", value="AKIAIOSFODNN7EXAMPLE")
            elif "S3" in action_type:
                target_bucket = st.text_input("S3 Bucket Name", value="hawkeye-finance-records-2026")
            else:
                target_nacl = st.text_input("VPC Network ACL ID", value="acl-09823412")
                target_ip = st.text_input("Attacker IP Address to Block", value="185.220.101.5")

            if permissions["can_dismiss"]:
                if st.button("Simulate containment", type="primary", width="stretch"):
                    validation_error = None
                    if "EC2" in action_type:
                        targets = (target_ec2, target_vpc)
                    elif "IAM" in action_type:
                        targets = (target_user, target_key)
                    elif "S3" in action_type:
                        targets = (target_bucket,)
                    else:
                        targets = (target_nacl, target_ip)
                        try:
                            ip_address(target_ip)
                        except ValueError:
                            validation_error = "Enter a valid address to block."
                    if not all(value.strip() for value in targets):
                        validation_error = "Complete all target fields before running the simulation."
                    if validation_error:
                        st.error(validation_error)
                    else:
                        with st.spinner("Preparing simulation receipt..."):
                            if "EC2" in action_type:
                                receipt = remediation_engine.quarantine_ec2_instance(target_ec2, target_vpc, dry_run=True)
                            elif "IAM" in action_type:
                                receipt = remediation_engine.revoke_iam_credentials(target_user, target_key, dry_run=True)
                            elif "S3" in action_type:
                                receipt = remediation_engine.block_s3_public_access(target_bucket, dry_run=True)
                            else:
                                receipt = remediation_engine.block_vpc_nacl_ip(target_nacl, target_ip, dry_run=True)

                        st.success(f"Simulation completed · {receipt.get('action')}")
                        st.json(receipt)
            else:
                st.warning("🔒 Admin role required to execute AWS Cloud Remediation.")

            st.markdown("---")
            st.markdown("#### 📦 AWS S3 Cryptographic Batch Archival")
            st.caption("Preview the archive destination and encryption metadata for the full batch.")
            if permissions["can_export"] and batch and st.button("Simulate batch archive", width="stretch"):
                s3_receipt = archive_alerts_to_s3(
                    {"metadata": metadata, "alerts": alerts_df.to_dict(orient="records")},
                    bucket_name="hawkeye-soc-incident-archives",
                    dry_run=True,
                )
                st.info(f"S3 URI: {s3_receipt.get('s3_uri')}")
                st.json(s3_receipt)

    # -----------------------------------------------------------------------
    # TAB 3: Live Severity & Triage Simulator
    # -----------------------------------------------------------------------
    def simulator():
        st.markdown("### ⚡ Live Network Log Triage & Severity Calculator")
        st.caption("Simulate an incoming live cloud packet or attack vector to dynamically compute its Severity Score (1-5), Likelihood vs. Impact breakdown, MITRE ATT&CK mapping, and automated SOAR remediation playbooks.")

        with st.form("severity_inputs"):
            sim_col1, sim_col2, sim_col3 = st.columns(3)
            with sim_col1:
                st.markdown("##### 🌐 Network Identifiers")
                sim_src = st.text_input("Source IP (Attacker)", value="192.168.1.105")
                sim_dst = st.text_input("Target IP (Cloud VPC)", value="10.0.0.15")
                sim_proto = st.selectbox("Protocol", ["tcp", "udp", "icmp", "ospf"], index=0)
                sim_service = st.selectbox(
                    "Target Service",
                    ["ssh", "telnet", "ftp", "http", "dns", "smtp", "private", "other"],
                    index=0,
                )
                sim_flag = st.selectbox(
                    "TCP Connection Flag",
                    ["S0 (SYN Flood / Probe)", "SF (Normal Established)", "REJ (Rejected)", "RSTO (Reset Out)", "RSTR (Reset Resp)"],
                    index=0,
                )
                flag_code = sim_flag.split(" ")[0]

            with sim_col2:
                st.markdown("##### 📦 Traffic Metrics & Telemetry")
                sim_bytes_sent = st.number_input("Bytes Sent (Client → Server)", min_value=0, max_value=10000000, value=65000, step=1000)
                sim_bytes_recv = st.number_input("Bytes Received (Server → Client)", min_value=0, max_value=10000000, value=120, step=10)
                sim_failed_logins = st.number_input("Failed Login Attempts", min_value=0, max_value=50, value=3, step=1)
                sim_root_shell = st.checkbox("Root Shell / SU Escalation Attempted", value=False)

            with sim_col3:
                st.markdown("##### 🧠 AI/ML Anomaly Parameters")
                sim_anomaly_score = st.slider(
                    "Isolation Forest Anomaly Score",
                    min_value=-0.50,
                    max_value=0.20,
                    value=-0.38,
                    step=0.01,
                    help="More negative indicates extreme statistical outlier / anomaly. Positive indicates normal traffic.",
                )
                sim_label = st.selectbox(
                    "Heuristic Attack Label",
                    ["probe", "dos", "exploits", "backdoor", "fuzzers", "normal"],
                    index=0,
                )

            include_ai = st.checkbox("Include Gemini explanation", value=False)
            calc_btn = st.form_submit_button("Compute severity", width="stretch", type="primary")

        if calc_btn:
            try:
                sim_src, sim_dst = str(ip_address(sim_src)), str(ip_address(sim_dst))
            except ValueError:
                st.error("Enter valid source and target IP addresses.")
                return
            sim_row = pd.Series({
                "src": sim_src,
                "dst": sim_dst,
                "protocol": sim_proto,
                "protocol_type": sim_proto,
                "protocol_type_original": sim_proto,
                "service": sim_service,
                "service_original": sim_service,
                "flag": flag_code,
                "flag_original": flag_code,
                "bytes_sent": sim_bytes_sent,
                "bytes_recv": sim_bytes_recv,
                "src_bytes": sim_bytes_sent,
                "dst_bytes": sim_bytes_recv,
                "num_failed_logins": sim_failed_logins,
                "root_shell": 1 if sim_root_shell else 0,
                "su_attempted": 1 if sim_root_shell else 0,
                "anomaly_score": sim_anomaly_score,
                "label": sim_label,
            })

            # 1. Compute dynamic severity
            lik_val, imp_val = score_components(sim_row)
            live_sev = risk_score(sim_row)
            sim_row["severity"] = live_sev

            # 2. Enrich with MITRE ATT&CK and CIA Triad
            mitre_cia = map_mitre_and_cia(sim_row.to_dict())

            # 3. Generate SOAR Playbook
            playbook = generate_playbook({**sim_row.to_dict(), **mitre_cia, "severity": live_sev})

            # 4. Generate AI Explanation
            with st.spinner("🤖 AI Analyst (Google Gemini) analyzing live packet telemetry..."):
                explanation = explain_alert(sim_row) if include_ai else "Gemini analysis was not requested."

            st.session_state.last_assessment = (
                live_sev, lik_val, imp_val, mitre_cia, playbook, explanation, flag_code, sim_service, sim_src, sim_dst
            )

        if "last_assessment" in st.session_state:
            (live_sev, lik_val, imp_val, mitre_cia, playbook, explanation,
             flag_code, sim_service, sim_src, sim_dst) = st.session_state.last_assessment
            # Display Results
            st.markdown("---")
            st.markdown("#### Incident assessment")

            st.caption(f"Last submitted flow · {sim_src} → {sim_dst}")
            k1, k2, k3, k4 = st.columns(4)
            sev_color = SEVERITY_COLORS.get(live_sev, "#ff4b4b")
            sev_label = SEVERITY_LABELS.get(live_sev, f"Sev-{live_sev}")

            with k1:
                st.markdown(
                    f'<div class="metric-card" style="border-color:{sev_color};">'
                    f'<p class="metric-value" style="color:{sev_color};">Level {live_sev}</p>'
                    f'<p class="metric-label">Calculated Severity ({sev_label})</p>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
            with k2:
                st.markdown(
                    f'<div class="metric-card">'
                    f'<p class="metric-value" style="color:#38bdf8;">{lik_val} / 5.0</p>'
                    f'<p class="metric-label">Likelihood (60% Weight)</p>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
            with k3:
                st.markdown(
                    f'<div class="metric-card">'
                    f'<p class="metric-value" style="color:#fb923c;">{imp_val:.1f} / 5.0</p>'
                    f'<p class="metric-label">Impact (40% Weight)</p>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
            with k4:
                cia_impact = mitre_cia.get("cia_impact", "Availability")
                st.markdown(
                    f'<div class="metric-card">'
                    f'<p class="metric-value" style="color:#a855f7;">{cia_impact}</p>'
                    f'<p class="metric-label">Primary CIA Triad Impact</p>'
                    f'</div>',
                    unsafe_allow_html=True,
                )

            st.markdown("<br>", unsafe_allow_html=True)

            # Mathematical Formula Callout
            st.info(
                f"🧮 **Severity Formula**: `clamp(round(Likelihood × 0.6 + Impact × 0.4), 1, 5)` "
                f"➔ `round({lik_val} × 0.6 + {imp_val:.1f} × 0.4)` = `round({(lik_val * 0.6) + (imp_val * 0.4):.2f})` = **Severity {live_sev}**"
            )

            # AI Explanation Callout
            st.markdown(
                f'<div style="background:#131826; border-left:4px solid #38bdf8; border-radius:8px; padding:1rem 1.2rem; margin:1rem 0;">'
                f'<span style="font-weight:600; color:#38bdf8;">🤖 AI Triage Explanation (Google Gemini):</span><br>'
                f'<span style="color:#e2e8f0; font-size:0.95rem;">{escape(explanation)}</span>'
                f'</div>',
                unsafe_allow_html=True,
            )

            # MITRE & SOAR in two columns
            col_mitre, col_soar = st.columns(2)
            with col_mitre:
                st.markdown("##### 🎯 MITRE ATT&CK Matrix Alignment")
                st.markdown(f"- **Tactic**: `{mitre_cia.get('mitre_tactic', 'Discovery')}` ({mitre_cia.get('mitre_tactic_id', 'TA0007')})")
                st.markdown(f"- **Technique**: `{mitre_cia.get('mitre_technique_name', 'Network Service Discovery')}` ([{mitre_cia.get('mitre_technique_id', 'T1046')}]({mitre_cia.get('mitre_url', '#')}))")
                st.markdown(f"- **Connection State**: Flag `{flag_code}` for service `{sim_service}`")

            with col_soar:
                st.markdown("##### 🛡️ Automated SOAR Incident Response Playbook")
                st.caption("One-click copyable firewall mitigation commands:")
                st.code(playbook.get("iptables", ""), language="bash")
                st.caption("AWS EC2 Cloud Security Group Revocation:")
                st.code(playbook.get("aws_cli", ""), language="bash")

    # -----------------------------------------------------------------------
    # TAB 3: Threat Intelligence Map (Bonus)
    # -----------------------------------------------------------------------
    def threat_map():
        st.markdown("### 🗺️ Global Cyber Attack Origin & Telemetry Map")
        st.caption("Visualizing geographical origin of anomalous traffic targeting HawkEye Cloud Datacenter.")

        map_fields = ["src", "dst", "src_city", "src_country", "src_lat", "src_lon", "dst_lat",
                      "dst_lon", "severity", "label", "mitre_technique_id", "threat_reputation_score"]
        if set(map_fields).issubset(filtered_df.columns):
            # Prepare map data
            map_data = filtered_df[map_fields].dropna().copy()

            if not map_data.empty and pdk is not None:
                # Color based on severity
                def get_rgb(sev):
                    if sev >= 4:
                        return [239, 68, 68, 220]  # Red
                    elif sev == 3:
                        return [251, 146, 60, 200]  # Orange
                    return [250, 204, 21, 180]      # Yellow

                map_data["color"] = map_data["severity"].apply(get_rgb)

                # Source Scatter Layer
                layer_attacks = pdk.Layer(
                    "ScatterplotLayer",
                    data=map_data,
                    get_position=["src_lon", "src_lat"],
                    get_color="color",
                    get_radius=180000,
                    pickable=True,
                )

                # Target Datacenter Layer (Cloud VPC)
                target_df = pd.DataFrame([{
                    "name": "HawkEye Cloud VPC (AWS ap-south-1 Mumbai)",
                    "lon": 72.8777,
                    "lat": 19.0760,
                }])
                layer_vpc = pdk.Layer(
                    "ScatterplotLayer",
                    data=target_df,
                    get_position=["lon", "lat"],
                    get_color=[34, 197, 94, 255],
                    get_radius=280000,
                    pickable=True,
                )

                # Arc Layer from Attacker to Target
                layer_arcs = pdk.Layer(
                    "ArcLayer",
                    data=map_data,
                    get_source_position=["src_lon", "src_lat"],
                    get_target_position=["dst_lon", "dst_lat"],
                    get_source_color=[239, 68, 68, 160],
                    get_target_color=[34, 197, 94, 200],
                    get_width=2.5,
                    pickable=True,
                )

                view_state = pdk.ViewState(
                    latitude=23.0,
                    longitude=45.0,
                    zoom=1.4,
                    pitch=30,
                )

                deck = pdk.Deck(
                    layers=[layer_attacks, layer_vpc, layer_arcs],
                    initial_view_state=view_state,
                    tooltip={
                        "html": "<b>{src_city}, {src_country}</b><br/>"
                                "Attacker IP: <code>{src}</code><br/>"
                                "Severity: Sev-{severity}<br/>"
                                "Attack Type: {label}<br/>"
                                "Threat Score: {threat_reputation_score}%"
                    },
                    map_style=None,
                )
                st.pydeck_chart(deck)
            else:
                st.info("Pydeck visualization requires valid coordinate records.")

            # Geo summary table
            col_geo1, col_geo2 = st.columns(2)
            with col_geo1:
                st.markdown("#### 🌍 Top Attacking Countries")
                top_countries = (
                    map_data["src_country"]
                    .value_counts()
                    .reset_index()
                    .rename(columns={"index": "Country", "count": "Attacks Detected"})
                )
                st.dataframe(top_countries, width="stretch")

            with col_geo2:
                st.markdown("#### 🛡️ Protected Cloud Infrastructure")
                st.info(
                    "**Protected Host:** AWS VPC ap-south-1 (Mumbai Gateway)\n\n"
                    "• Inbound Network Traffic: Monitored via Isolation Forest\n"
                    "• Perimeter Mitigation: Automated Security Group Revocation & IPTables\n"
                    "• Log Integrity: SHA-256 Batch Cryptographic Verification"
                )

        else:
            st.info("This batch has no mapped incidents.")

    def workbench():
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        from dashboard.ml_workbench import render_ml_workbench
        render_ml_workbench(metadata, project_root, role)

    # -----------------------------------------------------------------------
    # TAB 4: Cryptographic Log Integrity
    # -----------------------------------------------------------------------
    def integrity():
        st.markdown("### Batch integrity demonstration")
        st.caption("Demonstrates the Cryptography & Log Integrity unit from the Cyber Security syllabus.")

        batch_hash = metadata.get("batch_hash", "N/A")

        st.markdown("##### Canonical SHA-256 Batch Hash")
        st.code(batch_hash, language=None)

        if "is_tampered" not in st.session_state:
            st.session_state.is_tampered = False

        c1, c2, c3 = st.columns(3)
        with c1:
            if st.button("Check demo state", width="stretch"):
                if st.session_state.is_tampered:
                    st.session_state.integrity_status = "fail"
                else:
                    st.session_state.integrity_status = "pass"
        with c2:
            if st.button("💥 Simulate Attacker Tampering", width="stretch"):
                st.session_state.is_tampered = True
                st.session_state.integrity_status = "tampered"
        with c3:
            if st.button("🔄 Reset Integrity State", width="stretch"):
                st.session_state.is_tampered = False
                st.session_state.integrity_status = None
                st.rerun()

        status = st.session_state.get("integrity_status")
        if status == "pass":
            st.success("Simulation passed. The demo batch is in its original state.")
        elif status in ("fail", "tampered"):
            st.error("Simulated tampering detected. Reset to restore the demo state.")


    page = st.navigation([
        st.Page(triage, title="Incident triage", icon="🚨", default=True),
        st.Page(simulator, title="Severity simulator", icon="⚡", url_path="simulator"),
        st.Page(cloud, title="Cloud operations", icon="☁️", url_path="cloud"),
        st.Page(threat_map, title="Threat map", icon="🌐", url_path="map"),
        st.Page(workbench, title="ML workbench", icon="📊", url_path="workbench"),
        st.Page(integrity, title="Batch integrity", icon="🔐", url_path="integrity"),
    ])
    page.run()


if __name__ == "__main__":
    main()
