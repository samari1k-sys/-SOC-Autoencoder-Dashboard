import html
import math
import re

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# --- 1. PAGE CONFIG ---
st.set_page_config(
    page_title="SOC Autoencoder Security Operations Center",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# --- 2. COLOR PALETTES ---
REPORT_SECTION_COLORS = {
    "THREAT SUMMARY": "#7de8ff",
    "LIKELY CAUSE": "#ffd166",
    "ATTACKER ORIGIN": "#1fffb4",
    "TARGET SYSTEM": "#9d7dff",
    "INVESTIGATION RECOMMENDATION": "#ff9f43",
    "FIX SOLUTION": "#00ff99",
    "SEVERITY": "#ff5c7a",
}

SEVERITY_COLORS = {
    "Low": "#21d4fd",
    "Medium": "#ffd166",
    "High": "#ff8c42",
    "Critical": "#ff4d6d",
}

PROTOCOL_COLORS = {
    "SSH": "#ff6b81",
    "HTTP": "#ffd166",
    "HTTPS": "#1fffb4",
    "DNS": "#7de8ff",
    "TCP": "#9d7dff",
    "UDP": "#ff9f43",
    "FTP": "#f07178",
    "SMB": "#c792ea",
    "RDP": "#ff5c7a",
    "ICMP": "#80deea",
}

PORT_COLORS = {
    "22": "#ff6b81",
    "80": "#ffd166",
    "443": "#1fffb4",
    "53": "#7de8ff",
    "3389": "#ff5c7a",
    "21": "#f07178",
    "23": "#c792ea",
    "445": "#9d7dff",
    "25": "#ffb347",
    "3306": "#80deea",
    "8080": "#ffd166",
}


# --- 3. DEMO DATA (cloud does not use DB or LLM) ---
def build_demo_data() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "IncidentTime": "2026-04-18 18:40:10",
                "SourceIP": "192.168.1.20",
                "DestinationIP": "10.0.0.15",
                "DestinationPort": 22,
                "Protocol": "SSH",
                "AnomalyScore": 0.6886,
                "Gemma_Insight": (
                    "THREAT SUMMARY: Repeated SSH authentication failures indicate a brute-force intrusion attempt.\n"
                    "LIKELY CAUSE: A compromised internal workstation is attempting lateral movement using weak or reused credentials.\n"
                    "ATTACKER ORIGIN: Internal traffic from 192.168.1.20.\n"
                    "TARGET SYSTEM: Linux SSH administration service on 10.0.0.15.\n"
                    "INVESTIGATION RECOMMENDATION: Review auth.log, firewall logs, and endpoint telemetry for the source host.\n"
                    "FIX SOLUTION: Isolate the source host, reset credentials, and enforce MFA for SSH access.\n"
                    "SEVERITY: Critical"
                ),
            },
            {
                "IncidentTime": "2026-04-18 18:52:34",
                "SourceIP": "172.16.1.44",
                "DestinationIP": "10.0.0.25",
                "DestinationPort": 443,
                "Protocol": "HTTPS",
                "AnomalyScore": 0.4312,
                "Gemma_Insight": (
                    "THREAT SUMMARY: Unusual HTTPS transfer volume suggests possible staged data exfiltration.\n"
                    "LIKELY CAUSE: Abnormal outbound traffic burst from a sensitive application node.\n"
                    "ATTACKER ORIGIN: Internal application subnet traffic.\n"
                    "TARGET SYSTEM: Secure web service on 10.0.0.25.\n"
                    "INVESTIGATION RECOMMENDATION: Review web server logs, proxy records, and outbound transfer metadata.\n"
                    "FIX SOLUTION: Restrict outbound sessions, review service accounts, and enable DLP alerts.\n"
                    "SEVERITY: High"
                ),
            },
            {
                "IncidentTime": "2026-04-18 19:01:12",
                "SourceIP": "10.20.0.18",
                "DestinationIP": "10.0.0.30",
                "DestinationPort": 80,
                "Protocol": "HTTP",
                "AnomalyScore": 0.2944,
                "Gemma_Insight": (
                    "THREAT SUMMARY: Elevated HTTP request frequency indicates scripted reconnaissance activity.\n"
                    "LIKELY CAUSE: Automated probing against exposed web routes.\n"
                    "ATTACKER ORIGIN: Internal test or compromised browser host.\n"
                    "TARGET SYSTEM: Web application node on port 80.\n"
                    "INVESTIGATION RECOMMENDATION: Review access logs, user-agent strings, and WAF events.\n"
                    "FIX SOLUTION: Rate-limit the endpoint and harden exposed routes.\n"
                    "SEVERITY: Medium"
                ),
            },
            {
                "IncidentTime": "2026-04-18 19:09:27",
                "SourceIP": "10.10.10.8",
                "DestinationIP": "10.0.0.44",
                "DestinationPort": 53,
                "Protocol": "DNS",
                "AnomalyScore": 0.1123,
                "Gemma_Insight": (
                    "THREAT SUMMARY: Low-intensity DNS anomaly detected with limited operational impact.\n"
                    "LIKELY CAUSE: Misconfigured resolver retries or benign service fluctuation.\n"
                    "ATTACKER ORIGIN: Internal infrastructure traffic.\n"
                    "TARGET SYSTEM: DNS service endpoint on 10.0.0.44.\n"
                    "INVESTIGATION RECOMMENDATION: Review resolver configuration, cache behavior, and request volume.\n"
                    "FIX SOLUTION: Correct resolver settings and monitor for recurrence.\n"
                    "SEVERITY: Low"
                ),
            },
        ]
    )


# --- 4. HELPERS ---
def _severity_cell(value) -> str:
    color = SEVERITY_COLORS.get(str(value), "#dbe8f5")
    return f"<span style='color:{color}; font-weight:700;'>{html.escape(str(value))}</span>"


def _protocol_cell(value) -> str:
    color = PROTOCOL_COLORS.get(str(value).upper(), "#00ffcc")
    return f"<span style='color:{color}; font-weight:700; letter-spacing:0.04em;'>{html.escape(str(value))}</span>"


def _port_cell(value) -> str:
    try:
        key = str(int(value))
    except Exception:
        key = ""
    color = PORT_COLORS.get(key, "#21d4fd")
    return f"<span style='color:{color}; font-weight:700; font-family:Consolas, monospace;'>{html.escape(str(value))}</span>"


def _ip_cell(value) -> str:
    return f"<span style='color:#21d4fd; font-family:Consolas, monospace;'>{html.escape(str(value))}</span>"


def format_gemma_report(report_text: str) -> str:
    if not report_text:
        return "<p style='color:#dbe8f5;'>No Gemma report is available for this alert.</p>"

    cleaned = report_text.replace("**", "")
    sections: list[tuple[str, str]] = []
    current_heading = None
    buffer: list[str] = []

    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        matched_heading = None
        for heading in REPORT_SECTION_COLORS:
            prefix = f"{heading}:"
            if line.upper().startswith(prefix):
                matched_heading = heading
                content = line[len(prefix):].strip()
                break

        if matched_heading:
            if current_heading is not None:
                sections.append((current_heading, "<br>".join(html.escape(item) for item in buffer if item)))
            current_heading = matched_heading
            buffer = [content] if content else []
        else:
            buffer.append(line)

    if current_heading is not None:
        sections.append((current_heading, "<br>".join(html.escape(item) for item in buffer if item)))

    if not sections:
        return f"<p style='color:#dbe8f5; line-height:1.6;'>{html.escape(cleaned).replace(chr(10), '<br>')}</p>"

    def emphasize_terms(value: str) -> str:
        styled = value
        styled = re.sub(
            r"\b(ALERT|CRITICAL|HIGH-RISK|High-Risk|SEVERITY)\b",
            r"<span style='color:#ff5c7a; font-weight:700;'>\1</span>",
            styled,
        )
        for level, color in SEVERITY_COLORS.items():
            styled = re.sub(
                rf"\b({level})\b",
                rf"<span style='color:{color}; font-weight:700;'>\1</span>",
                styled,
            )
        styled = re.sub(
            r"\b(suspicious|Suspicious|brute-force|Brute-Force|enumeration|Enumeration|anomaly|Anomaly)\b",
            r"<span style='color:#ffb347; font-weight:700;'>\1</span>",
            styled,
        )
        styled = re.sub(
            r"\b(Internal|External|Origin|ORIGIN)\b",
            r"<span style='color:#7de8ff; font-weight:700;'>\1</span>",
            styled,
        )
        for protocol, color in PROTOCOL_COLORS.items():
            styled = re.sub(
                rf"\b({protocol})\b",
                rf"<span style='color:{color}; font-weight:700;'>\1</span>",
                styled,
            )
        for port_value, color in PORT_COLORS.items():
            styled = re.sub(
                rf"(?<!\d)({port_value})(?!\d)",
                rf"<span style='color:{color}; font-weight:700; font-family:Consolas, monospace;'>\1</span>",
                styled,
            )
        styled = re.sub(
            r"\b((?:\d{1,3}\.){3}\d{1,3})\b",
            r"<span style='color:#21d4fd; font-weight:700; font-family:Consolas, monospace;'>\1</span>",
            styled,
        )
        styled = re.sub(
            r"(/[^\s<]+)",
            r"<span style='color:#00ff99; font-family:Consolas, monospace;'>\1</span>",
            styled,
        )
        return styled

    rendered_sections = []
    for heading, body in sections:
        emphasized_body = emphasize_terms(body)
        rendered_sections.append(
            f"""
            <div style='margin-bottom:12px; padding:12px 14px; border-radius:12px; background:rgba(255,255,255,0.03); border-left:4px solid {REPORT_SECTION_COLORS[heading]};'>
                <div style='color:{REPORT_SECTION_COLORS[heading]}; font-weight:700; margin-bottom:6px; letter-spacing:0.03em;'>{heading}</div>
                <div style='color:#dbe8f5; line-height:1.7; font-size:0.95rem;'>{emphasized_body}</div>
            </div>
            """
        )

    return "".join(rendered_sections)


def render_dark_table(dataframe: pd.DataFrame, columns: list[str] | None = None) -> str:
    table_df = dataframe.copy()
    if columns is not None:
        table_df = table_df[columns]

    if "AnomalyScore" in table_df.columns:
        table_df["AnomalyScore"] = table_df["AnomalyScore"].map(lambda value: f"{float(value):.4f}")
    if "SeverityLevel" in table_df.columns:
        table_df["SeverityLevel"] = table_df["SeverityLevel"].map(_severity_cell)
    if "Protocol" in table_df.columns:
        table_df["Protocol"] = table_df["Protocol"].map(_protocol_cell)
    if "DestinationPort" in table_df.columns:
        table_df["DestinationPort"] = table_df["DestinationPort"].map(_port_cell)
    if "SourceIP" in table_df.columns:
        table_df["SourceIP"] = table_df["SourceIP"].map(_ip_cell)
    if "DestinationIP" in table_df.columns:
        table_df["DestinationIP"] = table_df["DestinationIP"].map(_ip_cell)

    return table_df.to_html(classes="hacker-table", index=False, escape=False)


# --- 5. STYLING ---
st.markdown(
    """
    <style>
    :root {
        --bg-main: #07111f;
        --text-main: #dbe8f5;
    }
    .stApp { background: var(--bg-main) !important; }
    .hacker-card-blue, .hacker-card-green {
        background: rgba(10, 18, 33, 0.88);
        border: 1px solid rgba(58,160,255,0.22);
        border-radius: 16px;
        padding: 16px 18px;
        margin-bottom: 18px;
        box-shadow: 0 12px 30px rgba(0,0,0,0.25);
    }
    .hacker-card-green {
        border: 1px solid rgba(0,255,140,0.28);
    }
    .hacker-card-blue h2, .hacker-card-green h2 {
        margin-bottom: 0;
        font-size: 1.8rem;
    }
    table.hacker-table {
        width: 100%; border-collapse: collapse; color: #00ffcc;
        font-size: 0.88rem; font-family: 'Segoe UI';
    }
    table.hacker-table th {
        border-bottom: 2px solid #0055ff; padding: 10px; text-align: left;
        color: #0088ff; text-transform: uppercase;
    }
    table.hacker-table td {
        border-bottom: 1px dashed #112244; padding: 10px; color: #a9b7c6;
    }
    table.hacker-table tr:hover { background-color: #001133; }
    .alert-red { color: #ff3333; font-weight: bold; }
    .alert-green { color: #00ff55; font-weight: bold; }
    .modern-hero {
        background: linear-gradient(135deg, #10284d, #09131f);
        border: 1px solid rgba(125,232,255,0.22);
        border-radius: 18px;
        padding: 22px 26px;
        margin-bottom: 16px;
        color: #e5eef8;
    }
    .compact-chip-wrap {
        display: flex; flex-wrap: wrap; gap: 10px; margin-top: 10px;
    }
    .compact-chip {
        display: inline-flex; align-items: center; gap: 8px;
        padding: 8px 12px; border-radius: 999px;
        background: rgba(255,255,255,0.04);
        border: 1px solid rgba(255,255,255,0.06);
        color: #f4f8fc; font-size: 0.9rem;
    }
    .compact-dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
    [data-testid="stPlotlyChart"] {
        border: 1px solid rgba(58,160,255,0.22);
        background-color: rgba(5, 8, 20, 0.72);
        border-radius: 16px;
        padding: 10px;
        margin-top: 10px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# --- 6. HEADER ---
st.markdown(
    """
    <div class='modern-hero'>
        <div>SOC Autoencoder - Live Cloud Demo</div>
        <h1>🛡️ SOC Autoencoder Security Operations Center</h1>
        <p>Public dashboard demo (no backend, no database, no LLM). All data is pre-generated for demonstration.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

st.caption("This public cloud demo uses pre-generated demonstration data. The full version uses FastAPI, SQL Server, and a local Gemma LLM via Ollama.")

# --- 7. DATA ---
df = build_demo_data()
latest = df.iloc[0]
severity_frame = df.copy()
severity_frame["SeverityLevel"] = pd.cut(
    severity_frame["AnomalyScore"],
    bins=[-0.0001, 0.15, 0.35, 0.7, float("inf")],
    labels=["Low", "Medium", "High", "Critical"],
)

severity_summary = (
    severity_frame.groupby("SeverityLevel", dropna=False)
    .size()
    .reset_index(name="AlertCount")
)
ordered_levels = ["Low", "Medium", "High", "Critical"]
severity_summary["SeverityLevel"] = pd.Categorical(
    severity_summary["SeverityLevel"], categories=ordered_levels, ordered=True
)
severity_summary = severity_summary.sort_values("SeverityLevel").reset_index(drop=True)

cluster_summary = (
    df.groupby("Protocol", dropna=False)
    .agg(AlertCount=("Protocol", "size"), AvgScore=("AnomalyScore", "mean"), MaxScore=("AnomalyScore", "max"))
    .reset_index()
    .sort_values(by="AvgScore", ascending=False)
)

# --- 8. METRICS ---
m1, m2, m3, m4 = st.columns(4)
m1.markdown(f"<div class='hacker-card-blue'><h5>BLOCKED</h5><h2 class='alert-green'>{len(df)}</h2></div>", unsafe_allow_html=True)
m2.markdown(f"<div class='hacker-card-blue'><h5>MAX SCORE</h5><h2 class='alert-red'>{round(df['AnomalyScore'].max(),4)}</h2></div>", unsafe_allow_html=True)
m3.markdown(f"<div class='hacker-card-blue'><h5>TARGET IP</h5><h2 style='color:#00ffcc;'>{latest['DestinationIP']}</h2></div>", unsafe_allow_html=True)
m4.markdown(f"<div class='hacker-card-blue'><h5>PROTOCOL</h5><h2 style='color:#00ffcc;'>{latest['Protocol']}</h2></div>", unsafe_allow_html=True)

# --- 9. CHARTS ROW ---
col1, col2, col3 = st.columns([1.0, 1.0, 1.0])

with col1:
    st.markdown("<div class='hacker-card-blue'>", unsafe_allow_html=True)
    st.markdown("<h4 style='color:#7de8ff;'>🔬 THREAT CLUSTER ANALYSIS</h4><hr style='border-color: #21d4fd;'>", unsafe_allow_html=True)
    cluster_chart = px.scatter(
        cluster_summary,
        x="AvgScore",
        y="Protocol",
        size="AlertCount",
        color="MaxScore",
        color_continuous_scale=["#21d4fd", "#3aa0ff", "#7b61ff", "#ff6b81"],
        text="Protocol",
        hover_data={"AlertCount": True, "AvgScore": ':.3f', "MaxScore": ':.3f'},
        height=360,
    )
    cluster_chart.update_traces(
        textposition="top center",
        textfont=dict(size=14, color="#f4f8fc"),
        marker_line_color="#ffffff",
        marker_line_width=2,
        marker=dict(sizemode="area", sizeref=1.0, opacity=0.9),
    )
    cluster_chart.update_layout(
        margin=dict(l=10, r=10, t=10, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#dbe8f5", size=13),
        coloraxis_colorbar=dict(title="Max Score"),
        xaxis_title="Average Anomaly Score",
        yaxis_title="Protocol Cluster",
        showlegend=False,
    )
    cluster_chart.update_xaxes(showgrid=True, gridwidth=1, gridcolor='rgba(148,174,202,0.15)')
    cluster_chart.update_yaxes(showgrid=False)
    st.plotly_chart(cluster_chart, use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)

with col2:
    st.markdown("<div class='hacker-card-blue'>", unsafe_allow_html=True)
    st.markdown("<h4 style='color:#ffffff;'>⚠️ SEVERITY OVERVIEW</h4><hr style='border-color: #21d4fd;'>", unsafe_allow_html=True)
    severity_chart = go.Figure(
        data=[
            go.Pie(
                labels=severity_summary["SeverityLevel"],
                values=severity_summary["AlertCount"],
                hole=0.55,
                sort=False,
                direction="clockwise",
                textinfo="label+percent",
                textposition="outside",
                automargin=True,
                marker=dict(
                    colors=[SEVERITY_COLORS[level] for level in severity_summary["SeverityLevel"]],
                    line=dict(color="rgba(0,0,0,0)", width=0),
                ),
                pull=[0.00, 0.02, 0.04, 0.06][: len(severity_summary)],
                hovertemplate="%{label}: %{value} alerts (%{percent})<extra></extra>",
            )
        ]
    )
    severity_chart.update_traces(
        textfont=dict(size=13, color="#ffffff"),
        outsidetextfont=dict(size=13, color="#ffffff"),
    )
    severity_chart.update_layout(
        height=380,
        margin=dict(l=80, r=80, t=20, b=20),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#f4f8fc", size=13),
        showlegend=False,
        annotations=[
            dict(
                text=f"<b>{int(severity_summary['AlertCount'].sum())}</b><br>Alerts",
                x=0.5, y=0.5,
                font=dict(size=16, color="#f4f8fc"),
                showarrow=False,
            ),
        ],
    )
    st.plotly_chart(severity_chart, use_container_width=True)
    severity_chip_html = "".join(
        f"<span class='compact-chip'><span class='compact-dot' style='background:{SEVERITY_COLORS[level]};'></span><strong>{level}</strong>: {int(count)}</span>"
        for level, count in zip(severity_summary["SeverityLevel"], severity_summary["AlertCount"])
    )
    st.markdown(f"<div class='compact-chip-wrap'>{severity_chip_html}</div>", unsafe_allow_html=True)
    st.markdown("</div>", unsafe_allow_html=True)

with col3:
    st.markdown("<div class='hacker-card-blue'>", unsafe_allow_html=True)
    st.markdown("<h4 style='color:#ffffff;'>📈 ALERT PORT DISTRIBUTION</h4><hr style='border-color: #21d4fd;'>", unsafe_allow_html=True)
    port_chart = px.bar(
        df.sort_values(by="AnomalyScore", ascending=False),
        x="DestinationPort",
        y="AnomalyScore",
        color="Protocol",
        color_discrete_map=PROTOCOL_COLORS,
        hover_data=["SourceIP", "DestinationIP"],
        barmode="group",
        height=360,
    )
    port_chart.update_layout(
        margin=dict(l=20, r=20, t=20, b=20),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#00ffcc"),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        xaxis_title="Destination Port",
        yaxis_title="Anomaly Score",
    )
    port_chart.update_xaxes(showgrid=False)
    port_chart.update_yaxes(showgrid=True, gridwidth=1, gridcolor='#112244')
    st.plotly_chart(port_chart, use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)

# --- 10. GEMMA REPORT ---
st.markdown("<div class='hacker-card-green'>", unsafe_allow_html=True)
st.markdown("<h4 class='alert-green'>🤖 GEMMA FORENSIC REPORT</h4><hr style='border-color: #00ff55;'>", unsafe_allow_html=True)
st.markdown(f"<p class='alert-red'>CRITICAL ALERT: {latest['SourceIP']}</p>", unsafe_allow_html=True)
st.markdown(format_gemma_report(str(latest["Gemma_Insight"])), unsafe_allow_html=True)
st.markdown("</div>", unsafe_allow_html=True)

# --- 11. ACTIVE ALERTS ---
st.markdown("<div class='hacker-card-blue'>", unsafe_allow_html=True)
st.markdown("<h4 style='color:#ffffff;'>🚨 ACTIVE NETWORK ALERTS</h4>", unsafe_allow_html=True)
st.markdown(
    render_dark_table(
        severity_frame,
        ["IncidentTime", "SourceIP", "DestinationIP", "DestinationPort", "Protocol", "AnomalyScore", "SeverityLevel"],
    ),
    unsafe_allow_html=True,
)
st.markdown("</div>", unsafe_allow_html=True)
