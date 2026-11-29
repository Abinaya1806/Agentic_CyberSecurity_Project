import os
import sys
import joblib
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

# ==================================================
# PATHS
# ==================================================

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(BASE_DIR, "src")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
MODEL_DIR = os.path.join(BASE_DIR, "models")

os.makedirs(REPORT_DIR, exist_ok=True)
sys.path.insert(0, SRC_DIR)

from threat_detector import detect_threat
from threat_hunter import investigate_threat
from zero_trust import zero_trust_decision
from live_pipeline import run_live_pipeline
from genai_explainer import explain_threat
from response_engine import prepare_response, record_response, INCIDENT_PATH

CICIDS_DATA_PATH = os.path.join(
    BASE_DIR,
    "datasets",
    "CICIDS2017",
    "processed",
    "CICIDS2017_Preprocessed.csv"
)

NSL_DATA_PATH = os.path.join(
    BASE_DIR,
    "datasets",
    "NSL-KDD",
    "KDDTrain+.txt"
)

NSL_MODEL_PATH = os.path.join(
    MODEL_DIR,
    "random_forest_nsl.pkl"
)

ACTUAL_PATH = os.path.join(
    REPORT_DIR,
    "live_zero_trust_decisions.csv"
)

# ==================================================
# NSL-KDD FEATURE COLUMNS
# ==================================================

NSL_COLUMNS = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate"
]

NSL_ALL_COLUMNS = NSL_COLUMNS + [
    "label",
    "difficulty"
]

NSL_CATEGORICAL_COLUMNS = [
    "protocol_type",
    "service",
    "flag"
]

# ==================================================
# PAGE CONFIG
# ==================================================

st.set_page_config(
    page_title="Agentic Gen AI Cybersecurity",
    page_icon="🛡️",
    layout="wide"
)

# ==================================================
# PREMIUM CYBERSECURITY SOC UI
# ==================================================

st.markdown("""
<style>

/* Main background */
.stApp {
    background:
        radial-gradient(ellipse at 10% 0%, rgba(124,58,237,.22), transparent 35%),
        radial-gradient(ellipse at 90% 15%, rgba(6,182,212,.12), transparent 32%),
        linear-gradient(135deg,#070B18 0%,#101329 50%,#0B1930 100%);
    color: #F8FAFC;
}

.block-container {
    max-width: 1550px;
    padding-top: 2rem;
    padding-bottom: 2rem;
}

/* General text */
.stApp p,
.stApp span,
.stApp label,
.stApp li {
    color: #DCE7F8;
}

/* Headings */
h1 {
    color: #F0E7FF !important;
    font-weight: 850 !important;
    letter-spacing: -1px;
    text-shadow: 0 0 22px rgba(168,85,247,.35);
}

h2 {
    color: #C4B5FD !important;
    font-weight: 750 !important;
}

h3 {
    color: #67E8F9 !important;
    font-weight: 700 !important;
}

[data-testid="stCaptionContainer"] {
    color: #94A3B8 !important;
}

/* Glass metric cards */
[data-testid="stMetric"] {
    background: linear-gradient(145deg,rgba(38,31,78,.92),rgba(17,36,68,.90)) !important;
    border: 1px solid rgba(167,139,250,.38) !important;
    border-radius: 19px !important;
    padding: 22px !important;
    box-shadow: 0 10px 30px rgba(0,0,0,.25), inset 0 1px 0 rgba(255,255,255,.07);
    transition: all .25s ease;
}

[data-testid="stMetric"]:hover {
    transform: translateY(-5px);
    border-color: #A78BFA !important;
    box-shadow: 0 12px 35px rgba(139,92,246,.20);
}

[data-testid="stMetric"] * {
    color: #FFFFFF !important;
    opacity: 1 !important;
}

[data-testid="stMetricLabel"] {
    color: #C4B5FD !important;
    font-size: 14px !important;
    font-weight: 700 !important;
}

[data-testid="stMetricValue"] {
    color: #FFFFFF !important;
    font-size: 31px !important;
    font-weight: 850 !important;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg,#171332 0%,#10162D 55%,#0A192C 100%) !important;
    border-right: 1px solid rgba(167,139,250,.28);
    min-width: 295px !important;
    max-width: 345px !important;
}

[data-testid="stSidebar"] > div:first-child {
    padding: 1.2rem 1rem;
}

[data-testid="stSidebar"] h1,
[data-testid="stSidebar"] h2,
[data-testid="stSidebar"] h3 {
    color: #DDD6FE !important;
}

[data-testid="stSidebar"] [role="radiogroup"] {
    gap: 12px;
}

[data-testid="stSidebar"] [role="radio"] {
    background: rgba(124,58,237,.12);
    border: 1px solid rgba(167,139,250,.20);
    border-radius: 12px;
    padding: 12px;
    transition: all .2s ease;
}

[data-testid="stSidebar"] [role="radio"]:hover {
    background: rgba(124,58,237,.25);
    border-color: #A78BFA;
}

/* Buttons */
.stButton > button,
.stDownloadButton > button {
    background: linear-gradient(110deg,#7C3AED,#9333EA,#6D28D9) !important;
    color: white !important;
    border: 1px solid #C4B5FD !important;
    border-radius: 12px !important;
    font-weight: 750 !important;
    padding: .65rem 1.2rem !important;
    box-shadow: 0 5px 18px rgba(124,58,237,.25);
    transition: all .25s ease;
}

.stButton > button:hover,
.stDownloadButton > button:hover {
    transform: translateY(-2px);
    box-shadow: 0 8px 25px rgba(139,92,246,.38);
    border-color: #67E8F9 !important;
}

/* Select box */
[data-baseweb="select"] > div {
    background: #201B42 !important;
    border: 1px solid #7560B5 !important;
    border-radius: 11px !important;
}

[data-baseweb="select"] * {
    color: white !important;
}

/* Input */
[data-baseweb="input"] > div,
[data-baseweb="textarea"] {
    background: #201B42 !important;
    border: 1px solid #51418F !important;
    border-radius: 11px !important;
}

/* Alert cards (compatible across Streamlit versions) */
[data-testid="stAlert"],
div[data-baseweb="notification"] {
    border-radius: 13px !important;
    padding: 14px 17px !important;
    opacity: 1 !important;
}

[data-testid="stAlert"] p,
[data-testid="stAlert"] span,
[data-testid="stAlert"] div,
[data-testid="stAlert"] li,
div[data-baseweb="notification"] * {
    color: #0F172A !important;
    font-weight: 600 !important;
    opacity: 1 !important;
    line-height: 1.6 !important;
}

/* Expanders */
[data-testid="stExpander"] {
    background: rgba(27,29,65,.78) !important;
    border: 1px solid rgba(139,92,246,.38) !important;
    border-radius: 14px !important;
    margin-bottom: 12px;
    box-shadow: 0 5px 18px rgba(0,0,0,.12);
}

[data-testid="stExpander"] summary {
    color: #DDD6FE !important;
    font-weight: 700 !important;
}

/* Tables */
[data-testid="stDataFrame"] {
    border: 1px solid #66549F !important;
    border-radius: 14px !important;
    overflow: hidden;
}

/* Progress bar */
[data-testid="stProgressBar"] > div {
    background: #252344 !important;
    border-radius: 20px;
}

[data-testid="stProgressBar"] > div > div {
    background: linear-gradient(90deg,#7C3AED,#A855F7,#22D3EE) !important;
    border-radius: 20px;
}

/* Dividers */
hr {
    border-color: rgba(139,92,246,.35) !important;
}

/* Plotly legends */
.js-plotly-plot .plotly .legend text,
.js-plotly-plot .plotly .legend .legendtext {
    fill: #F8FAFC !important;
    color: #F8FAFC !important;
}

/* Footer */
footer {
    visibility: hidden;
}

/* Download width */
.stDownloadButton > button {
    width: 100%;
}

/* Responsive */
@media (max-width: 768px) {
    .block-container {
        padding: 1rem;
    }

    h1 {
        font-size: 1.8rem !important;
    }

    [data-testid="stMetricValue"] {
        font-size: 22px !important;
    }
}

</style>
""", unsafe_allow_html=True)

# ==================================================
# CHART COLOURS
# ==================================================

CHART_COLORS = {
    "Normal": "#38BDF8",
    "Attack": "#FB7185",
    "ALLOW": "#34D399",
    "VERIFY": "#FBBF24",
    "RESTRICT": "#FB923C",
    "DENY": "#F43F5E",
    "Low": "#34D399",
    "Medium": "#FBBF24",
    "High": "#FB923C",
    "Critical": "#F43F5E"
}

# ==================================================
# CHART FUNCTIONS
# ==================================================

def style_chart(fig, height=350):

    fig.update_layout(
        template="plotly_dark",
        height=height,
        paper_bgcolor="#171332",
        plot_bgcolor="#171332",
        font=dict(color="#F8FAFC", size=13),
        title_font=dict(color="#C4B5FD", size=19),
        legend=dict(
            bgcolor="rgba(23, 19, 50, 0.85)",
            bordercolor="#51418F",
            borderwidth=1,
            font=dict(color="#F8FAFC", size=13)
        ),
        margin=dict(l=25, r=25, t=65, b=35)
    )

    fig.update_xaxes(
        gridcolor="#39315F",
        zerolinecolor="#51418F",
        tickfont=dict(color="#E2E8F0")
    )

    fig.update_yaxes(
        gridcolor="#39315F",
        zerolinecolor="#51418F",
        tickfont=dict(color="#E2E8F0")
    )

    return fig


def show_pie_chart(data, names, values, title):

    fig = px.pie(
        data,
        names=names,
        values=values,
        title=title,
        color=names,
        color_discrete_map=CHART_COLORS,
        hole=0.45
    )

    fig.update_traces(
        textposition="inside",
        textinfo="percent+label",
        textfont=dict(color="#0F172A", size=12)
    )

    st.plotly_chart(
        style_chart(fig),
        width="stretch"
    )


def show_bar_chart(data, x, y, title):

    fig = px.bar(
        data,
        x=x,
        y=y,
        title=title,
        color=x,
        color_discrete_map=CHART_COLORS
    )

    fig.update_traces(
        marker_line_width=0
    )

    st.plotly_chart(
        style_chart(fig),
        width="stretch"
    )


# ==================================================
# DATA LOADING
# ==================================================

@st.cache_data
def load_cicids_data():

    return pd.read_csv(CICIDS_DATA_PATH)


@st.cache_data
def load_nsl_data():

    if not os.path.exists(NSL_DATA_PATH):
        raise FileNotFoundError(
            f"NSL-KDD file not found: {NSL_DATA_PATH}"
        )

    data = pd.read_csv(
        NSL_DATA_PATH,
        header=None,
        names=NSL_ALL_COLUMNS
    )

    # Remove whitespace and optional trailing dot
    data["label"] = (
        data["label"]
        .astype(str)
        .str.strip()
        .str.rstrip(".")
    )

    # Binary classification:
    # Normal = 0
    # All attack types = 1
    data["label"] = (
        data["label"].str.lower() != "normal"
    ).astype(int)

    return data


@st.cache_resource
def load_nsl_model():

    if not os.path.exists(NSL_MODEL_PATH):
        raise FileNotFoundError(
            f"NSL-KDD model not found: {NSL_MODEL_PATH}"
        )

    return joblib.load(NSL_MODEL_PATH)


@st.cache_data
def load_actual_data():

    return pd.read_csv(ACTUAL_PATH)


# ==================================================
# NSL-KDD THREAT PREDICTION
# ==================================================

def prepare_nsl_input(model, sample):

    raw_df = pd.DataFrame([sample], columns=NSL_COLUMNS)

    # If model is a Pipeline (contains preprocessing step), pass raw columns directly
    if hasattr(model, "named_steps"):
        return raw_df

    # If model expects one-hot encoded columns (feature_names_in_), align automatically
    if hasattr(model, "feature_names_in_"):
        expected_cols = list(model.feature_names_in_)
        if set(expected_cols) == set(NSL_COLUMNS):
            return raw_df[expected_cols]
        encoded_df = pd.get_dummies(raw_df, columns=NSL_CATEGORICAL_COLUMNS)
        return encoded_df.reindex(columns=expected_cols, fill_value=0)

    return raw_df


def predict_nsl_threat(model, sample):

    input_df = prepare_nsl_input(model, sample)

    prediction = int(model.predict(input_df)[0])

    # Get attack probability
    if hasattr(model, "predict_proba"):

        probabilities = model.predict_proba(input_df)[0]

        classes = list(model.classes_)

        if 1 in classes:
            attack_index = classes.index(1)
            risk_score = float(
                probabilities[attack_index] * 100
            )
        else:
            risk_score = 100.0 if prediction == 1 else 0.0

    else:

        risk_score = 100.0 if prediction == 1 else 0.0

    if risk_score < 25:
        risk_level = "Low"
    elif risk_score < 50:
        risk_level = "Medium"
    elif risk_score < 75:
        risk_level = "High"
    else:
        risk_level = "Critical"

    threat = {
        "threat": "Attack" if prediction == 1 else "Normal",
        "risk_score": risk_score,
        "risk_level": risk_level
    }

    return threat


# ==================================================
# COMMON THREAT ANALYSIS DISPLAY
# ==================================================

def display_threat_analysis(
    threat,
    investigation,
    security,
    traffic_type,
    sample
):

    st.divider()

    st.subheader("🛡️ Threat Detection Results")

    c1, c2, c3 = st.columns(3)

    c1.metric(
        "Prediction",
        threat["threat"]
    )

    c2.metric(
        "Risk Score",
        f"{threat['risk_score']:.2f}%"
    )

    c3.metric(
        "Risk Level",
        threat["risk_level"]
    )

    st.progress(
        min(max(threat["risk_score"] / 100, 0), 1)
    )

    # Risk gauge
    gauge = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=threat["risk_score"],
            title={
                "text": "Threat Risk Score (%)",
                "font": {"color": "#C4B5FD"}
            },
            gauge={
                "axis": {
                    "range": [0, 100],
                    "tickcolor": "#E2E8F0"
                },
                "bar": {"color": "#A78BFA"},
                "bgcolor": "#171332",
                "steps": [
                    {"range": [0, 25], "color": "#14532D"},
                    {"range": [25, 50], "color": "#713F12"},
                    {"range": [50, 75], "color": "#9A3412"},
                    {"range": [75, 100], "color": "#7F1D1D"}
                ]
            }
        )
    )

    st.plotly_chart(
        style_chart(gauge, height=300),
        width="stretch"
    )

    st.divider()

    # Threat hunting
    st.subheader("🔎 Threat Hunting Investigation")

    for finding in investigation["findings"]:
        st.write("•", finding)

    # Explainable threat intelligence (offline fallback by default)
    explanation = explain_threat(threat, investigation, sample)
    st.subheader("🧠 Threat Explanation")
    st.caption(f"Explanation engine: {explanation['provider']}")
    st.write(explanation["summary"])
    st.caption(explanation["technical_explanation"])
    st.caption(explanation["limitations"])

    # Recommendations
    st.subheader("💡 Security Recommendations")
    for recommendation in investigation["recommendations"]:
        st.info(recommendation)

    st.divider()

    # Zero Trust
    st.subheader("🔐 Adaptive Zero Trust Decision")

    decision = security["decision"]

    if decision == "ALLOW":
        st.success("ALLOW - Access permitted")

    elif decision == "VERIFY":
        st.warning("VERIFY - Additional verification required")

    elif decision == "RESTRICT":
        st.warning("RESTRICT - Access restricted")

    else:
        st.error("DENY - Access denied")

    st.write("**Reason:**", security["reason"])
    st.caption(f"Policy mode: {security.get('policy_mode', 'risk-threshold')} | Adjusted risk: {security.get('adjusted_risk_score', threat['risk_score']):.2f}%")

    response = prepare_response({
        "Threat": threat["threat"],
        "Risk_Score": threat["risk_score"],
        "Zero_Trust_Decision": security["decision"],
        "Source_IP": sample.get("src_ip", sample.get("Source_IP")),
        "Destination_IP": sample.get("dst_ip", sample.get("Destination_IP"))
    }, explanation)
    if (
        threat["threat"].lower() == "attack"
        or security["decision"] in {"RESTRICT", "DENY"}
    ):
        incident_path = record_response(response)
        st.success(f"Security incident saved: {incident_path}")
    st.subheader("⚙️ Automated Response (Safe Mode)")
    st.write("**Proposed action:**", response["response_action"])
    st.write("**Status:**", response["response_status"])
    st.info(response["recommended_next_step"])
    st.caption("This module records incidents and recommendations only. It does not block traffic or change firewall rules.")

    # Report
    result = pd.DataFrame([{
        "Dataset": traffic_type,
        "Prediction": threat["threat"],
        "Risk_Score": threat["risk_score"],
        "Risk_Level": threat["risk_level"],
        "Findings": " | ".join(investigation["findings"]),
        "Recommendations": " | ".join(
            investigation["recommendations"]
        ),
        "Zero_Trust_Decision": security["decision"],
        "Decision_Reason": security["reason"],
        "GenAI_Provider": explanation["provider"],
        "GenAI_Explanation": explanation["summary"],
        "Response_Action": response["response_action"],
        "Response_Status": response["response_status"],
        "Response_Recommendation": response["recommended_next_step"]
    }])

    st.download_button(
        "📥 Download Threat Analysis Report",
        result.to_csv(index=False).encode("utf-8"),
        file_name="threat_analysis_report.csv",
        mime="text/csv"
    )


# ==================================================
# HEADER
# ==================================================

st.title("🛡️ Agentic Gen AI Cybersecurity System")

st.caption(
    "Autonomous Threat Hunting and Adaptive Zero Trust "
    "Security Orchestration"
)

st.divider()


# ==================================================
# SIDEBAR
# ==================================================

st.sidebar.title("🛡️ Security Control Panel")

mode = st.sidebar.radio(
    "Select Monitoring Mode",
    [
        "Actual Live Monitoring",
        "CICIDS2017 Simulation",
        "NSL-KDD Simulation"
    ]
)

st.sidebar.divider()


with st.sidebar.container(border=True):
    st.markdown("### 🛡️ INTELLIGENCE CENTER")

    st.markdown("🌐 **LIVE NETWORK INTELLIGENCE**")
    st.caption("Capture and analyze real-time network traffic.")

    st.divider()

    st.markdown("🧪 **CICIDS2017 DATA INTELLIGENCE**")
    st.caption("Detect attacks using CICIDS2017 benchmark records.")

    st.divider()

    st.markdown("🔍 **NSL-KDD THREAT INTELLIGENCE**")
    st.caption("Identify intrusion patterns using NSL-KDD records.")

st.sidebar.caption(
    "Threat Detection | Threat Hunting | Zero Trust"
)

# ==================================================
# MODE 1: ACTUAL LIVE MONITORING
# ==================================================

if mode == "Actual Live Monitoring":

    st.header("🌐 Actual Network Monitoring")

    st.caption(
        "Capture and analyze traffic from your real network interface."
    )

    if st.button(
        "🚀 Capture Fresh Traffic (30 seconds)",
        type="primary"
    ):

        try:

            with st.spinner(
                "Capturing network traffic and analyzing flows..."
            ):

                fresh_actual = run_live_pipeline(duration=30)

            load_actual_data.clear()

            st.success(
                f"Capture completed! {len(fresh_actual)} flows analyzed."
            )

            st.rerun()

        except Exception as error:

            st.error(f"Live capture failed: {error}")

            st.info(
                "Check CICFlowMeter installation, Wi-Fi interface "
                "and administrator permissions."
            )

    try:

        actual = load_actual_data()

        if actual.empty:
            st.warning("No actual network records available.")
            st.stop()

    except FileNotFoundError:
        st.warning(
            "No actual live monitoring reports available yet. "
            "Please use Dataset Analysis or Attack Simulation."
        )
        st.info(
            "Actual Live Monitoring requires network capture on your local "
            "computer. Dataset Analysis and Attack Simulation are available "
            "in this cloud app."
        )
        st.stop()

    except Exception as error:
        st.error(f"Unable to load actual reports: {error}")
        st.stop()

    st.success(
        f"Loaded {len(actual)} captured network flows."
    )

    st.warning(
        "This dashboard displays the latest saved capture. "
        "It is not a continuously refreshing packet stream."
    )

    # Metrics
    total = len(actual)

    normal = int(
        (actual["Threat"] == "Normal").sum()
    )

    attacks = int(
        (actual["Threat"] == "Attack").sum()
    )

    avg_risk = float(actual["Risk_Score"].mean())

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Flows", f"{total:,}")
    c2.metric("Normal Flows", f"{normal:,}")
    c3.metric("Attack Flows", f"{attacks:,}")
    c4.metric("Average Risk", f"{avg_risk:.2f}%")

    st.divider()

    # Traffic distribution
    st.subheader("📊 Actual Traffic Distribution")

    traffic_data = pd.DataFrame({
        "Traffic Type": ["Normal", "Attack"],
        "Flows": [normal, attacks]
    })

    show_pie_chart(
        traffic_data,
        "Traffic Type",
        "Flows",
        "Normal vs Attack Traffic"
    )

    st.divider()

    # Zero Trust
    st.subheader("🔐 Zero Trust Security Decisions")

    decision_counts = (
        actual["Zero_Trust_Decision"]
        .value_counts()
        .reindex(
            ["ALLOW", "VERIFY", "RESTRICT", "DENY"],
            fill_value=0
        )
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("ALLOW", int(decision_counts["ALLOW"]))
    c2.metric("VERIFY", int(decision_counts["VERIFY"]))
    c3.metric("RESTRICT", int(decision_counts["RESTRICT"]))
    c4.metric("DENY", int(decision_counts["DENY"]))

    decision_data = decision_counts.rename_axis(
        "Decision"
    ).reset_index(name="Flows")

    col1, col2 = st.columns(2)

    with col1:
        show_pie_chart(
            decision_data,
            "Decision",
            "Flows",
            "Zero Trust Decision Distribution"
        )

    with col2:
        show_bar_chart(
            decision_data,
            "Decision",
            "Flows",
            "Zero Trust Decision Analysis"
        )

    st.divider()

    # Risk levels
    st.subheader("⚠️ Actual Network Risk Analysis")

    risk_counts = (
        actual["Risk_Level"]
        .value_counts()
        .reindex(
            ["Low", "Medium", "High", "Critical"],
            fill_value=0
        )
    )

    risk_data = risk_counts.rename_axis(
        "Risk Level"
    ).reset_index(name="Flows")

    show_bar_chart(
        risk_data,
        "Risk Level",
        "Flows",
        "Network Risk Level Distribution"
    )

    # Risk score line
    if "Risk_Score" in actual.columns:

        risk_plot = actual.reset_index(drop=True).copy()
        risk_plot["Flow Number"] = range(1, len(risk_plot) + 1)

        fig = px.line(
            risk_plot,
            x="Flow Number",
            y="Risk_Score",
            title="Risk Score Across Captured Flows"
        )

        fig.update_traces(
            line=dict(color="#A78BFA", width=2)
        )

        fig.update_yaxes(
            range=[0, 100],
            title="Risk Score (%)"
        )

        st.plotly_chart(
            style_chart(fig),
            width="stretch"
        )

    st.divider()

    st.subheader("📡 Captured Network Flow Details")

    st.dataframe(
        actual,
        width="stretch",
        hide_index=True
    )

    st.divider()

    st.subheader("🔎 Threat Hunting Findings")

    for _, row in actual.head(10).iterrows():

        with st.expander(
            f"Flow {row['Flow_ID']} | "
            f"{row['Threat']} | "
            f"Risk {row['Risk_Score']}%"
        ):

            st.write("**Source IP:**", row["Source_IP"])
            st.write("**Destination IP:**", row["Destination_IP"])
            st.write("**Protocol:**", row["Protocol"])
            st.write("**Findings:**", row["Findings"])

            st.info(row["Recommendations"])

            st.write(
                "**Zero Trust Decision:**",
                row["Zero_Trust_Decision"]
            )

            st.write(
                "**Decision Reason:**",
                row["Decision_Reason"]
            )

    if "GenAI_Explanation" in actual.columns:
        st.divider()
        st.subheader("🧠 Threat Explanations and Response Status")
        for _, row in actual.head(10).iterrows():
            with st.expander(f"Flow {row['Flow_ID']} | {row['Risk_Level']} | {row['Zero_Trust_Decision']}"):
                st.caption(f"Explanation engine: {row.get('GenAI_Provider', 'offline-fallback')}")
                st.write(row.get("GenAI_Explanation", "No explanation available."))
                st.write("**Proposed response:**", row.get("Response_Action", "MONITOR"))
                st.write("**Response status:**", row.get("Response_Status", "Not available"))
                st.info(row.get("Response_Recommendation", "Continue monitoring."))
        st.caption("Safe mode only: the system logs incidents and suggests actions; it does not modify firewall rules.")

    st.download_button(
        "📥 Download Actual Monitoring Report",
        actual.to_csv(index=False).encode("utf-8"),
        file_name="actual_monitoring_report.csv",
        mime="text/csv"
    )


# ==================================================
# MODE 2: CICIDS2017 SIMULATION
# ==================================================

elif mode == "CICIDS2017 Simulation":

    st.header("🧪 CICIDS2017 Network Simulation")

    st.caption(
        "CICIDS2017 dataset-based threat detection and analysis."
    )

    try:
        df = load_cicids_data()

    except Exception as error:
        st.error(f"CICIDS2017 loading failed: {error}")
        st.stop()

    total = len(df)

    normal = int((df["label"] == 0).sum())
    attacks = int((df["label"] == 1).sum())

    c1, c2, c3 = st.columns(3)

    c1.metric("Dataset Records", f"{total:,}")
    c2.metric("Normal Records", f"{normal:,}")
    c3.metric("Attack Records", f"{attacks:,}")

    st.divider()

    st.subheader("📊 CICIDS2017 Traffic Distribution")

    dataset_chart = pd.DataFrame({
        "Traffic Type": ["Normal", "Attack"],
        "Records": [normal, attacks]
    })

    col1, col2 = st.columns(2)

    with col1:
        show_pie_chart(
            dataset_chart,
            "Traffic Type",
            "Records",
            "CICIDS2017 Traffic Distribution"
        )

    with col2:
        show_bar_chart(
            dataset_chart,
            "Traffic Type",
            "Records",
            "Normal vs Attack Records"
        )

    st.divider()

    st.subheader("🤖 CICIDS2017 AI Threat Detection")

    traffic_type = st.selectbox(
        "Choose traffic to simulate",
        ["Normal Traffic", "Attack Traffic"],
        key="cicids_traffic"
    )

    if st.button(
        "🔍 Analyze CICIDS2017 Traffic",
        type="primary"
    ):

        label = 0 if traffic_type == "Normal Traffic" else 1

        matching = df[df["label"] == label]

        if matching.empty:
            st.error("No matching dataset records found.")
            st.stop()

        sample = (
            matching.sample(n=1)
            .drop(columns=["label"])
            .iloc[0]
            .to_dict()
        )

        threat = detect_threat(sample)

        investigation = investigate_threat(
            threat,
            sample
        )

        security = zero_trust_decision(
            threat["risk_score"],
            threat=threat["threat"]
        )

        display_threat_analysis(
            threat,
            investigation,
            security,
            "CICIDS2017 - " + traffic_type,
            sample
        )


# ==================================================
# MODE 3: NSL-KDD SIMULATION
# ==================================================

else:

    st.header("🧪 NSL-KDD Network Simulation")

    st.caption(
        "NSL-KDD benchmark dataset-based intrusion detection "
        "using the separate NSL-KDD Random Forest model."
    )

    # Load NSL-KDD dataset
    try:

        nsl_df = load_nsl_data()

        nsl_model = load_nsl_model()

    except Exception as error:

        st.error(f"NSL-KDD loading failed: {error}")

        st.info(
            "Check KDDTrain+.TXT and models/random_forest_nsl.pkl."
        )

        st.stop()

    # Dataset statistics
    total = len(nsl_df)

    normal = int(
        (nsl_df["label"] == 0).sum()
    )

    attacks = int(
        (nsl_df["label"] == 1).sum()
    )

    c1, c2, c3 = st.columns(3)

    c1.metric("NSL-KDD Records", f"{total:,}")
    c2.metric("Normal Records", f"{normal:,}")
    c3.metric("Attack Records", f"{attacks:,}")

    st.divider()

    # Dataset charts
    st.subheader("📊 NSL-KDD Traffic Distribution")

    nsl_chart = pd.DataFrame({
        "Traffic Type": ["Normal", "Attack"],
        "Records": [normal, attacks]
    })

    col1, col2 = st.columns(2)

    with col1:

        show_pie_chart(
            nsl_chart,
            "Traffic Type",
            "Records",
            "NSL-KDD Normal vs Attack"
        )

    with col2:

        show_bar_chart(
            nsl_chart,
            "Traffic Type",
            "Records",
            "NSL-KDD Record Distribution"
        )

    st.divider()

    # Model information
    st.subheader("🤖 NSL-KDD Random Forest Detection")

    st.info(
        "This mode uses the separately trained "
        "random_forest_nsl.pkl model."
    )

    traffic_type = st.selectbox(
        "Choose NSL-KDD traffic to simulate",
        ["Normal Traffic", "Attack Traffic"],
        key="nsl_traffic"
    )

    if st.button(
        "🔍 Analyze NSL-KDD Traffic",
        type="primary"
    ):

        label = (
            0 if traffic_type == "Normal Traffic"
            else 1
        )

        matching = nsl_df[
            nsl_df["label"] == label
        ]

        if matching.empty:

            st.error("No matching NSL-KDD records found.")
            st.stop()

        # Select one raw NSL-KDD record
        selected_row = matching.sample(n=1).iloc[0]

        sample = selected_row[NSL_COLUMNS].to_dict()

        # NSL-KDD model prediction
        try:

            threat = predict_nsl_threat(
                nsl_model,
                sample
            )

        except Exception as error:

            st.error(
                f"NSL-KDD model prediction failed: {error}"
            )

            st.stop()

        # Threat hunting
        investigation = investigate_threat(
            threat,
            sample
        )

        # Zero Trust
        security = zero_trust_decision(
            threat["risk_score"],
            threat=threat["threat"]
        )

        # Display results
        display_threat_analysis(
            threat,
            investigation,
            security,
            "NSL-KDD - " + traffic_type,
            sample
        )

        st.divider()

        st.subheader("📋 Selected NSL-KDD Record")

        st.dataframe(
            pd.DataFrame([sample]),
            width="stretch",
            hide_index=True
        )


# ==================================================
# FOOTER
# ==================================================

st.divider()

st.caption(
    "Agentic Gen AI Cybersecurity Project"
)