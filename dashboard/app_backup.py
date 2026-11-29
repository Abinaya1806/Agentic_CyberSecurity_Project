
import os
import sys
import pandas as pd
import streamlit as st

# Connect backend modules
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(BASE_DIR, "src")

sys.path.insert(0, SRC_DIR)

from threat_detector import detect_threat
from threat_hunter import investigate_threat
from zero_trust import zero_trust_decision

DATA_PATH = os.path.join(
    BASE_DIR,
    "datasets",
    "CICIDS2017",
    "processed",
    "CICIDS2017_Preprocessed.csv"
)

st.set_page_config(
    page_title="AI Cybersecurity Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Dashboard styling
st.markdown("""
<style>
.stApp {
    background-color: #101827;
    color: white;
}
[data-testid="stMetric"] {
    background-color: #1e293b;
    padding: 18px;
    border-radius: 12px;
}
h1, h2, h3 {
    color: #38bdf8;
}
</style>
""", unsafe_allow_html=True)


@st.cache_data
def load_data():
    return pd.read_csv(DATA_PATH)


# Header
st.title("🛡️ Agentic AI Cybersecurity System")
st.caption("Autonomous Threat Hunting and Adaptive Zero Trust Security")

st.divider()

# Load dataset
try:
    df = load_data()
except Exception as e:
    st.error(f"Dataset loading failed: {e}")
    st.stop()

# Dashboard metrics
total_records = len(df)
normal_count = int((df["label"] == 0).sum())
attack_count = int((df["label"] == 1).sum())

col1, col2, col3 = st.columns(3)

col1.metric("Total Network Records", f"{total_records:,}")
col2.metric("Normal Traffic", f"{normal_count:,}")
col3.metric("Attack Traffic", f"{attack_count:,}")

st.divider()

# Traffic chart
st.subheader("📊 Network Traffic Analysis")

chart_data = pd.DataFrame({
    "Traffic Type": ["Normal", "Attack"],
    "Records": [normal_count, attack_count]
})

st.bar_chart(
    chart_data,
    x="Traffic Type",
    y="Records"
)

st.divider()

# Threat detection
st.subheader("🔍 AI Threat Detection")

traffic_type = st.selectbox(
    "Select network traffic to investigate",
    ["Normal Traffic", "Attack Traffic"]
)

if st.button("Analyze Network Traffic", type="primary"):

    label = 0 if traffic_type == "Normal Traffic" else 1

    matching_rows = df[df["label"] == label]

    if matching_rows.empty:
        st.error("No matching traffic records found.")
        st.stop()

    sample = matching_rows.sample(
        n=1,
        random_state=42
    ).drop(columns=["label"]).iloc[0].to_dict()

    # AI prediction
    threat_result = detect_threat(sample)

    # Threat investigation
    investigation = investigate_threat(
        threat_result,
        sample
    )

    # Zero Trust decision
    security_result = zero_trust_decision(
        threat_result["risk_score"]
    )

    st.divider()

    st.subheader("🚨 Threat Detection Results")

    col1, col2, col3 = st.columns(3)

    col1.metric("Prediction", threat_result["threat"])
    col2.metric("Risk Score", f"{threat_result['risk_score']}%")
    col3.metric("Risk Level", threat_result["risk_level"])

    st.progress(
        min(threat_result["risk_score"] / 100, 1.0)
    )

    # Threat hunting findings
    st.subheader("🕵️ Threat Hunting Investigation")

    for finding in investigation["findings"]:
        st.write("•", finding)

    st.subheader("💡 AI Recommendations")

    for recommendation in investigation["recommendations"]:
        st.info(recommendation)

    # Zero Trust
    st.subheader("🔐 Zero Trust Security Decision")

    decision = security_result["decision"]

    if decision == "ALLOW":
        st.success(f"ACCESS: {decision}")
    elif decision == "VERIFY":
        st.warning(f"ACCESS: {decision}")
    else:
        st.error(f"ACCESS: {decision}")

    st.write(security_result["reason"])

    st.caption(
        "Security actions are simulated. No actual network traffic is blocked."
    )

st.divider()

st.caption(
    "MSc Artificial Intelligence and Data Analytics | "
    "CICIDS2017 Machine Learning Based Security Analysis"
)
