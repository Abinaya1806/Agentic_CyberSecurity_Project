
import os
import sys
import pandas as pd
import streamlit as st

# ---------------- PATHS ----------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(BASE_DIR, "src")
REPORT_DIR = os.path.join(BASE_DIR, "reports")

sys.path.insert(0, SRC_DIR)

from threat_detector import detect_threat
from threat_hunter import investigate_threat
from zero_trust import zero_trust_decision

DATA_PATH = os.path.join(
    BASE_DIR, "datasets", "CICIDS2017",
    "processed", "CICIDS2017_Preprocessed.csv"
)

ACTUAL_PATH = os.path.join(
    REPORT_DIR, "live_zero_trust_decisions.csv"
)

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="Agentic AI Cybersecurity",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.stApp {
    background-color: #101827;
    color: white;
}
[data-testid="stMetric"] {
    background-color: #1e293b;
    padding: 15px;
    border-radius: 12px;
}
h1, h2, h3 {
    color: #38bdf8;
}
</style>
""", unsafe_allow_html=True)

# ---------------- DATA LOADING ----------------

@st.cache_data
def load_simulated_data():
    return pd.read_csv(DATA_PATH)

@st.cache_data
def load_actual_data():
    return pd.read_csv(ACTUAL_PATH)

st.title("🛡️ Agentic Gen AI Cybersecurity System")

st.caption(
    "Autonomous Threat Hunting and Adaptive Zero Trust Security Orchestration"
)

st.divider()

# ---------------- MONITORING MODE ----------------

mode = st.sidebar.radio(
    "Select Monitoring Mode",
    ["Actual Live Monitoring", "Simulated Monitoring"]
)

st.sidebar.divider()
st.sidebar.info(
    "Actual mode displays the latest saved real network capture. "
    "Simulated mode uses CICIDS2017 dataset records."
)

# ==================================================
# ACTUAL LIVE MONITORING
# ==================================================

if mode == "Actual Live Monitoring":

    st.header("🌐 Actual Network Monitoring")
    st.caption("Latest saved actual network capture and analysis")

    try:
        actual = load_actual_data()

        if actual.empty:
            st.warning("No actual network records available.")
            st.stop()

    except Exception as error:
        st.error(f"Unable to load actual reports: {error}")
        st.stop()

    st.success(
        f"Loaded {len(actual)} previously captured network flows."
    )

    st.warning(
        "These are saved capture results, not a continuously refreshing "
        "live packet stream."
    )

    # Metrics
    total = len(actual)
    normal = int((actual["Threat"] == "Normal").sum())
    attacks = int((actual["Threat"] == "Attack").sum())
    avg_risk = float(actual["Risk_Score"].mean())

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Flows", f"{total:,}")
    c2.metric("Normal Flows", f"{normal:,}")
    c3.metric("Attack Flows", f"{attacks:,}")
    c4.metric("Average Risk", f"{avg_risk:.2f}%")

    st.divider()

    st.subheader("Zero Trust Security Decisions")

    decision_counts = (
        actual["Zero_Trust_Decision"]
        .value_counts()
        .reindex(["ALLOW", "VERIFY", "RESTRICT", "DENY"], fill_value=0)
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("ALLOW", int(decision_counts["ALLOW"]))
    c2.metric("VERIFY", int(decision_counts["VERIFY"]))
    c3.metric("RESTRICT", int(decision_counts["RESTRICT"]))
    c4.metric("DENY", int(decision_counts["DENY"]))

    st.bar_chart(decision_counts)

    st.divider()

    st.subheader("Actual Network Threat Analysis")

    risk_chart = actual.groupby("Risk_Level").size()
    st.bar_chart(risk_chart)

    st.subheader("Captured Network Flow Details")

    st.dataframe(
        actual,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    st.subheader("Threat Hunting Findings")

    for _, row in actual.head(10).iterrows():
        with st.expander(
            f"Flow {row['Flow_ID']} | {row['Threat']} | "
            f"Risk {row['Risk_Score']}%"
        ):
            st.write("Source IP:", row["Source_IP"])
            st.write("Destination IP:", row["Destination_IP"])
            st.write("Protocol:", row["Protocol"])
            st.write("Findings:", row["Findings"])
            st.info(row["Recommendations"])
            st.write(
                "Zero Trust:",
                row["Zero_Trust_Decision"]
            )
            st.write("Reason:", row["Decision_Reason"])

    st.download_button(
        "Download Actual Monitoring Report",
        actual.to_csv(index=False).encode("utf-8"),
        file_name="actual_monitoring_report.csv",
        mime="text/csv"
    )

# ==================================================
# SIMULATED MONITORING
# ==================================================

else:

    st.header("🧪 Simulated Network Monitoring")
    st.caption("CICIDS2017 dataset-based threat simulation")

    try:
        df = load_simulated_data()

    except Exception as error:
        st.error(f"Dataset loading failed: {error}")
        st.stop()

    total = len(df)
    normal = int((df["label"] == 0).sum())
    attacks = int((df["label"] == 1).sum())

    c1, c2, c3 = st.columns(3)

    c1.metric("Dataset Records", f"{total:,}")
    c2.metric("Normal Records", f"{normal:,}")
    c3.metric("Attack Records", f"{attacks:,}")

    st.divider()

    st.subheader("Dataset Traffic Distribution")

    chart = pd.DataFrame({
        "Traffic Type": ["Normal", "Attack"],
        "Records": [normal, attacks]
    })

    st.bar_chart(
        chart,
        x="Traffic Type",
        y="Records"
    )

    st.divider()

    st.subheader("AI Threat Detection")

    traffic_type = st.selectbox(
        "Choose traffic to simulate",
        ["Normal Traffic", "Attack Traffic"]
    )

    if st.button("Analyze Simulated Traffic", type="primary"):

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

        # Threat detection
        threat = detect_threat(sample)

        # Threat hunting
        investigation = investigate_threat(
            threat,
            sample
        )

        # Zero Trust
        security = zero_trust_decision(
            threat["risk_score"]
        )

        st.divider()

        st.subheader("Threat Detection Results")

        c1, c2, c3 = st.columns(3)

        c1.metric("Prediction", threat["threat"])
        c2.metric("Risk Score", f"{threat['risk_score']:.2f}%")
        c3.metric("Risk Level", threat["risk_level"])

        st.progress(
            min(max(threat["risk_score"] / 100, 0), 1)
        )

        st.divider()

        st.subheader("Threat Hunting Investigation")

        for finding in investigation["findings"]:
            st.write("•", finding)

        st.subheader("AI Recommendations")

        for recommendation in investigation["recommendations"]:
            st.info(recommendation)

        st.divider()

        st.subheader("Adaptive Zero Trust Decision")

        decision = security["decision"]

        if decision == "ALLOW":
            st.success("ALLOW - Access permitted")

        elif decision == "VERIFY":
            st.warning("VERIFY - Additional verification required")

        elif decision == "RESTRICT":
            st.warning("RESTRICT - Access restricted")

        else:
            st.error("DENY - Access denied")

        st.write("Reason:", security["reason"])

        result = pd.DataFrame([{
            "Traffic_Type": traffic_type,
            "Prediction": threat["threat"],
            "Risk_Score": threat["risk_score"],
            "Risk_Level": threat["risk_level"],
            "Findings": " | ".join(investigation["findings"]),
            "Recommendations": " | ".join(investigation["recommendations"]),
            "Zero_Trust_Decision": security["decision"],
            "Decision_Reason": security["reason"]
        }])

        st.download_button(
            "Download Simulation Report",
            result.to_csv(index=False).encode("utf-8"),
            file_name="simulated_threat_report.csv",
            mime="text/csv"
        )

st.divider()

st.caption(
    "M.Sc. Artificial Intelligence and Data Analytics | "
    "Agentic Gen AI Cybersecurity Project"
)
