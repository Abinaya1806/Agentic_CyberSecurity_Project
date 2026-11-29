
import os
import sys
import time
from collections import Counter

import pandas as pd

# ==================================================
# PATHS
# ==================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

REPORT_DIR = os.path.join(BASE_DIR, "reports")

MODEL_PATH = os.path.join(
    BASE_DIR,
    "models",
    "random_forest_cicids.pkl"
)

RAW_PATH = os.path.join(REPORT_DIR, "live_flows.csv")
MAPPED_PATH = os.path.join(REPORT_DIR, "live_features_mapped.csv")
PREDICTION_PATH = os.path.join(REPORT_DIR, "live_threat_predictions.csv")
HUNTING_PATH = os.path.join(REPORT_DIR, "live_threat_hunting.csv")
FINAL_PATH = os.path.join(REPORT_DIR, "live_zero_trust_decisions.csv")

# ==================================================
# NETWORK INTERFACE
# ==================================================

WIFI_INTERFACE = (
    r"\Device\NPF_{2C32D2BC-96E7-4C11-A540-656AC15231EA}"
)

# ==================================================
# IMPORT PATH
# ==================================================

SRC_DIR = os.path.dirname(os.path.abspath(__file__))

if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

# ==================================================
# OPTIONAL CICFLOWMETER IMPORT
# ==================================================

try:
    from cicflowmeter.sniffer import create_sniffer
    CICFLOWMETER_AVAILABLE = True

except ImportError:
    create_sniffer = None
    CICFLOWMETER_AVAILABLE = False

# ==================================================
# PROJECT MODULES
# ==================================================

from live_feature_mapper import map_live_features
from threat_detector import detect_threat
from threat_hunter import investigate_threat
from zero_trust import zero_trust_decision
from genai_explainer import explain_threat
from response_engine import prepare_response, record_response


# ==================================================
# LIVE PIPELINE
# ==================================================

def run_live_pipeline(duration=30):

    # Cloud safety check
    if not CICFLOWMETER_AVAILABLE:
        raise RuntimeError(
            "Actual Live Monitoring is unavailable on Streamlit Cloud. "
            "CICFlowMeter requires local network capture support. "
            "Please use Dataset Analysis or Attack Simulation."
        )

    os.makedirs(REPORT_DIR, exist_ok=True)

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            f"CICIDS2017 model not found: {MODEL_PATH}"
        )

    # Remove previous output files
    for path in [
        RAW_PATH,
        MAPPED_PATH,
        PREDICTION_PATH,
        HUNTING_PATH,
        FINAL_PATH
    ]:
        if os.path.exists(path):
            os.remove(path)

    print("\nSTARTING ACTUAL NETWORK CAPTURE")
    print("Duration:", duration, "seconds")

    # ==================================================
    # STAGE 0: NETWORK CAPTURE
    # ==================================================

    sniffer, session = create_sniffer(
        input_file=None,
        input_interface=WIFI_INTERFACE,
        output_mode="csv",
        output=RAW_PATH,
        fields=None,
        verbose=False
    )

    started = False

    try:
        sniffer.start()
        started = True

        print("Network capture running...")
        print("Browse websites during this period.")

        time.sleep(duration)

    finally:

        if started:
            print("\nStopping network capture...")

            try:
                sniffer.stop()

            except Exception as error:
                print("Sniffer stop message:", error)

            sniffer.join()

        # Stop CICFlowMeter garbage collector
        if hasattr(session, "_gc_stop"):
            session._gc_stop.set()

        if hasattr(session, "_gc_thread"):
            session._gc_thread.join(timeout=5)

        # Flush remaining network flows
        session.flush_flows()

        print("Capture cleanup completed.")

    # ==================================================
    # VALIDATE CAPTURED DATA
    # ==================================================

    if not os.path.exists(RAW_PATH):
        raise RuntimeError(
            "Live capture CSV was not created."
        )

    if os.path.getsize(RAW_PATH) == 0:
        raise RuntimeError(
            "Live capture CSV is empty. Check Npcap permissions "
            "and network traffic."
        )

    raw_df = pd.read_csv(RAW_PATH)

    if raw_df.empty:
        raise RuntimeError(
            "No network flows captured."
        )

    print("\nLIVE CAPTURE SUCCESSFUL")
    print("Total captured flows:", len(raw_df))

    # ==================================================
    # STAGE 1: FEATURE MAPPING
    # ==================================================

    print("\nSTAGE 1: FEATURE MAPPING")

    map_live_features(
        RAW_PATH,
        MODEL_PATH,
        MAPPED_PATH
    )

    mapped_df = pd.read_csv(MAPPED_PATH)

    if mapped_df.empty:
        raise RuntimeError(
            "Feature mapping returned no data."
        )

    # ==================================================
    # STAGE 2: ML THREAT DETECTION
    # ==================================================

    print("\nSTAGE 2: THREAT DETECTION")

    predictions = []

    for index, row in mapped_df.iterrows():

        result = detect_threat(row.to_dict())

        predictions.append({
            "Flow_ID": index + 1,
            "Prediction": result["threat"],
            "Risk_Score": result["risk_score"],
            "Risk_Level": result["risk_level"]
        })

    prediction_df = pd.DataFrame(predictions)

    prediction_df.to_csv(
        PREDICTION_PATH,
        index=False
    )

    print("Total flows:", len(prediction_df))

    print(
        "Normal flows:",
        (prediction_df["Prediction"] == "Normal").sum()
    )

    print(
        "Attack flows:",
        (prediction_df["Prediction"] == "Attack").sum()
    )

    # ==================================================
    # STAGE 3: THREAT HUNTING
    # ==================================================

    print("\nSTAGE 3: THREAT HUNTING")

    if len(prediction_df) != len(raw_df):
        raise ValueError(
            "Raw flow count and prediction count do not match."
        )

    hunting_reports = []

    source_counts = Counter(
        str(value)
        for value in raw_df.get(
            "src_ip",
            pd.Series(dtype=str)
        ).dropna()
    )

    for index, prediction in prediction_df.iterrows():

        network_data = raw_df.iloc[index].to_dict()

        threat_result = {
            "threat": prediction["Prediction"],
            "risk_score": float(prediction["Risk_Score"]),
            "risk_level": prediction["Risk_Level"]
        }

        report = investigate_threat(
            threat_result,
            network_data
        )

        # ==================================================
        # STAGE 4: GENERATIVE AI EXPLANATION
        # ==================================================

        explanation = explain_threat(
            threat_result,
            report,
            network_data
        )

        source_ip = network_data.get("src_ip")

        repeat_count = (
            source_counts.get(str(source_ip), 0)
            if source_ip is not None
            else 0
        )

        # ==================================================
        # STAGE 5: ADAPTIVE ZERO TRUST
        # ==================================================

        security = zero_trust_decision(
            float(prediction["Risk_Score"]),
            threat=prediction["Prediction"],
            repeat_source_count=repeat_count
        )

        # ==================================================
        # STAGE 6: SAFE RESPONSE AND INCIDENT LOGGING
        # ==================================================

        response = prepare_response(
            {
                "Threat": prediction["Prediction"],
                "Risk_Score": float(prediction["Risk_Score"]),
                "Zero_Trust_Decision": security["decision"],
                "Source_IP": source_ip,
                "Destination_IP": network_data.get("dst_ip")
            },
            explanation
        )

        if (
            prediction["Prediction"] == "Attack"
            or security["decision"] in {"RESTRICT", "DENY"}
        ):
            record_response(response)

        # ==================================================
        # FINAL REPORT
        # ==================================================

        hunting_reports.append({

            "Flow_ID": index + 1,

            "Source_IP": network_data.get("src_ip"),
            "Destination_IP": network_data.get("dst_ip"),

            "Source_Port": network_data.get("src_port"),
            "Destination_Port": network_data.get("dst_port"),

            "Protocol": network_data.get("protocol"),

            "Threat": report["threat"],
            "Risk_Score": report["risk_score"],
            "Risk_Level": report["risk_level"],

            "Findings": " | ".join(report["findings"]),

            "Recommendations": " | ".join(
                report["recommendations"]
            ),

            "GenAI_Provider": explanation["provider"],
            "GenAI_Explanation": explanation["summary"],

            "Response_Action": response["response_action"],
            "Response_Status": response["response_status"],

            "Response_Recommendation": (
                response["recommended_next_step"]
            ),

            "Zero_Trust_Decision": security["decision"],
            "Decision_Reason": security["reason"],

            "Adjusted_Risk_Score": (
                security["adjusted_risk_score"]
            ),

            "Zero_Trust_Policy_Mode": security["policy_mode"]
        })

    hunting_df = pd.DataFrame(hunting_reports)

    hunting_df.to_csv(
        HUNTING_PATH,
        index=False
    )

    # ==================================================
    # SAVE FINAL REPORT
    # ==================================================

    print("\nSTAGE 4: ADAPTIVE ZERO TRUST")
    print("STAGE 5: GENERATIVE AI EXPLANATION")
    print("STAGE 6: SAFE RESPONSE AND INCIDENT LOGGING")
    print("No firewall changes are performed.")

    hunting_df.to_csv(
        FINAL_PATH,
        index=False
    )

    print("\nLIVE ZERO TRUST ANALYSIS COMPLETED")

    print("Total flows:", len(hunting_df))

    print("\nThreat summary:")
    print(hunting_df["Threat"].value_counts())

    print("\nZero Trust decisions:")
    print(
        hunting_df["Zero_Trust_Decision"].value_counts()
    )

    print("\nFinal report:", FINAL_PATH)

    return hunting_df
