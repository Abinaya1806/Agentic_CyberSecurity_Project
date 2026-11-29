
import os
import sys
import time
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_DIR = os.path.join(BASE_DIR, "reports")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cicflowmeter.sniffer import create_sniffer

from live_feature_mapper import map_live_features
from threat_detector import detect_threat
from threat_hunter import investigate_threat
from zero_trust import zero_trust_decision


# Confirmed active Wi-Fi interface: 192.168.1.6
WIFI_INTERFACE = (
    r"\Device\NPF_{2C32D2BC-96E7-4C11-A540-656AC15231EA}"
)

RAW_PATH = os.path.join(REPORT_DIR, "live_flows.csv")
MAPPED_PATH = os.path.join(REPORT_DIR, "live_features_mapped.csv")
PREDICTION_PATH = os.path.join(REPORT_DIR, "live_threat_predictions.csv")
HUNTING_PATH = os.path.join(REPORT_DIR, "live_threat_hunting.csv")
FINAL_PATH = os.path.join(REPORT_DIR, "live_zero_trust_decisions.csv")

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "random_forest_cicids.pkl"
)


def run_live_pipeline(duration=30):

    os.makedirs(REPORT_DIR, exist_ok=True)

    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(
            f"CICIDS2017 model not found: {MODEL_PATH}"
        )

    # Remove previous output files.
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

    # Use CICFlowMeter's own Python API.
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

        # Stop CICFlowMeter's periodic garbage collector.
        if hasattr(session, "_gc_stop"):
            session._gc_stop.set()

        if hasattr(session, "_gc_thread"):
            session._gc_thread.join(timeout=5)

        # Flush remaining flows to CSV.
        session.flush_flows()

        print("Capture cleanup completed.")

    # Validate captured CSV.
    if not os.path.exists(RAW_PATH):
        raise RuntimeError("Live capture CSV was not created.")

    if os.path.getsize(RAW_PATH) == 0:
        raise RuntimeError(
            "Live capture CSV is empty. Check Npcap permissions "
            "and network traffic."
        )

    raw_df = pd.read_csv(RAW_PATH)

    if raw_df.empty:
        raise RuntimeError("No network flows captured.")

    print("\nLIVE CAPTURE SUCCESSFUL")
    print("Total captured flows:", len(raw_df))

    # Stage 1: Feature mapping.
    print("\nSTAGE 1: FEATURE MAPPING")

    map_live_features(
        RAW_PATH,
        MODEL_PATH,
        MAPPED_PATH
    )

    mapped_df = pd.read_csv(MAPPED_PATH)

    if mapped_df.empty:
        raise RuntimeError("Feature mapping returned no data.")

    # Stage 2: ML threat prediction.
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
    prediction_df.to_csv(PREDICTION_PATH, index=False)

    print("Total flows:", len(prediction_df))
    print(
        "Normal flows:",
        (prediction_df["Prediction"] == "Normal").sum()
    )
    print(
        "Attack flows:",
        (prediction_df["Prediction"] == "Attack").sum()
    )

    # Stage 3: Threat hunting.
    print("\nSTAGE 3: THREAT HUNTING")

    if len(prediction_df) != len(raw_df):
        raise ValueError(
            "Raw flow count and prediction count do not match."
        )

    hunting_reports = []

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
            )
        })

    hunting_df = pd.DataFrame(hunting_reports)
    hunting_df.to_csv(HUNTING_PATH, index=False)

    print("Threat hunting completed.")

    # Stage 4: Zero Trust decisions.
    print("\nSTAGE 4: ZERO TRUST ORCHESTRATION")

    decisions = []

    for _, row in hunting_df.iterrows():

        result = zero_trust_decision(
            float(row["Risk_Score"])
        )

        decisions.append({
            "Zero_Trust_Decision": result["decision"],
            "Decision_Reason": result["reason"]
        })

    decision_df = pd.DataFrame(decisions)

    hunting_df["Zero_Trust_Decision"] = (
        decision_df["Zero_Trust_Decision"]
    )

    hunting_df["Decision_Reason"] = (
        decision_df["Decision_Reason"]
    )

    hunting_df.to_csv(FINAL_PATH, index=False)

    print("\nLIVE ZERO TRUST ANALYSIS COMPLETED")
    print("Total flows:", len(hunting_df))

    print("\nThreat summary:")
    print(hunting_df["Threat"].value_counts())

    print("\nZero Trust decisions:")
    print(hunting_df["Zero_Trust_Decision"].value_counts())

    print("\nFinal report:", FINAL_PATH)

    return hunting_df
