import os
import sys
import time
import signal
import shutil
import subprocess
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_DIR = os.path.join(BASE_DIR, "reports")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from live_feature_mapper import map_live_features
from threat_detector import detect_threat
from threat_hunter import investigate_threat
from zero_trust import zero_trust_decision


WIFI_INTERFACE = (
    r"\Device\NPF_{2C32D2BC-96E7-4C11-A540-656AC15231EA}"
)

RAW_PATH = os.path.join(REPORT_DIR, "live_flows.csv")
MAPPED_PATH = os.path.join(REPORT_DIR, "live_features_mapped.csv")
PREDICTION_PATH = os.path.join(REPORT_DIR, "live_threat_predictions.csv")
HUNTING_PATH = os.path.join(REPORT_DIR, "live_threat_hunting.csv")
FINAL_PATH = os.path.join(REPORT_DIR, "live_zero_trust_decisions.csv")
MODEL_PATH = os.path.join(BASE_DIR, "models", "random_forest_cicids.pkl")


def run_live_pipeline(duration=30):

    os.makedirs(REPORT_DIR, exist_ok=True)

    cicflowmeter = shutil.which("cicflowmeter")

    if not cicflowmeter:
        raise RuntimeError(
            "CICFlowMeter command not found. Activate the project venv."
        )

    # Remove old capture so that stale flows are never reused.
    for path in [
        RAW_PATH, MAPPED_PATH, PREDICTION_PATH,
        HUNTING_PATH, FINAL_PATH
    ]:
        if os.path.exists(path):
            os.remove(path)

    print("Starting actual network capture...")

    log_path = os.path.join(REPORT_DIR, "cicflowmeter_capture.log")

    command = [
        cicflowmeter,
        "-i", WIFI_INTERFACE,
        "-c", RAW_PATH
    ]

    with open(log_path, "w", encoding="utf-8") as log_file:

        process = subprocess.Popen(
            command,
            cwd=BASE_DIR,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
        )

        try:
            time.sleep(duration)

        finally:
            if process.poll() is None:
                try:
                    process.send_signal(signal.CTRL_BREAK_EVENT)
                    process.wait(timeout=10)
                except Exception:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

    if not os.path.exists(RAW_PATH):
        raise RuntimeError(
            "Capture did not create a CSV file. Check reports/"
            "cicflowmeter_capture.log and administrator permissions."
        )

    raw_df = pd.read_csv(RAW_PATH)

    if raw_df.empty:
        raise RuntimeError(
            "No network flows captured. Try again while using the internet."
        )

    print("Captured flows:", len(raw_df))

    # Stage 1: Feature mapping
    map_live_features(
        RAW_PATH,
        MODEL_PATH,
        MAPPED_PATH
    )

    mapped_df = pd.read_csv(MAPPED_PATH)

    # Stage 2: ML threat prediction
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

    # Stage 3: Threat hunting
    hunting_reports = []

    if len(prediction_df) != len(raw_df):
        raise ValueError("Captured flow and prediction counts do not match.")

    for index, prediction in prediction_df.iterrows():

        network_data = raw_df.iloc[index].to_dict()

        threat_result = {
            "threat": prediction["Prediction"],
            "risk_score": float(prediction["Risk_Score"]),
            "risk_level": prediction["Risk_Level"]
        }

        report = investigate_threat(threat_result, network_data)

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
            "Recommendations": " | ".join(report["recommendations"])
        })

    hunting_df = pd.DataFrame(hunting_reports)
    hunting_df.to_csv(HUNTING_PATH, index=False)

    # Stage 4: Zero Trust decisions
    decisions = []

    for _, row in hunting_df.iterrows():
        result = zero_trust_decision(float(row["Risk_Score"]))

        decisions.append({
            "Zero_Trust_Decision": result["decision"],
            "Decision_Reason": result["reason"]
        })

    decision_df = pd.DataFrame(decisions)

    hunting_df["Zero_Trust_Decision"] = decision_df[
        "Zero_Trust_Decision"
    ]

    hunting_df["Decision_Reason"] = decision_df[
        "Decision_Reason"
    ]

    hunting_df.to_csv(FINAL_PATH, index=False)

    return hunting_df
