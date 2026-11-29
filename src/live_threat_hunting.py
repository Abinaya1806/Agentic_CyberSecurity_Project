
import os
import pandas as pd

from threat_hunter import investigate_threat

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

PREDICTION_PATH = os.path.join(
    BASE_DIR, "reports", "live_threat_predictions.csv"
)

NETWORK_PATH = os.path.join(
    BASE_DIR, "reports", "live_flows.csv"
)

OUTPUT_PATH = os.path.join(
    BASE_DIR, "reports", "live_threat_hunting.csv"
)

print("Loading live predictions and network details...")

predictions = pd.read_csv(PREDICTION_PATH)
network = pd.read_csv(NETWORK_PATH)

if len(predictions) != len(network):
    raise ValueError("Prediction and network flow counts do not match.")

reports = []

for index, prediction in predictions.iterrows():

    network_data = network.iloc[index].to_dict()

    threat_result = {
        "threat": prediction["Prediction"],
        "risk_score": float(prediction["Risk_Score"]),
        "risk_level": prediction["Risk_Level"]
    }

    report = investigate_threat(
        threat_result,
        network_data
    )

    reports.append({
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

result_df = pd.DataFrame(reports)

result_df.to_csv(OUTPUT_PATH, index=False)

print("\nLIVE THREAT HUNTING COMPLETED")
print("--------------------------------")
print("Total investigated flows:", len(result_df))
print("Normal:", (result_df["Threat"] == "Normal").sum())
print("Attack:", (result_df["Threat"] == "Attack").sum())

print("\nInvestigation summary:")
print(result_df["Risk_Level"].value_counts())

print("\nFirst 5 investigation reports:")
print(result_df.head().to_string(index=False))

print("\nReport saved:", OUTPUT_PATH)
