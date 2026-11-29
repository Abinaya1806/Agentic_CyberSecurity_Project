
import os
import pandas as pd
from threat_detector import detect_threat

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

INPUT_PATH = os.path.join(
    BASE_DIR, "reports", "live_features_mapped.csv"
)

OUTPUT_PATH = os.path.join(
    BASE_DIR, "reports", "live_threat_predictions.csv"
)

print("Loading mapped live network flows...")
df = pd.read_csv(INPUT_PATH)

print("Total live flows:", len(df))

results = []

for index, row in df.iterrows():
    result = detect_threat(row.to_dict())

    results.append({
        "Flow_ID": index + 1,
        "Prediction": result["threat"],
        "Risk_Score": result["risk_score"],
        "Risk_Level": result["risk_level"]
    })

results_df = pd.DataFrame(results)
results_df.to_csv(OUTPUT_PATH, index=False)

print("\nLIVE THREAT PREDICTION COMPLETED")
print("Total flows:", len(results_df))
print("Normal flows:", (results_df["Prediction"] == "Normal").sum())
print("Attack flows:", (results_df["Prediction"] == "Attack").sum())

print("\nRisk level summary:")
print(results_df["Risk_Level"].value_counts())

print("\nFirst 10 predictions:")
print(results_df.head(10).to_string(index=False))

print("\nSaved:", OUTPUT_PATH)
