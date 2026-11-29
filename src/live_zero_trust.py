
import os
import pandas as pd
from zero_trust import zero_trust_decision

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

INPUT_PATH = os.path.join(
    BASE_DIR, "reports", "live_threat_hunting.csv"
)

OUTPUT_PATH = os.path.join(
    BASE_DIR, "reports", "live_zero_trust_decisions.csv"
)

print("Loading live threat hunting reports...")

df = pd.read_csv(INPUT_PATH)

decisions = []

for _, row in df.iterrows():
    result = zero_trust_decision(
        float(row["Risk_Score"])
    )

    decisions.append({
        "Zero_Trust_Decision": result["decision"],
        "Decision_Reason": result["reason"]
    })

decision_df = pd.DataFrame(decisions)

df["Zero_Trust_Decision"] = decision_df[
    "Zero_Trust_Decision"
]

df["Decision_Reason"] = decision_df[
    "Decision_Reason"
]

df.to_csv(OUTPUT_PATH, index=False)

print("\nLIVE ZERO TRUST ANALYSIS COMPLETED")
print("-----------------------------------")
print("Total flows:", len(df))

print("\nZero Trust Decision Summary:")
print(df["Zero_Trust_Decision"].value_counts())

print("\nFirst 5 decisions:")
print(
    df[[
        "Source_IP",
        "Destination_IP",
        "Risk_Score",
        "Risk_Level",
        "Zero_Trust_Decision"
    ]].head().to_string(index=False)
)

print("\nReport saved:", OUTPUT_PATH)

