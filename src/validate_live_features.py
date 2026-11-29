
import pandas as pd

training = pd.read_csv(
    "datasets/CICIDS2017/processed/CICIDS2017_Preprocessed.csv"
)

live = pd.read_csv("reports/live_features_mapped.csv")

print("\nLIVE DATA vs TRAINING DATA VALIDATION")
print("=" * 65)

results = []

for col in live.columns:
    train_min = training[col].min()
    train_max = training[col].max()

    live_min = live[col].min()
    live_max = live[col].max()

    outside = ((live[col] < train_min) | (live[col] > train_max)).sum()

    results.append({
        "Feature": col,
        "Training Min": train_min,
        "Training Max": train_max,
        "Live Min": live_min,
        "Live Max": live_max,
        "Outside Training Range": outside
    })

report = pd.DataFrame(results)

print(report.to_string(index=False))

print("\nTotal live rows:", len(live))
print("Total features:", len(live.columns))
print(
    "Features with out-of-range live values:",
    (report["Outside Training Range"] > 0).sum()
)

report.to_csv(
    "reports/live_validation_report.csv",
    index=False
)

print("\nValidation report saved:")
print("reports/live_validation_report.csv")
