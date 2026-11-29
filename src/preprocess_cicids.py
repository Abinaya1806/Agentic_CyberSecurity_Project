import os
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_DIR = os.path.join(BASE_DIR, "datasets", "CICIDS2017")

OUTPUT_DIR = os.path.join(DATA_DIR, "processed")
os.makedirs(OUTPUT_DIR, exist_ok=True)

files = [
    file for file in os.listdir(DATA_DIR)
    if file.endswith(".parquet")
]

SAMPLES_PER_FILE = 20000

processed_data = []

print("Starting CICIDS2017 preprocessing...")

for file in files:
    print("\nProcessing:", file)

    file_path = os.path.join(DATA_DIR, file)

    df = pd.read_parquet(file_path)

    # Clean column names
    df.columns = df.columns.str.strip()

    # Remove infinite values
    df = df.replace([float("inf"), float("-inf")], pd.NA)

    # Remove missing values
    df = df.dropna()

    # Sample records from each file
    if len(df) > SAMPLES_PER_FILE:
        df = df.sample(
            n=SAMPLES_PER_FILE,
            random_state=42
        )

    # Convert labels into normal/attack
    df["label"] = (
        df["Label"].astype(str).str.strip().str.lower()
        != "benign"
    ).astype(int)

    # Remove original label column
    df = df.drop(columns=["Label"])

    processed_data.append(df)

    print("Processed rows:", len(df))

    del df

# Combine sampled data
final_df = pd.concat(processed_data, ignore_index=True)

# Save processed dataset
output_path = os.path.join(
    OUTPUT_DIR,
    "CICIDS2017_Preprocessed.csv"
)

final_df.to_csv(output_path, index=False)

print("\nPreprocessing completed!")
print("Final dataset shape:", final_df.shape)

print("\nNormal traffic:", (final_df["label"] == 0).sum())
print("Attack traffic:", (final_df["label"] == 1).sum())

print("\nSaved file:", output_path)