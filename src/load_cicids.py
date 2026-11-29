import os
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_DIR = os.path.join(
    BASE_DIR, "datasets", "CICIDS2017"
)

files = [
    file for file in os.listdir(DATA_DIR)
    if file.endswith(".parquet")
]

print("Checking CICIDS2017 attack labels...\n")

for file in files:
    file_path = os.path.join(DATA_DIR, file)

    df = pd.read_parquet(
        file_path,
        columns=["Label"]
    )

    print("\nFile:", file)
    print(df["Label"].value_counts())

print("\nAll attack labels checked!")