import os
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_PATH = os.path.join(
    BASE_DIR, "datasets", "NSL-KDD", "KDDTrain+.txt"
)

OUTPUT_PATH = os.path.join(
    BASE_DIR, "datasets", "NSL-KDD", "NSL_KDD_Preprocessed.csv"
)

columns = [
    "duration", "protocol_type", "service", "flag",
    "src_bytes", "dst_bytes", "land", "wrong_fragment",
    "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted",
    "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds",
    "is_host_login", "is_guest_login", "count", "srv_count",
    "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty"
]

print("Loading NSL-KDD dataset...")

df = pd.read_csv(DATA_PATH, names=columns)

# Remove difficulty column
df.drop("difficulty", axis=1, inplace=True)

# Convert attack labels into binary labels
df["label"] = df["label"].apply(
    lambda x: 0 if x == "normal" else 1
)

# Encode categorical columns
categorical_columns = ["protocol_type", "service", "flag"]

for column in categorical_columns:
    encoder = LabelEncoder()
    df[column] = encoder.fit_transform(df[column])

# Separate features and target
X = df.drop("label", axis=1)
y = df["label"]

# Scale numerical features
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# Create processed dataset
processed_df = pd.DataFrame(X_scaled, columns=X.columns)
processed_df["label"] = y

processed_df.to_csv(OUTPUT_PATH, index=False)

print("\nPreprocessing completed!")
print("Processed dataset shape:", processed_df.shape)
print("Normal traffic:", (y == 0).sum())
print("Attack traffic:", (y == 1).sum())
print("Saved file:", OUTPUT_PATH)