import os
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OrdinalEncoder, StandardScaler
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_PATH = os.path.join(
    BASE_DIR, "datasets", "NSL-KDD", "KDDTrain+.txt"
)

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "random_forest_nsl.pkl"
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

print("Loading dataset...")

df = pd.read_csv(DATA_PATH, names=columns)

df.drop(columns=["difficulty"], inplace=True)

X = df.drop(columns=["label"])
y = (df["label"] != "normal").astype(int)

categorical = ["protocol_type", "service", "flag"]

numerical = [col for col in X.columns if col not in categorical]

preprocessor = ColumnTransformer([
    ("categorical",
     OrdinalEncoder(
         handle_unknown="use_encoded_value",
         unknown_value=-1
     ),
     categorical),

    ("numerical", "passthrough", numerical)
])

pipeline = Pipeline([
    ("preprocessor", preprocessor),
    ("scaler", StandardScaler()),
    ("classifier", RandomForestClassifier(
        n_estimators=50,
        max_depth=15,
        random_state=42,
        n_jobs=2
    ))
])

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("Training corrected Random Forest model...")

pipeline.fit(X_train, y_train)

predictions = pipeline.predict(X_test)

print("\nTraining evaluation accuracy:",
      round(accuracy_score(y_test, predictions) * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(y_test, predictions))

os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)

joblib.dump(pipeline, MODEL_PATH)

print("\nCorrected model saved successfully!")