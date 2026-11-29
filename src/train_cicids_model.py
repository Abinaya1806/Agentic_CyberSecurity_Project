
import os
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_PATH = os.path.join(
    BASE_DIR,
    "datasets",
    "CICIDS2017",
    "processed",
    "CICIDS2017_Preprocessed.csv"
)

MODEL_DIR = os.path.join(BASE_DIR, "models")
os.makedirs(MODEL_DIR, exist_ok=True)

print("Loading CICIDS2017 dataset...")

df = pd.read_csv(DATA_PATH)

# Separate features and target
X = df.drop(columns=["label"])
y = df["label"]

# Convert all features to numeric
X = X.apply(pd.to_numeric, errors="coerce")

# Replace infinite values and missing values
X = X.replace([float("inf"), float("-inf")], float("nan"))
X = X.fillna(X.median())

print("Dataset shape:", X.shape)

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("Training Random Forest model...")

model = RandomForestClassifier(
    n_estimators=50,
    max_depth=12,
    random_state=42,
    n_jobs=2,
    class_weight="balanced"
)

model.fit(X_train, y_train)

# Predictions
y_pred = model.predict(X_test)

# Evaluation
accuracy = accuracy_score(y_test, y_pred)

print("\nModel Training Completed!")
print("Accuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# Save model
model_path = os.path.join(
    MODEL_DIR,
    "random_forest_cicids.pkl"
)

joblib.dump(model, model_path)

print("\nModel saved successfully!")
print("Location:", model_path)
