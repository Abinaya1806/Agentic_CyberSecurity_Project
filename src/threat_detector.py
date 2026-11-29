
import os
import joblib
import numpy as np
import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "random_forest_cicids.pkl"
)

print("Loading CICIDS2017 model...")
model = joblib.load(MODEL_PATH)

def detect_threat(network_data):
    """
    Detect network threats and calculate risk level.
    network_data must contain the 77 CICIDS2017 features.
    """

    data = pd.DataFrame([network_data])

    # Ensure the feature order matches model training
    data = data.reindex(columns=model.feature_names_in_)

    data = data.apply(pd.to_numeric, errors="coerce")
    data = data.replace([np.inf, -np.inf], np.nan)
    data = data.fillna(0)

    prediction = model.predict(data)[0]

    probabilities = model.predict_proba(data)[0]
    attack_probability = float(probabilities[1])

    risk_score = round(attack_probability * 100, 2)

    if prediction == 0:
        threat = "Normal"
    else:
        threat = "Attack"

    if risk_score < 25:
        risk_level = "Low"
    elif risk_score < 50:
        risk_level = "Medium"
    elif risk_score < 75:
        risk_level = "High"
    else:
        risk_level = "Critical"

    return {
        "threat": threat,
        "risk_score": risk_score,
        "risk_level": risk_level
    }


if __name__ == "__main__":
    print("Threat Detector module ready!")

    DATA_PATH = os.path.join(
        BASE_DIR,
        "datasets",
        "CICIDS2017",
        "processed",
        "CICIDS2017_Preprocessed.csv"
    )

    df = pd.read_csv(DATA_PATH)

    # Test one normal record and one attack record
    for label, name in [(0, "Normal Traffic"), (1, "Attack Traffic")]:
        sample = df[df["label"] == label].drop(
            columns=["label"]
        ).iloc[0].to_dict()

        result = detect_threat(sample)

        print("\n", name)
        print("Prediction:", result["threat"])
        print("Risk Score:", result["risk_score"], "%")
        print("Risk Level:", result["risk_level"])

    print("Threat Detector module ready!")