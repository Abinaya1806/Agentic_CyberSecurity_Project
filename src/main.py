
import os
import sys
import pandas as pd

# Import project modules
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from threat_detector import detect_threat
from zero_trust import zero_trust_decision

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_PATH = os.path.join(
    BASE_DIR,
    "datasets",
    "CICIDS2017",
    "processed",
    "CICIDS2017_Preprocessed.csv"
)


def run_security_system():

    print("\n======================================")
    print(" AGENTIC AI CYBERSECURITY SYSTEM")
    print("======================================")

    print("\nLoading network traffic...")
    df = pd.read_csv(DATA_PATH)

    # Test one normal and one attack record
    samples = [
        (0, "Normal Traffic"),
        (1, "Attack Traffic")
    ]

    for label, name in samples:

        sample = df[df["label"] == label].drop(
            columns=["label"]
        ).iloc[0].to_dict()

        # AI Threat Detection
        threat_result = detect_threat(sample)

        # Zero Trust Decision
        security_result = zero_trust_decision(
            threat_result["risk_score"]
        )

        print("\n--------------------------------------")
        print("Traffic Type:", name)
        print("AI Prediction:", threat_result["threat"])
        print("Risk Score:", threat_result["risk_score"], "%")
        print("Risk Level:", threat_result["risk_level"])
        print("Security Decision:", security_result["decision"])
        print("Reason:", security_result["reason"])
        print("--------------------------------------")


if __name__ == "__main__":
    run_security_system()
