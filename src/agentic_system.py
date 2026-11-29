
import os
import pandas as pd

from threat_detector import detect_threat
from zero_trust import zero_trust_decision
from threat_hunter import investigate_threat

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_PATH = os.path.join(
    BASE_DIR,
    "datasets",
    "CICIDS2017",
    "processed",
    "CICIDS2017_Preprocessed.csv"
)

def run_agentic_system():

    print("\n======================================")
    print(" AGENTIC GEN AI CYBERSECURITY SYSTEM")
    print("======================================")

    print("\nLoading network dataset...")
    df = pd.read_csv(DATA_PATH)

    samples = [
        (0, "Normal Traffic"),
        (1, "Attack Traffic")
    ]

    for label, traffic_name in samples:

        network_data = df[
            df["label"] == label
        ].drop(columns=["label"]).iloc[0].to_dict()

        # Step 1: AI Threat Detection
        threat_result = detect_threat(network_data)

        # Step 2: Threat Investigation
        investigation = investigate_threat(
            threat_result,
            network_data
        )

        # Step 3: Zero Trust Decision
        security = zero_trust_decision(
            threat_result["risk_score"]
        )

        print("\n======================================")
        print("TRAFFIC:", traffic_name)
        print("======================================")

        print("\nTHREAT DETECTION")
        print("Prediction:", threat_result["threat"])
        print("Risk Score:", threat_result["risk_score"], "%")
        print("Risk Level:", threat_result["risk_level"])

        print("\nTHREAT HUNTING FINDINGS")
        for finding in investigation["findings"]:
            print("-", finding)

        print("\nAI RECOMMENDATIONS")
        for recommendation in investigation["recommendations"]:
            print("-", recommendation)

        print("\nZERO TRUST SECURITY")
        print("Decision:", security["decision"])
        print("Reason:", security["reason"])

    print("\n======================================")
    print("SECURITY ANALYSIS COMPLETED")
    print("======================================")

if __name__ == "__main__":
    run_agentic_system()