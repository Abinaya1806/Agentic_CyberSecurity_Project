
import os

import pandas as pd
import joblib

from load_cicids import BASE_DIR
from threat_detector import detect_threat


FEATURE_MAP = {
    "protocol": "Protocol",
    "flow_duration": "Flow Duration",
    "tot_fwd_pkts": "Total Fwd Packets",
    "tot_bwd_pkts": "Total Backward Packets",
    "totlen_fwd_pkts": "Fwd Packets Length Total",
    "totlen_bwd_pkts": "Bwd Packets Length Total",
    "fwd_pkt_len_max": "Fwd Packet Length Max",
    "fwd_pkt_len_min": "Fwd Packet Length Min",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean",
    "fwd_pkt_len_std": "Fwd Packet Length Std",
    "bwd_pkt_len_max": "Bwd Packet Length Max",
    "bwd_pkt_len_min": "Bwd Packet Length Min",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean",
    "bwd_pkt_len_std": "Bwd Packet Length Std",
    "flow_byts_s": "Flow Bytes/s",
    "flow_pkts_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min",
    "fwd_iat_tot": "Fwd IAT Total",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max",
    "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_tot": "Bwd IAT Total",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min",
    "fwd_psh_flags": "Fwd PSH Flags",
    "bwd_psh_flags": "Bwd PSH Flags",
    "fwd_urg_flags": "Fwd URG Flags",
    "bwd_urg_flags": "Bwd URG Flags",
    "fwd_header_len": "Fwd Header Length",
    "bwd_header_len": "Bwd Header Length",
    "fwd_pkts_s": "Fwd Packets/s",
    "bwd_pkts_s": "Bwd Packets/s",
    "pkt_len_min": "Packet Length Min",
    "pkt_len_max": "Packet Length Max",
    "pkt_len_mean": "Packet Length Mean",
    "pkt_len_std": "Packet Length Std",
    "pkt_len_var": "Packet Length Variance",
    "fin_flag_cnt": "FIN Flag Count",
    "syn_flag_cnt": "SYN Flag Count",
    "rst_flag_cnt": "RST Flag Count",
    "psh_flag_cnt": "PSH Flag Count",
    "ack_flag_cnt": "ACK Flag Count",
    "urg_flag_cnt": "URG Flag Count",
    "ece_flag_cnt": "ECE Flag Count",
    "down_up_ratio": "Down/Up Ratio",
    "pkt_size_avg": "Avg Packet Size",
    "fwd_seg_size_avg": "Avg Fwd Segment Size",
    "bwd_seg_size_avg": "Avg Bwd Segment Size",
    "fwd_byts_b_avg": "Fwd Avg Bytes/Bulk",
    "fwd_pkts_b_avg": "Fwd Avg Packets/Bulk",
    "fwd_blk_rate_avg": "Fwd Avg Bulk Rate",
    "bwd_byts_b_avg": "Bwd Avg Bytes/Bulk",
    "bwd_pkts_b_avg": "Bwd Avg Packets/Bulk",
    "bwd_blk_rate_avg": "Bwd Avg Bulk Rate",
    "subflow_fwd_pkts": "Subflow Fwd Packets",
    "subflow_fwd_byts": "Subflow Fwd Bytes",
    "subflow_bwd_pkts": "Subflow Bwd Packets",
    "subflow_bwd_byts": "Subflow Bwd Bytes",
    "init_fwd_win_byts": "Init Fwd Win Bytes",
    "init_bwd_win_byts": "Init Bwd Win Bytes",
    "fwd_act_data_pkts": "Fwd Act Data Packets",
    "fwd_seg_size_min": "Fwd Seg Size Min",
    "active_mean": "Active Mean",
    "active_std": "Active Std",
    "active_max": "Active Max",
    "active_min": "Active Min",
    "idle_mean": "Idle Mean",
    "idle_std": "Idle Std",
    "idle_max": "Idle Max",
    "idle_min": "Idle Min",
}


TIME_FEATURES = [
    "Flow Duration",
    "Flow IAT Mean", "Flow IAT Std",
    "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean",
    "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean",
    "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]


BINARY_FLAG_MAP = {
    "Fwd PSH Flags": "fwd_psh_flags",
    "Fwd URG Flags": "fwd_urg_flags",
    "FIN Flag Count": "fin_flag_cnt",
    "SYN Flag Count": "syn_flag_cnt",
    "RST Flag Count": "rst_flag_cnt",
    "PSH Flag Count": "psh_flag_cnt",
    "ACK Flag Count": "ack_flag_cnt",
    "URG Flag Count": "urg_flag_cnt",
    "ECE Flag Count": "ece_flag_cnt",
}


ZERO_FEATURES = [
    "Bwd PSH Flags",
    "Bwd URG Flags",
    "CWE Flag Count",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
]


def map_live_features(input_csv, model_path, output_csv):

    print("Loading live network flow data...")
    live_df = pd.read_csv(input_csv)
    print("Live data shape:", live_df.shape)

    print("Loading CICIDS2017 model...")
    model = joblib.load(model_path)
    expected_features = list(model.feature_names_in_)

    mapped_df = pd.DataFrame(index=live_df.index)

    # Map ordinary features.
    for live_name, model_name in FEATURE_MAP.items():
        if live_name in live_df.columns:
            mapped_df[model_name] = pd.to_numeric(
                live_df[live_name], errors="coerce"
            )

    # Convert binary flag counts to 0 or 1.
    for model_name, live_name in BINARY_FLAG_MAP.items():
        if live_name not in live_df.columns:
            raise ValueError(f"Missing live flag column: {live_name}")

        mapped_df[model_name] = (
            pd.to_numeric(live_df[live_name], errors="coerce") > 0
        ).astype(int)

    # Features verified as zero in the training data.
    for feature in ZERO_FEATURES:
        mapped_df[feature] = 0

    # Check missing model features.
    missing = [
        feature for feature in expected_features
        if feature not in mapped_df.columns
    ]

    if missing:
        raise ValueError(
            "Missing model features: " + ", ".join(missing)
        )

    # Match model training feature order.
    mapped_df = mapped_df[expected_features].copy()

    # Convert time units from seconds to microseconds.
    for feature in TIME_FEATURES:
        if feature in mapped_df.columns:
            mapped_df[feature] *= 1_000_000

    # Check invalid values.
    mapped_df = mapped_df.replace(
        [float("inf"), float("-inf")], float("nan")
    )

    if mapped_df.isna().any().any():
        raise ValueError(
            "Mapped data contains missing or invalid values. "
            "No output was saved."
        )

    mapped_df.to_csv(output_csv, index=False)

    print("\nFEATURE MAPPING SUCCESSFUL")
    print("Expected features:", len(expected_features))
    print("Mapped features:", len(mapped_df.columns))
    print("Mapped rows:", len(mapped_df))
    print("Saved file:", output_csv)

    print("\nFirst five mapped rows:")
    print(mapped_df.head())

  

if __name__ == "__main__":

    MODEL_PATH = os.path.join(
        BASE_DIR, "models", "random_forest_cicids.pkl"
    )

    INPUT_PATH = os.path.join(
                 BASE_DIR,
                 "reports",
                 "test_live_capture.csv"

    )

    OUTPUT_PATH = os.path.join(
        BASE_DIR, "reports", "live_features_mapped.csv"
    )

    map_live_features(
        INPUT_PATH,
        MODEL_PATH,
        OUTPUT_PATH
    )

