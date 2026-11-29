"""Safe automated response: creates incident records and recommendations only.
No firewall, process, or network configuration is changed by this module.
"""
import json
import os
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_DIR = os.path.join(BASE_DIR, "reports")
INCIDENT_PATH = os.path.join(REPORT_DIR, "security_incidents.jsonl")


def prepare_response(flow_record, explanation=None):
    score = float(flow_record.get("Risk_Score", flow_record.get("risk_score", 0)) or 0)
    threat = str(flow_record.get("Threat", flow_record.get("threat", "Unknown")))
    decision = str(flow_record.get("Zero_Trust_Decision", flow_record.get("decision", "VERIFY")))
    if threat.lower() == "attack" or decision in {"RESTRICT", "DENY"}:
        action = "CREATE_SECURITY_INCIDENT"
        status = "LOGGED_ONLY"
        next_step = "Review the flow and validate the source before taking containment action."
    elif decision == "VERIFY":
        action = "REQUEST_ADDITIONAL_VERIFICATION"
        status = "RECOMMENDATION_ONLY"
        next_step = "Perform identity and session verification."
    else:
        action = "CONTINUE_MONITORING"
        status = "MONITORING"
        next_step = "Continue monitoring for changes in behavior."

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source_ip": flow_record.get("Source_IP", flow_record.get("src_ip")),
        "destination_ip": flow_record.get("Destination_IP", flow_record.get("dst_ip")),
        "threat": threat,
        "risk_score": round(score, 2),
        "zero_trust_decision": decision,
        "response_action": action,
        "response_status": status,
        "recommended_next_step": next_step,
        "explanation": (explanation or {}).get("summary", "")
    }


def record_response(incident, output_path=None):
    """Append one JSONL incident record; this is logging, not enforcement."""
    os.makedirs(REPORT_DIR, exist_ok=True)
    path = output_path or INCIDENT_PATH
    with open(path, "a", encoding="utf-8") as file:
        file.write(json.dumps(incident, ensure_ascii=False, default=str) + "\n")
    return path
