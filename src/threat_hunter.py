"""Rule-based network investigation (not an LLM)."""


def investigate_threat(threat_result, network_data):
    threat = threat_result["threat"]
    risk_score = float(threat_result["risk_score"])
    risk_level = threat_result["risk_level"]
    network_data = network_data or {}
    findings, recommendations = [], []

    if threat == "Attack":
        findings.append("Random Forest classified this network flow as an attack.")
        recommendations.append("Investigate the source and destination before containment.")
    else:
        findings.append("Random Forest did not classify this flow as an attack.")
        recommendations.append("Continue monitoring; a normal prediction is not proof of safety.")

    if risk_score >= 75:
        findings.append("Critical risk score identified.")
        recommendations.append("Escalate as a critical incident and review access immediately.")
    elif risk_score >= 50:
        findings.append("High risk score identified.")
        recommendations.append("Apply restricted-access policy and perform additional verification.")
    elif risk_score >= 25:
        findings.append("Medium risk score identified.")
        recommendations.append("Request additional identity verification.")
    else:
        findings.append("Low risk score identified.")

    src = network_data.get("src_ip", network_data.get("Source_IP"))
    dst = network_data.get("dst_ip", network_data.get("Destination_IP"))
    proto = network_data.get("protocol", network_data.get("Protocol"))
    src_port = network_data.get("src_port", network_data.get("Source_Port"))
    dst_port = network_data.get("dst_port", network_data.get("Destination_Port"))
    if src is not None or dst is not None:
        findings.append(f"Observed flow: {src or 'unknown'}:{src_port or '?'} -> {dst or 'unknown'}:{dst_port or '?'}.")
    if proto is not None:
        findings.append(f"Observed protocol value: {proto}.")

    return {
        "threat": threat,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendations": recommendations,
    }


if __name__ == "__main__":
    sample = {"threat": "Attack", "risk_score": 85.5, "risk_level": "Critical"}
    print(investigate_threat(sample, {"src_ip": "192.0.2.10", "dst_ip": "198.51.100.5", "protocol": 6}))
