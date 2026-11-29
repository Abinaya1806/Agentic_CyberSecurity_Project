
def investigate_threat(threat_result, network_data):
    """
    Explainable AI threat investigation engine.
    """

    threat = threat_result["threat"]
    risk_score = threat_result["risk_score"]
    risk_level = threat_result["risk_level"]

    findings = []
    recommendations = []

    # Analyse threat prediction
    if threat == "Attack":
        findings.append("Suspicious network activity detected.")
        recommendations.append(
            "Investigate the source and destination of the traffic."
        )
    else:
        findings.append("No attack detected by the ML model.")

    # Analyse risk score
    if risk_score >= 75:
        findings.append("Critical risk score identified.")
        recommendations.append(
            "Deny access and investigate the security alert."
        )

    elif risk_score >= 50:
        findings.append("High risk score identified.")
        recommendations.append(
            "Restrict access and perform additional verification."
        )

    elif risk_score >= 25:
        findings.append("Medium risk score identified.")
        recommendations.append(
            "Request additional identity verification."
        )

    else:
        findings.append("Low risk score identified.")
        recommendations.append(
            "Continue monitoring network activity."
        )

    # Investigation report
    report = {
        "threat": threat,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendations": recommendations
    }

    return report

if __name__ == "__main__":

    sample_result = {
        "threat": "Attack",
        "risk_score": 85.5,
        "risk_level": "Critical"
    }

    sample_network_data = {}

    result = investigate_threat(
        sample_result,
        sample_network_data
    )

    print("AI THREAT HUNTING REPORT")
    print("-----------------------")
    print("Threat:", result["threat"])
    print("Risk Score:", result["risk_score"])
    print("Risk Level:", result["risk_level"])

    print("\nFindings:")
    for finding in result["findings"]:
        print("-", finding)

    print("\nRecommendations:")
    for recommendation in result["recommendations"]:
        print("-", recommendation)