
def zero_trust_decision(risk_score):
    """
    Adaptive Zero Trust security policy engine.
    """

    if risk_score < 25:
        decision = "ALLOW"
        reason = "Low risk. Access permitted."

    elif risk_score < 50:
        decision = "VERIFY"
        reason = "Medium risk. Additional identity verification required."

    elif risk_score < 75:
        decision = "RESTRICT"
        reason = "High risk. Access restricted."

    else:
        decision = "DENY"
        reason = "Critical risk. Access denied."

    return {
        "risk_score": risk_score,
        "decision": decision,
        "reason": reason
    }

if __name__ == "__main__":

    print("Zero Trust Security Engine Started!")

    test_scores = [10, 40, 65, 90]

    for score in test_scores:
        result = zero_trust_decision(score)

        print("\nRisk Score:", result["risk_score"])
        print("Security Decision:", result["decision"])
        print("Reason:", result["reason"])