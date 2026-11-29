"""Risk-based Zero Trust decision support. Does not enforce network controls."""


def zero_trust_decision(risk_score, threat=None, repeat_source_count=0):
    score = max(0.0, min(100.0, float(risk_score)))
    # Adaptive context: repeated source observations can raise the policy tier.
    # The model risk score itself remains unchanged and is returned separately.
    adjusted_score = score
    context_reasons = []
    if str(threat).lower() == "attack":
        adjusted_score = max(adjusted_score, 50.0)
        context_reasons.append("ML attack classification raised the minimum policy tier")
    if int(repeat_source_count or 0) >= 5:
        adjusted_score = min(100.0, adjusted_score + 10.0)
        context_reasons.append("Repeated source activity added a 10-point policy adjustment")

    if adjusted_score < 25:
        decision, reason = "ALLOW", "Low adjusted risk. Access may continue with monitoring."
    elif adjusted_score < 50:
        decision, reason = "VERIFY", "Medium adjusted risk. Additional identity verification is recommended."
    elif adjusted_score < 75:
        decision, reason = "RESTRICT", "High adjusted risk. Restrict access pending review."
    else:
        decision, reason = "DENY", "Critical adjusted risk. Deny the access request pending investigation."

    if context_reasons:
        reason += " Context: " + "; ".join(context_reasons) + "."
    return {
        "risk_score": score,
        "adjusted_risk_score": round(adjusted_score, 2),
        "decision": decision,
        "reason": reason,
        "policy_mode": "adaptive-contextual" if context_reasons else "risk-threshold",
    }


if __name__ == "__main__":
    for score in [10, 40, 65, 90]:
        print(zero_trust_decision(score))
