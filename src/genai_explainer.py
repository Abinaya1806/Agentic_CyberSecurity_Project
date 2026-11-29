
"""Gemini-powered cybersecurity explanations with offline fallback."""

import os
import json

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BASE_DIR, ".env"))

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
ENABLE_GEMINI = os.getenv("ENABLE_GEMINI", "true").lower() == "true"


def _fallback_explanation(threat_result, investigation, network_data=None):
    network_data = network_data or {}

    threat = str(threat_result.get("threat", "Unknown"))
    score = float(threat_result.get("risk_score", 0) or 0)
    level = str(threat_result.get("risk_level", "Unknown"))

    src = network_data.get(
        "src_ip", network_data.get("Source_IP", "Not available")
    )
    dst = network_data.get(
        "dst_ip", network_data.get("Destination_IP", "Not available")
    )
    protocol = network_data.get(
        "protocol", network_data.get("Protocol", "Not available")
    )

    if threat.lower() == "attack":
        summary = (
            f"The Random Forest model classified this flow as suspicious "
            f"traffic. Its risk score is {score:.2f}% ({level})."
        )
    else:
        summary = (
            f"The Random Forest model classified this flow as normal traffic. "
            f"Its risk score is {score:.2f}% ({level}); continue monitoring."
        )

    findings = investigation.get("findings", [])

    return {
        "provider": "offline-fallback",
        "summary": summary,
        "network_context": (
            f"Network context: source {src}, destination {dst}, "
            f"protocol {protocol}."
        ),
        "technical_explanation": " ".join(
            str(x) for x in findings
        ) or "No additional rule-based findings.",
        "limitations": (
            "This explanation summarizes model output and rule-based "
            "findings; it is not independent proof of an attack."
        )
    }


def explain_threat(
    threat_result,
    investigation,
    network_data=None,
    use_ollama=None
):
    """Generate a Gemini explanation; safely fall back if unavailable."""

    fallback = _fallback_explanation(
        threat_result, investigation, network_data
    )

    if not ENABLE_GEMINI or not GEMINI_API_KEY:
        return fallback

    try:
        from google import genai

        network_data = network_data or {}

        # Do not send source/destination IP addresses to the external API.
        safe_network_data = {
            key: value
            for key, value in network_data.items()
            if key.lower() not in {
                "src_ip", "dst_ip",
                "source_ip", "destination_ip"
            }
        }

        payload = {
            "threat_result": threat_result,
            "findings": investigation.get("findings", []),
            "recommendations": investigation.get("recommendations", []),
            "network_features": safe_network_data
        }

        prompt = (
            "You are a cybersecurity analysis assistant. Explain the "
            "following ML-based network security result in simple, "
            "professional English using 3 to 5 concise sentences.\n\n"
            "Rules:\n"
            "1. Do not invent network events or evidence.\n"
            "2. Do not change the Random Forest prediction or risk score.\n"
            "3. Clearly distinguish model predictions from confirmed attacks.\n"
            "4. Explain why the risk may be high or low using supplied findings.\n"
            "5. Never claim that firewall blocking or containment was executed.\n"
            "6. Mention uncertainty where appropriate.\n\n"
            + json.dumps(payload, default=str)[:6000]
        )

        client = genai.Client(api_key=GEMINI_API_KEY)

        try:
            response = client.models.generate_content(
                model=GEMINI_MODEL,
                contents=prompt
            )
            generated_text = (response.text or "").strip()
        finally:
            client.close()

        if not generated_text:
            return fallback

        return {
            **fallback,
            "provider": f"gemini:{GEMINI_MODEL}",
            "summary": generated_text
        }

    except Exception as error:
        print(
            "Gemini explanation unavailable. Using offline fallback:",
            str(error)[:300]
        )
        return fallback
