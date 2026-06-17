from __future__ import annotations

import math

# CVSS v3.1 metric weights from NIST specification
_AV = {"NETWORK": 0.85, "ADJACENT": 0.62, "LOCAL": 0.55, "PHYSICAL": 0.2}
_AC = {"LOW": 0.77, "HIGH": 0.44}
_PR_UNCHANGED = {"NONE": 0.85, "LOW": 0.62, "HIGH": 0.27}
_PR_CHANGED = {"NONE": 0.85, "LOW": 0.68, "HIGH": 0.50}
_UI = {"NONE": 0.85, "REQUIRED": 0.62}
_CIA = {"NONE": 0.0, "LOW": 0.22, "HIGH": 0.56}


def calculate_cvss(
    attack_vector: str,
    attack_complexity: str,
    privileges_required: str,
    user_interaction: str,
    scope: str,
    confidentiality: str,
    integrity: str,
    availability: str,
) -> dict:
    try:
        av = _AV[attack_vector.upper()]
        ac = _AC[attack_complexity.upper()]
        ui = _UI[user_interaction.upper()]
        s = scope.upper()
        pr_map = _PR_CHANGED if s == "CHANGED" else _PR_UNCHANGED
        pr = pr_map[privileges_required.upper()]
        c = _CIA[confidentiality.upper()]
        i = _CIA[integrity.upper()]
        a = _CIA[availability.upper()]
    except KeyError as exc:
        return {"error": f"Invalid CVSS metric value: {exc}"}

    # ISC sub-score
    iss = 1 - (1 - c) * (1 - i) * (1 - a)

    if s == "UNCHANGED":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif s == "UNCHANGED":
        base_score = min(impact + exploitability, 10)
    else:
        base_score = min(1.08 * (impact + exploitability), 10)

    # Round up to 1 decimal per spec
    base_score = math.ceil(base_score * 10) / 10

    if base_score == 0.0:
        severity = "NONE"
    elif base_score < 4.0:
        severity = "LOW"
    elif base_score < 7.0:
        severity = "MEDIUM"
    elif base_score < 9.0:
        severity = "HIGH"
    else:
        severity = "CRITICAL"

    return {
        "base_score": base_score,
        "severity": severity,
        "vector": (
            f"CVSS:3.1/AV:{attack_vector[0]}/AC:{attack_complexity[0]}"
            f"/PR:{privileges_required[0]}/UI:{user_interaction[0]}"
            f"/S:{scope[0]}/C:{confidentiality[0]}/I:{integrity[0]}/A:{availability[0]}"
        ),
    }
