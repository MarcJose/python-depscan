# SPDX-FileCopyrightText: 2025 Marc Jose <marc@hahn-jose.de>
# SPDX-License-Identifier: MIT

"""Base score of CVSS 3 vectors."""

import math

_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PRIVILEGES = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}


def base_score(vector: str) -> float | None:
    """
    Calculate the base score as defined in the CVSS 3.1 specification

    Args:
        vector: Vector such as "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    Returns:
        Score from 0 to 10, or None if the vector is invalid or of a different version
    """
    prefix, *parts = vector.split("/")
    if prefix not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics = {key: value for key, _, value in (part.partition(":") for part in parts)}
    try:
        weights = {key: values[metrics[key]] for key, values in _WEIGHTS.items()}
        scope = metrics["S"]
        privileges = _PRIVILEGES[scope][metrics["PR"]]
    except KeyError:
        return None

    base = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    if scope == "U":
        impact = 6.42 * base
    else:
        impact = 7.52 * (base - 0.029) - 3.25 * math.pow(base - 0.02, 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weights["AV"] * weights["AC"] * privileges * weights["UI"]
    total = impact + exploitability
    return _round_up(min(total if scope == "U" else 1.08 * total, 10.0))


def _round_up(value: float) -> float:
    """Round up to one decimal place, without errors from binary fractions"""
    number = round(value * 100000)
    if number % 10000 == 0:
        return number / 100000
    return (number // 10000 + 1) / 10
