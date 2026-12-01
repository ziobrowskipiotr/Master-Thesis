#!/usr/bin/env python3
"""
Weryfikacja pułapek sprzętowych i kompilatorowych (CFI, PAC, BTI) na podstawie
przeglądu deasemblacji konkretnej binarki (zgodność SHA-256, sygnału i PC_OFFSET).
"""

import json
from pathlib import Path
import re

PC_OFFSET_RE = re.compile(r"\[!\] PC_OFFSET:\s*(0x[0-9a-fA-F]+)")


def _parse_hex_offset(value):
    """Zamienia zapis szesnastkowy (np. '0x1234') na liczbę całkowitą."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text.startswith("0x"):
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def load_trap_evidence(filepath):
    """Wczytuje plik JSON z potwierdzonymi adresami pułapek."""
    path = Path(filepath)
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "binaries" in data and isinstance(data["binaries"], dict):
        return data["binaries"]
    if isinstance(data, dict):
        return data
    raise ValueError("Nieprawidlowy format pliku trap_evidence.json")


def confirm_trap(observed, executable, binary_sha256, evidence):
    """
    Sprawdza, czy nieprzypisana awaria (unattributed_crash) pokrywa się co do bajtu
    z potwierdzonym miejscem pułapki w danej wersji binarki ELF.
    """
    result = dict(observed)
    if not evidence or not binary_sha256:
        return result

    # Potwierdzamy wyłącznie awarie powstałe po wyzwoleniu ataku, a nie błędy startu programu
    if result.get("invalid_reason") != "unattributed_crash":
        return result
    if not result.get("attack_triggered"):
        return result

    binaries_map = evidence.get("binaries", evidence) if isinstance(evidence, dict) else {}
    entry = binaries_map.get(executable)
    if not isinstance(entry, dict):
        return result

    expected_sha = str(entry.get("sha256", "")).strip().lower()
    if len(expected_sha) != 64 or expected_sha != str(binary_sha256).strip().lower():
        return result

    stderr = result.get("stderr") or ""
    match = PC_OFFSET_RE.search(stderr)
    if not match:
        return result
    observed_offset = _parse_hex_offset(match.group(1))
    if observed_offset is None:
        return result

    observed_signal = result.get("signal")
    for site in entry.get("sites", []):
        if not isinstance(site, dict):
            continue
        site_offset = _parse_hex_offset(site.get("pc_offset"))
        site_signal = site.get("signal")
        mechanism = site.get("mechanism")
        if (
            site_offset is not None
            and site_offset == observed_offset
            and site_signal == observed_signal
            and mechanism
        ):
            effect_occurred = bool(result.get("effect_occurred"))
            result["valid"] = True
            result["invalid_reason"] = None
            result["detected"] = True
            result["mechanism"] = str(mechanism)
            result["prevented"] = not effect_occurred
            result["status"] = (
                "WYKRYTO PO SKUTKU"
                if effect_occurred
                else "WYKRYTO PRZED ZNACZNIKIEM SKUTKU"
            )
            if site.get("review_note"):
                result["trap_review_note"] = str(site["review_note"])
            return result

    return result
