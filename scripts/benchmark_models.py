#!/usr/bin/env python3
"""
Model narzutu kosztowego i analizy wrażliwości dla mechanizmów bezpieczeństwa ARM64.
Najpierw wylicza koszt dla każdej aplikacji z osobna, a dopiero potem uśrednia wyniki,
dzięki czemu unikamy błędów matematycznych przy skorelowanym narzucie CPU i RAM.
"""

import math
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from benchmark_evaluation import CANONICAL_MECHANISMS, extract_mechanism

KNOWN_MECHANISMS = set(CANONICAL_MECHANISMS)

DEFAULT_WEIGHT_CONFIGS = (
    ("Zrównoważony (50/50)", 0.50, 0.50),
    ("Multicloud AWS/GCP/Azure (69/31)", 0.6891, 0.3109),
    ("Domyślny (75/25)", 0.75, 0.25),
    ("Dominacja CPU (90/10)", 0.90, 0.10),
)


def _is_valid_positive_number(val):
    """Sprawdza, czy wartość jest skończoną liczbą dodatnią."""
    if val is None or isinstance(val, bool):
        return False
    try:
        fval = float(val)
    except (TypeError, ValueError):
        return False
    return math.isfinite(fval) and fval > 0.0


def _validate_weights(cpu_weight, mem_weight):
    """Pilnuje, żeby wagi kosztu były poprawnymi ułamkami sumującymi się do 1.0."""
    if cpu_weight is None or isinstance(cpu_weight, bool):
        raise ValueError("Waga CPU nie moze byc pusta")
    try:
        wt = float(cpu_weight)
    except (TypeError, ValueError) as exc:
        raise ValueError("Nieprawidlowa waga CPU") from exc
    if not math.isfinite(wt) or wt < 0.0 or wt > 1.0:
        raise ValueError("Waga CPU musi nalezec do przedzialu [0, 1]")

    if mem_weight is None:
        wm = 1.0 - wt
    else:
        if isinstance(mem_weight, bool):
            raise ValueError("Nieprawidlowa waga RAM")
        try:
            wm = float(mem_weight)
        except (TypeError, ValueError) as exc:
            raise ValueError("Nieprawidlowa waga RAM") from exc
        if not math.isfinite(wm) or wm < 0.0 or wm > 1.0:
            raise ValueError("Waga RAM musi nalezec do przedzialu [0, 1]")

    if abs((wt + wm) - 1.0) > 1e-6:
        raise ValueError("Suma wag CPU i RAM musi wynosic 1.0")
    return wt, wm


def compute_costs(rows, cpu_weight=0.75, mem_weight=None):
    """
    Wylicza względny narzut czasu (r_T), pamięci (r_M), rozmiaru kodu (r_S)
    oraz łączny mnożnik kosztu chmurowego (C_cloud) dla każdej aplikacji osobno.
    Nie obcina rzeczywistych przyspieszeń (np. z optymalizacji LTO).
    """
    wt, wm = _validate_weights(cpu_weight, mem_weight)

    grouped = {}
    for row in rows:
        grp = row.get("Grupa")
        variant = row.get("Wariant")
        if not grp or not variant:
            raise ValueError("Wiersz pomiarowy musi zawierac pola Grupa oraz Wariant")
        mech = extract_mechanism(variant)
        if mech not in KNOWN_MECHANISMS:
            raise ValueError(f"Nieznany mechanizm: {mech}")

        grp_dict = grouped.setdefault(grp, {})
        if mech in grp_dict:
            raise ValueError(f"Zduplikowany pomiar mechanizmu {mech} w aplikacji {grp}")
        grp_dict[mech] = row

    cost_rows = []
    for grp, mech_map in grouped.items():
        if "base" not in mech_map:
            raise ValueError(f"Brak wariantu base w grupie {grp}")

        base_row = mech_map["base"]
        t_base_raw = base_row.get("Mediana czasu (s)")
        m_base_raw = base_row.get("Mediana RAM (KB)")
        if not _is_valid_positive_number(t_base_raw) or not _is_valid_positive_number(m_base_raw):
            raise ValueError(f"Nieprawidlowe wartosci bazowe (czas lub RAM) w grupie {grp}")

        t_base = float(t_base_raw)
        m_base = float(m_base_raw)
        s_base_raw = base_row.get("Rozmiar .text (B)")
        s_base = float(s_base_raw) if _is_valid_positive_number(s_base_raw) else None

        for mech, row in mech_map.items():
            if mech in ("base", "lto"):
                continue

            t_var_raw = row.get("Mediana czasu (s)")
            m_var_raw = row.get("Mediana RAM (KB)")
            if not _is_valid_positive_number(t_var_raw) or not _is_valid_positive_number(m_var_raw):
                raise ValueError(f"Nieprawidlowy pomiar dla {mech} w grupie {grp}")

            r_t = float(t_var_raw) / t_base
            r_m = float(m_var_raw) / m_base

            s_var_raw = row.get("Rozmiar .text (B)")
            if s_base is not None and _is_valid_positive_number(s_var_raw):
                r_s = float(s_var_raw) / s_base
            else:
                r_s = None

            # W chmurze płacimy za czas pracy vCPU oraz za pamięć zajętą w tym czasie (GB-s)
            c_cloud = wt * r_t + wm * (r_t * r_m)
            omega_pct = (c_cloud - 1.0) * 100.0

            cost_rows.append({
                "Grupa": grp,
                "Mechanizm": mech,
                "r_T": r_t,
                "r_M": r_m,
                "r_S": r_s,
                "C_cloud": c_cloud,
                "Omega_cloud_pct": omega_pct,
            })

    return cost_rows


def aggregate_costs(cost_rows):
    """
    Uśrednia koszty per mechanizm po wcześniej wyliczonych kosztach jednostkowych aplikacji.
    Zapisuje jawnie listę aplikacji, na których dany mechanizm był mierzony.
    """
    by_mech = {}
    seen_pairs = set()

    for row in cost_rows:
        grp = row["Grupa"]
        mech = row["Mechanizm"]
        pair = (grp, mech)
        if pair in seen_pairs:
            raise ValueError(f"Zduplikowany koszt dla pary ({grp}, {mech})")
        seen_pairs.add(pair)
        by_mech.setdefault(mech, []).append(row)

    aggregated = []
    for mech, items in by_mech.items():
        apps = sorted(item["Grupa"] for item in items)
        n = len(items)
        r_t_mean = sum(item["r_T"] for item in items) / n
        r_m_mean = sum(item["r_M"] for item in items) / n
        c_mean = sum(item["C_cloud"] for item in items) / n
        omega_mean = sum(item["Omega_cloud_pct"] for item in items) / n

        if all(item.get("r_S") is not None for item in items):
            r_s_mean = sum(item["r_S"] for item in items) / n
        else:
            r_s_mean = None

        aggregated.append({
            "Mechanizm": mech,
            "application_set": ";".join(apps),
            "application_count": n,
            "r_T": r_t_mean,
            "r_M": r_m_mean,
            "r_S": r_s_mean,
            "C_cloud": c_mean,
            "Omega_cloud_pct": omega_mean,
        })

    return aggregated


def sensitivity_analysis(
    cost_rows,
    score_rows,
    weight_configs=None,
    score_field="S_sys_prod (%)",
):
    """
    Sprawdza, jak zmienia się ocena opłacalności mechanizmów przy różnych proporcjach
    cenowych między CPU a pamięcią RAM oraz dla liniowej i kwadratowej wagi bezpieczeństwa.
    """
    configs = DEFAULT_WEIGHT_CONFIGS if weight_configs is None else weight_configs
    validated_configs = []
    for cfg in configs:
        if len(cfg) != 3:
            raise ValueError("Kazda konfiguracja wag musi miec postac (nazwa, waga_cpu, waga_ram)")
        name, wt_raw, wm_raw = cfg
        wt, wm = _validate_weights(wt_raw, wm_raw)
        validated_configs.append((name, wt, wm))

    # Grupujemy surowe narzuty per mechanizm, żeby dla każdej pary wag liczyć C_cloud per aplikacja
    costs_by_mech = {}
    seen_pairs = set()
    for row in cost_rows:
        pair = (row["Grupa"], row["Mechanizm"])
        if pair in seen_pairs:
            raise ValueError(f"Zduplikowany wiersz kosztu dla {pair}")
        seen_pairs.add(pair)
        costs_by_mech.setdefault(row["Mechanizm"], []).append(row)

    results = []
    for cfg_name, wt, wm in validated_configs:
        for s_row in score_rows:
            mech = s_row.get("Mechanizm")
            raw_score = s_row.get(score_field)
            if raw_score is None or isinstance(raw_score, bool):
                continue
            try:
                score_pct = float(raw_score)
            except (TypeError, ValueError):
                continue
            if not math.isfinite(score_pct):
                continue

            mech_items = costs_by_mech.get(mech)
            if not mech_items:
                continue

            per_app_costs = [
                wt * item["r_T"] + wm * (item["r_T"] * item["r_M"])
                for item in mech_items
            ]
            c_custom = sum(per_app_costs) / len(per_app_costs)
            if c_custom <= 0.0:
                continue

            s_frac = score_pct / 100.0
            pps_lin = (s_frac / c_custom) * 100.0
            pps_quad = ((s_frac ** 2) / c_custom) * 100.0

            results.append({
                "Konfiguracja": cfg_name,
                "Waga_CPU": wt,
                "Waga_RAM": wm,
                "Mechanizm": mech,
                "Pole_Skutecznosci": score_field,
                "C_cloud": c_custom,
                "PPS_Liniowy": pps_lin,
                "PPS_Kwadratowy": pps_quad,
            })

    return results
