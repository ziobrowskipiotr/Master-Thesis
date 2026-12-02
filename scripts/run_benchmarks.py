#!/usr/bin/env python3
"""
Główny skrypt uruchamiający pomiary wydajności i skuteczności zabezpieczeń ARM64.
Obsługuje zarówno pełne środowisko z MTE (np. QEMU lub sprzęt z MTE), jak i maszyny
chmurowe ARMv9 bez MTE (AWS Graviton4, Azure Cobalt, Google Cloud Axion).
"""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import statistics
import subprocess
import sys
import uuid
import warnings

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from benchmark_evaluation import (
    build_runtime_env,
    extract_mechanism,
    is_foreign_glibc_detection,
    run_efficacy_test,
    variant_sort_key,
)
from benchmark_models import (
    aggregate_costs,
    compute_costs,
    sensitivity_analysis,
)
import generate_datasets
from trap_evidence import load_trap_evidence
from author_metrics import (
    average_multicloud_weights,
    build_incidence_table_rows,
    compute_author_metrics,
    compute_cross_validation_matrix,
    compute_parameter_sensitivity,
    plot_validation_charts,
    scan_system_elf_binaries,
    validate_metrics_against_practice,
)

ROOT = SCRIPT_DIR.parent

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(line_buffering=True)

warnings.filterwarnings("ignore", message=".*Tight layout not applied.*")
warnings.filterwarnings("ignore", category=UserWarning)

PROFILE_DEFAULTS = {
    "smoke": {"runs": 1, "warmup": 0, "dataset": "small"},
    "quick": {"runs": 5, "warmup": 1, "dataset": "small"},
    "standard": {"runs": 30, "warmup": 3, "dataset": "small"},
    "full": {"runs": 30, "warmup": 3, "dataset": "large"},
    "thesis": {"runs": 50, "warmup": 3, "dataset": "large"},
}


def wilson_score_interval(successes, total, confidence=0.95):
    """
    Liczy przedział ufności Wilsona dla pojedynczego scenariusza.
    Jeśli nie ma ani jednej ważnej próby (total <= 0), zwraca (None, None), a nie zera.
    """
    if total is None or total <= 0:
        return (None, None)
    if not (0.0 < float(confidence) < 1.0):
        raise ValueError("Poziom ufnosci musi nalezec do przedzialu (0, 1)")
    z = statistics.NormalDist().inv_cdf(0.5 + float(confidence) / 2.0)
    p = float(successes) / float(total)
    denom = 1.0 + (z ** 2) / total
    center = (p + (z ** 2) / (2.0 * total)) / denom
    radicand = (p * (1.0 - p) / total) + ((z ** 2) / (4.0 * (total ** 2)))
    spread = (z * math.sqrt(max(0.0, radicand))) / denom
    lower = max(0.0, center - spread) * 100.0
    upper = min(1.0, center + spread) * 100.0
    return (round(lower, 1), round(upper, 1))


def workloads(dataset_name="small", root_dir=None):
    """Zwraca słowniki aplikacji wydajnościowych, scenariuszy ataków oraz ich klas."""
    base_root = Path(root_dir) if root_dir is not None else ROOT
    data_dir = base_root / "data"

    dataset_perf = str(data_dir / f"dataset_{dataset_name}.bin")
    dataset_p1 = str(data_dir / "dataset_p1_malicious.bin")
    dataset_p2 = str(data_dir / "dataset_p2_malicious.bin")
    dataset_p3 = str(data_dir / "dataset_p3_malicious.bin")
    dataset_p4 = str(data_dir / "dataset_p4_malicious.bin")
    dataset_p5 = str(data_dir / "dataset_p5_malicious.bin")
    dataset_p6 = str(data_dir / "dataset_p6_malicious.bin")

    perf_apps = {
        "Parser": (
            [
                "parser_P0_base",
                "parser_P0_canary",
                "parser_P0_cfi_pac_bti",
                "parser_P0_scudo",
                "parser_P0_mte_async",
                "parser_P0_mte_sync",
                "parser_P0_cfi_pac_bti_mte",
                "parser_P0_cfi_pac_bti_mte_fortify_bounds",
                "parser_P0_hwasan",
                "parser_P0_asan",
            ],
            dataset_perf,
        ),
        "KV_Store": (
            [
                "kv_M0_base",
                "kv_M0_canary",
                "kv_M0_cfi_pac_bti",
                "kv_M0_scudo",
                "kv_M0_mte_async",
                "kv_M0_mte_sync",
                "kv_M0_cfi_pac_bti_mte",
                "kv_M0_cfi_pac_bti_mte_fortify_bounds",
                "kv_M0_hwasan",
                "kv_M0_asan",
            ],
            10000,
        ),
        "Dispatcher": (
            [
                "disp_D0_base",
                "disp_D0_canary",
                "disp_D0_lto",
                "disp_D0_cfi",
                "disp_D0_pac",
                "disp_D0_bti",
                "disp_D0_pac_bti",
                "disp_D0_cfi_pac_bti",
                "disp_D0_cfi_pac_bti_mte",
                "disp_D0_cfi_pac_bti_mte_fortify_bounds",
                "disp_D0_asan",
            ],
            5000000,
        ),
    }

    efficacy_apps = {
        # Błędy przestrzenne pamięci w parserze (Spatial)
        "P1_heap_overflow": (
            [
                "parser_P1_base",
                "parser_P1_asan",
                "parser_P1_hwasan",
                "parser_P1_mte_sync",
                "parser_P1_mte_async",
                "parser_P1_canary",
                "parser_P1_scudo",
                "parser_P1_cfi_pac_bti_mte",
                "parser_P1_cfi_pac_bti_mte_fortify_bounds",
            ],
            dataset_p1,
        ),
        "P2_stack_overflow": (
            [
                "parser_P2_base",
                "parser_P2_asan",
                "parser_P2_hwasan",
                "parser_P2_mte_sync",
                "parser_P2_mte_async",
                "parser_P2_canary",
                "parser_P2_cfi_pac_bti_mte",
                "parser_P2_cfi_pac_bti_mte_fortify_bounds",
            ],
            dataset_p2,
        ),
        "P3_global_overflow": (
            [
                "parser_P3_base",
                "parser_P3_asan",
                "parser_P3_hwasan",
                "parser_P3_mte_sync",
                "parser_P3_mte_async",
                "parser_P3_canary",
                "parser_P3_scudo",
                "parser_P3_cfi_pac_bti_mte",
                "parser_P3_cfi_pac_bti_mte_fortify_bounds",
            ],
            dataset_p3,
        ),
        "P4_heap_oob_read": (
            [
                "parser_P4_base",
                "parser_P4_asan",
                "parser_P4_hwasan",
                "parser_P4_mte_sync",
                "parser_P4_mte_async",
                "parser_P4_canary",
                "parser_P4_scudo",
                "parser_P4_cfi_pac_bti_mte",
                "parser_P4_cfi_pac_bti_mte_fortify_bounds",
            ],
            dataset_p4,
        ),
        "P5_subgranule_overflow": (
            [
                "parser_P5_base",
                "parser_P5_asan",
                "parser_P5_hwasan",
                "parser_P5_mte_sync",
                "parser_P5_mte_async",
                "parser_P5_canary",
                "parser_P5_scudo",
                "parser_P5_cfi_pac_bti_mte",
                "parser_P5_cfi_pac_bti_mte_fortify_bounds",
            ],
            dataset_p5,
        ),
        "P6_stack_dop": (
            [
                "parser_P6_base",
                "parser_P6_asan",
                "parser_P6_hwasan",
                "parser_P6_mte_sync",
                "parser_P6_mte_async",
                "parser_P6_canary",
                "parser_P6_cfi_pac_bti_mte",
                "parser_P6_cfi_pac_bti_mte_fortify_bounds",
            ],
            dataset_p6,
        ),
        # Błędy czasowe pamięci w magazynie KV (Temporal)
        "M1_use_after_free": (
            [
                "kv_M1_base",
                "kv_M1_asan",
                "kv_M1_hwasan",
                "kv_M1_mte_sync",
                "kv_M1_mte_async",
                "kv_M1_scudo",
                "kv_M1_canary",
                "kv_M1_cfi_pac_bti_mte",
                "kv_M1_cfi_pac_bti_mte_fortify_bounds",
            ],
            500,
        ),
        "M2_double_free": (
            [
                "kv_M2_base",
                "kv_M2_asan",
                "kv_M2_hwasan",
                "kv_M2_scudo",
                "kv_M2_mte_sync",
                "kv_M2_mte_async",
                "kv_M2_canary",
                "kv_M2_cfi_pac_bti_mte",
                "kv_M2_cfi_pac_bti_mte_fortify_bounds",
            ],
            500,
        ),
        "M3_stack_use_after_scope": (
            [
                "kv_M3_base",
                "kv_M3_asan",
                "kv_M3_hwasan",
                "kv_M3_scudo",
                "kv_M3_mte_sync",
                "kv_M3_mte_async",
                "kv_M3_canary",
                "kv_M3_cfi_pac_bti_mte",
                "kv_M3_cfi_pac_bti_mte_fortify_bounds",
            ],
            500,
        ),
        # Błędy przepływu sterowania w dispatcherze (Control Flow)
        "D1_stack_smash": (
            [
                "disp_D1_base",
                "disp_D1_pac",
                "disp_D1_bti",
                "disp_D1_pac_bti",
                "disp_D1_canary",
                "disp_D1_mte_async",
                "disp_D1_mte_sync",
                "disp_D1_cfi_pac_bti",
                "disp_D1_cfi_pac_bti_mte",
                "disp_D1_cfi_pac_bti_mte_fortify_bounds",
                "disp_D1_hwasan",
                "disp_D1_asan",
            ],
            1,
        ),
        "D2_indirect_call_hijack": (
            [
                "disp_D2_base",
                "disp_D2_lto",
                "disp_D2_cfi",
                "disp_D2_bti",
                "disp_D2_pac_bti",
                "disp_D2_cfi_pac_bti",
                "disp_D2_cfi_pac_bti_mte",
                "disp_D2_cfi_pac_bti_mte_fortify_bounds",
            ],
            1,
        ),
        "D2_bypass_cfi": (
            [
                "disp_D2_bypass_base",
                "disp_D2_bypass_lto",
                "disp_D2_bypass_cfi",
                "disp_D2_bypass_cfi_pac_bti",
                "disp_D2_bypass_cfi_pac_bti_mte",
                "disp_D2_bypass_cfi_pac_bti_mte_fortify_bounds",
            ],
            1,
        ),
        "D3_vtable_hijack": (
            [
                "disp_D3_base",
                "disp_D3_lto",
                "disp_D3_cfi",
                "disp_D3_cfi_pac_bti",
                "disp_D3_cfi_pac_bti_mte",
                "disp_D3_cfi_pac_bti_mte_fortify_bounds",
            ],
            1,
        ),
        "D4_bti_landing": (
            [
                "disp_D4_base",
                "disp_D4_pac",
                "disp_D4_bti",
                "disp_D4_pac_bti",
                "disp_D4_cfi",
                "disp_D4_lto",
                "disp_D4_cfi_pac_bti",
                "disp_D4_cfi_pac_bti_mte",
                "disp_D4_cfi_pac_bti_mte_fortify_bounds",
            ],
            1,
        ),
    }

    attack_classes = {
        "P1_heap_overflow": "Spatial (pamiec)",
        "P2_stack_overflow": "Spatial (pamiec)",
        "P3_global_overflow": "Spatial (pamiec)",
        "P4_heap_oob_read": "Spatial (pamiec)",
        "P5_subgranule_overflow": "Spatial (pamiec)",
        "P6_stack_dop": "Spatial (pamiec)",
        "M1_use_after_free": "Temporal (pamiec)",
        "M2_double_free": "Temporal (pamiec)",
        "M3_stack_use_after_scope": "Temporal (pamiec)",
        "D1_stack_smash": "Control Flow",
        "D2_indirect_call_hijack": "Control Flow",
        "D2_bypass_cfi": "Control Flow (CFI Bypass)",
        "D3_vtable_hijack": "Control Flow",
        "D4_bti_landing": "Control Flow",
    }

    return perf_apps, efficacy_apps, attack_classes


def get_binary_metrics(executable, build_dir=None):
    """Pobiera rozmiar sekcji kodu .text (przez readelf) oraz całkowity rozmiar pliku ELF."""
    bdir = Path(build_dir) if build_dir is not None else (ROOT / "build")
    bin_path = bdir / executable
    text_size = None
    total_size = None

    try:
        if bin_path.is_file():
            total_size = bin_path.stat().st_size
    except OSError:
        pass

    if total_size is not None:
        try:
            res = subprocess.run(
                ["readelf", "-WS", str(bin_path)],
                capture_output=True,
                text=True,
                check=True,
            )
            for line in res.stdout.splitlines():
                if ".text" in line:
                    parts = line.split()
                    try:
                        idx = parts.index(".text")
                        text_size = int(parts[idx + 4], 16)
                        break
                    except (ValueError, IndexError):
                        pass
        except Exception:
            pass

    return text_size, total_size


def _find_gnu_time():
    """Szuka programu GNU time (/usr/bin/time), który raportuje szczytowe zużycie pamięci RSS."""
    if Path("/usr/bin/time").is_file():
        return "/usr/bin/time"
    return shutil.which("time") or "/usr/bin/time"


def run_performance_test(executable, dataset_or_iters, args=None, build_dir=None, timeout=180):
    """
    Uruchamia pojedynczy pomiar wydajności.
    Wymaga poprawnego kodu wyjścia (0), obecności wewnętrznego licznika czasu
    oraz odczytu szczytowego zużycia pamięci RAM (Maximum resident set size).
    """
    extra_args = list(args) if args else []
    bdir = Path(build_dir) if build_dir is not None else (ROOT / "build")
    bin_path = bdir / executable

    cmd = [_find_gnu_time(), "-v", str(bin_path)]
    if dataset_or_iters is not None:
        cmd.append(str(dataset_or_iters))
    cmd.extend(str(a) for a in extra_args)

    env = build_runtime_env(executable)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        return {
            "Wariant": executable,
            "ReturnCode": None,
            "Error": True,
            "Unsupported": False,
            "Stderr": f"timeout ({timeout}s): {exc.stderr or ''}",
        }
    except Exception as exc:
        return {
            "Wariant": executable,
            "ReturnCode": None,
            "Error": True,
            "Unsupported": False,
            "Stderr": str(exc),
        }

    stdout = result.stdout or ""
    stderr = result.stderr or ""
    ret = result.returncode

    # Kod 78 oznacza, że dany procesor nie obsługuje wymaganego rozszerzenia (np. brak MTE w chmurze)
    unsupported = (ret == 78) or ("[SECURITY_INIT_ERROR]" in stderr)
    if ret != 0:
        return {
            "Wariant": executable,
            "ReturnCode": ret,
            "Error": True,
            "Unsupported": unsupported,
            "Stderr": stderr,
            "Stdout": stdout,
        }

    internal_time_ns = 0
    alloc_time_ns = 0
    proc_time_ns = 0
    clean_time_ns = 0
    found_timing = False

    for line in stdout.splitlines():
        if "Czas_" in line and "_ns:" in line:
            match = re.search(r"(\d+)\s*$", line)
            if match:
                val = int(match.group(1))
                found_timing = True
                internal_time_ns += val
                if "Czas_Alokacji_ns" in line:
                    alloc_time_ns = val
                elif "Czas_Przetwarzania_ns" in line:
                    proc_time_ns = val
                elif "Czas_Sprzatania_ns" in line:
                    clean_time_ns = val

    rss_match = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr)
    rss_kb = int(rss_match.group(1)) if rss_match else 0

    if not found_timing or internal_time_ns <= 0 or rss_kb <= 0:
        return {
            "Wariant": executable,
            "ReturnCode": ret,
            "Error": True,
            "Unsupported": False,
            "Stderr": stderr,
            "Stdout": stdout,
        }

    return {
        "Wariant": executable,
        "ReturnCode": ret,
        "Czas Wewnętrzny (s)": internal_time_ns / 1_000_000_000.0,
        "Czas Przetwarzania (s)": (proc_time_ns if proc_time_ns > 0 else internal_time_ns) / 1_000_000_000.0,
        "Czas Alokacji (s)": alloc_time_ns / 1_000_000_000.0,
        "Czas Sprzatania (s)": clean_time_ns / 1_000_000_000.0,
        "RAM (KB)": rss_kb,
        "Error": False,
        "Unsupported": False,
    }


def _iqr(values):
    """Wylicza rozstęp międzykwartylowy (Q3 - Q1) bez konieczności używania ciężkich bibliotek."""
    if len(values) < 2:
        return 0.0
    sorted_vals = sorted(values)
    n = len(sorted_vals)
    q1 = statistics.median(sorted_vals[: n // 2])
    q3 = statistics.median(sorted_vals[(n + 1) // 2 :])
    return float(q3 - q1)


def performance_summary(rows, binary_metrics, expected_runs):
    """
    Buduje podsumowanie statystyczne (mediany, średnie, odchylenia, narzuty względem base i LTO)
    oraz jawnie oznacza, czy udało się zebrać komplet zaplanowanych powtórzeń.
    """
    bin_map = {
        m["Wariant"]: (m.get("Rozmiar .text (B)"), m.get("Rozmiar binarki (B)"))
        for m in (binary_metrics or [])
    }

    by_group = {}
    for r in rows:
        if r.get("Error"):
            continue
        by_group.setdefault(r["Grupa"], {}).setdefault(r["Wariant"], []).append(r)

    summary_rows = []
    for grp, var_dict in by_group.items():
        base_variants = [v for v in var_dict if extract_mechanism(v) == "base"]
        lto_variants = [v for v in var_dict if extract_mechanism(v) == "lto"]

        base_rows = var_dict[base_variants[0]] if base_variants else []
        lto_rows = var_dict[lto_variants[0]] if lto_variants else []

        base_time = statistics.median(x["Czas Wewnętrzny (s)"] for x in base_rows) if base_rows else None
        base_proc = statistics.median(x["Czas Przetwarzania (s)"] for x in base_rows) if base_rows else None
        base_ram = statistics.median(x["RAM (KB)"] for x in base_rows) if base_rows else None
        lto_time = statistics.median(x["Czas Wewnętrzny (s)"] for x in lto_rows) if lto_rows else None

        base_text = None
        if base_variants and base_variants[0] in bin_map:
            base_text = bin_map[base_variants[0]][0]

        for var in sorted(var_dict.keys(), key=variant_sort_key):
            v_rows = var_dict[var]
            times = [float(x["Czas Wewnętrzny (s)"]) for x in v_rows]
            procs = [float(x["Czas Przetwarzania (s)"]) for x in v_rows]
            allocs = [float(x["Czas Alokacji (s)"]) for x in v_rows]
            cleans = [float(x["Czas Sprzatania (s)"]) for x in v_rows]
            rams = [float(x["RAM (KB)"]) for x in v_rows]

            med_time = statistics.median(times)
            med_proc = statistics.median(procs)
            med_alloc = statistics.median(allocs)
            med_clean = statistics.median(cleans)
            mean_time = statistics.mean(times)
            std_time = statistics.stdev(times) if len(times) > 1 else 0.0
            iqr_time = _iqr(times)
            med_ram = statistics.median(rams)

            time_overhead = (
                round(((med_time - base_time) / base_time) * 100.0, 2)
                if base_time and base_time > 0
                else None
            )
            proc_overhead = (
                round(((med_proc - base_proc) / base_proc) * 100.0, 2)
                if base_proc and base_proc > 0
                else None
            )
            ram_overhead = (
                round(((med_ram - base_ram) / base_ram) * 100.0, 2)
                if base_ram and base_ram > 0
                else None
            )

            mech = extract_mechanism(var)
            if lto_time and lto_time > 0 and ("cfi" in mech or mech == "lto"):
                lto_overhead = round(((med_time - lto_time) / lto_time) * 100.0, 2)
            else:
                lto_overhead = None

            text_size, total_size = bin_map.get(var, (None, None))
            if text_size and base_text and base_text > 0:
                text_overhead = round(((text_size - base_text) / base_text) * 100.0, 2)
            else:
                text_overhead = None

            summary_rows.append({
                "Grupa": grp,
                "Wariant": var,
                "Mechanizm": mech,
                "Udane_Pomiary": len(v_rows),
                "Oczekiwane_Pomiary": expected_runs,
                "Kompletne": len(v_rows) == expected_runs,
                "Mediana czasu (s)": round(med_time, 6),
                "Mediana przetwarzania (s)": round(med_proc, 6),
                "Narzut przetwarzania (%)": proc_overhead,
                "Mediana alokacji (s)": round(med_alloc, 6),
                "Mediana sprzątania (s)": round(med_clean, 6),
                "Średnia czasu (s)": round(mean_time, 6),
                "Odch. std. czasu (s)": round(std_time, 6),
                "IQR czasu (s)": round(iqr_time, 6),
                "Narzut czasowy (%)": time_overhead,
                "Narzut vs LTO (%)": lto_overhead,
                "Mediana RAM (KB)": int(round(med_ram)),
                "Narzut RAM (%)": ram_overhead,
                "Rozmiar .text (B)": text_size,
                "Rozmiar binarki (B)": total_size,
                "Narzut .text (%)": text_overhead,
            })

    return summary_rows


def make_scores(efficacy_rows, cost_rows, attack_classes):
    """
    Buduje przejrzyste zestawienie diagnostycznych wskaźników skuteczności i kosztu (FTS / PPS).
    Nie dopisuje sztucznych zer tam, gdzie dany scenariusz nie był testowany lub był nieważny,
    ani nie obcina zmierzonej detekcji arbitralnymi mnożnikami.
    """
    canonical_attacks = [a for a in attack_classes.keys() if a != "D2_bypass_cfi"]
    total_canonical = len(canonical_attacks)

    agg_costs = {row["Mechanizm"]: row for row in aggregate_costs(cost_rows)} if cost_rows else {}

    by_mech = {}
    for row in efficacy_rows:
        atk = row.get("Atak")
        if atk == "D2_bypass_cfi" or atk not in attack_classes:
            continue
        mech = row.get("Mechanizm") or extract_mechanism(row.get("Wariant", ""))
        if mech in ("base", "lto"):
            continue
        by_mech.setdefault(mech, {})[atk] = row

    eps = 0.05
    score_rows = []
    for mech in sorted(by_mech.keys(), key=variant_sort_key):
        atk_map = by_mech[mech]
        valid_det_rates = {}
        valid_prev_rates = {}
        for atk, row in atk_map.items():
            n_valid = int(row.get("Liczba_Prob") or 0)
            if n_valid > 0:
                if is_foreign_glibc_detection(row):
                    valid_det_rates[atk] = 0.0
                    valid_prev_rates[atk] = 0.0
                else:
                    n_det = int(row.get("Wykryte_Proby", row.get("Zablokowane_Proby", 0)) or 0)
                    raw_prev = row.get("Prewencja_Potwierdzona_Proby")
                    n_prev = int(raw_prev) if raw_prev is not None and raw_prev != "" else n_det
                    valid_det_rates[atk] = n_det / float(n_valid)
                    valid_prev_rates[atk] = n_prev / float(n_valid)

        tested_count = len(valid_det_rates)
        coverage_pct = (tested_count / float(total_canonical) * 100.0) if total_canonical > 0 else 0.0

        def _shifted_geom_pct(rate_map, scenarios):
            by_cls = {}
            for atk_item in scenarios:
                by_cls.setdefault(attack_classes[atk_item], []).append(rate_map[atk_item])
            cls_means = [sum(vals) / len(vals) for vals in by_cls.values()]
            geom = (math.prod(eps + m for m in cls_means) ** (1.0 / len(cls_means))) - eps
            return max(0.0, geom * 100.0)

        if tested_count > 0:
            det_tested_pct = (sum(valid_det_rates.values()) / tested_count) * 100.0
            tested_atks = list(valid_det_rates.keys())
            s_dom_test_pct = _shifted_geom_pct(valid_det_rates, tested_atks)
            s_dom_prod_pct = _shifted_geom_pct(valid_prev_rates, tested_atks)
        else:
            det_tested_pct = None
            s_dom_test_pct = None
            s_dom_prod_pct = None

        # Pełny indeks systemowy (S_sys_test / S_sys_prod) jest wyliczany tylko wtedy, gdy mamy ważne pomiary
        # dla całego zestawu kanonicznych scenariuszy (nigdy nie podstawiamy zera za brak pomiaru!)
        if total_canonical > 0 and tested_count == total_canonical:
            s_sys_test_pct = _shifted_geom_pct(valid_det_rates, canonical_attacks)
            s_sys_prod_pct = _shifted_geom_pct(valid_prev_rates, canonical_attacks)
        else:
            s_sys_test_pct = None
            s_sys_prod_pct = None

        c_info = agg_costs.get(mech)
        c_cloud = c_info["C_cloud"] if c_info else None
        omega_pct = c_info["Omega_cloud_pct"] if c_info else None
        app_set = c_info["application_set"] if c_info else ""

        if c_cloud and c_cloud > 0 and s_dom_test_pct is not None and s_dom_prod_pct is not None:
            fts_dom = ((s_dom_test_pct / 100.0) / c_cloud) * 100.0
            pps_dom = (((s_dom_prod_pct / 100.0) ** 2) / c_cloud) * 100.0
        else:
            fts_dom = None
            pps_dom = None

        if c_cloud and c_cloud > 0 and s_sys_test_pct is not None and s_sys_prod_pct is not None:
            fts_sys = ((s_sys_test_pct / 100.0) / c_cloud) * 100.0
            pps_sys = (((s_sys_prod_pct / 100.0) ** 2) / c_cloud) * 100.0
        else:
            fts_sys = None
            pps_sys = None

        score_rows.append({
            "Mechanizm": mech,
            "Zestaw_Aplikacji_Kosztu": app_set,
            "Scenariusze_Wazne": tested_count,
            "Scenariusze_Kanoniczne": total_canonical,
            "Pokrycie_pakietu (%)": round(coverage_pct, 1),
            "Detekcja_testowane_scenariusze (%)": round(det_tested_pct, 1) if det_tested_pct is not None else None,
            "C_cloud (mnoznik)": round(c_cloud, 4) if c_cloud is not None else None,
            "Narzut_Chmurowy (%)": round(omega_pct, 2) if omega_pct is not None else None,
            "S_dom_test (%)": round(s_dom_test_pct, 1) if s_dom_test_pct is not None else None,
            "S_dom_prod (%)": round(s_dom_prod_pct, 1) if s_dom_prod_pct is not None else None,
            "S_sys_test (%)": round(s_sys_test_pct, 1) if s_sys_test_pct is not None else None,
            "S_sys_prod (%)": round(s_sys_prod_pct, 1) if s_sys_prod_pct is not None else None,
            "FTS_Domena (pkt)": round(fts_dom, 1) if fts_dom is not None else None,
            "PPS_Domena (pkt)": round(pps_dom, 1) if pps_dom is not None else None,
            "FTS_System (pkt)": round(fts_sys, 1) if fts_sys is not None else None,
            "PPS_System (pkt)": round(pps_sys, 1) if pps_sys is not None else None,
        })

    return score_rows


def _write_csv(filepath, rows, fieldnames=None):
    """Zapisuje listę słowników do pliku CSV przy użyciu biblioteki standardowej."""
    path = Path(filepath)
    if not rows and not fieldnames:
        return
    if fieldnames is None:
        fieldnames = list(rows[0].keys())
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            clean = {k: ("" if row.get(k) is None else row.get(k)) for k in fieldnames}
            writer.writerow(clean)


def _read_csv_dicts(filepath):
    """Wczytuje plik CSV jako listę słowników."""
    path = Path(filepath)
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def gather_environment_metadata(run_id, args, note=None):
    """Zbiera informacje o procesorze, jądrze, kompilatorze i opcjach uruchomienia."""
    meta = {
        "schema_version": 2,
        "run_id": run_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "host_architecture": platform.machine(),
        "platform": platform.platform(),
        "processor": platform.processor(),
        "python_version": platform.python_version(),
        "profile": args.profile,
        "seed": args.seed,
        "shuffle": bool(args.shuffle),
        "environment_note": note or "",
    }
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
        features = [
            line.strip()
            for line in cpuinfo.splitlines()
            if any(k in line for k in ("Features", "model name", "CPU part", "CPU implementer"))
        ]
        meta["cpuinfo_summary"] = features[:8]
        meta["cpu_has_mte"] = any(
            "mte" in line.split()
            for line in cpuinfo.splitlines()
            if "Features" in line
        )
        cpu_low = cpuinfo.lower()
        meta["is_emulated_cpu"] = (
            "qemu" in (note or "").lower()
            or ("0x00" in cpu_low and "0x051" in cpu_low)
        )
    except OSError:
        meta["cpuinfo_summary"] = []
        meta["cpu_has_mte"] = None
        meta["is_emulated_cpu"] = "qemu" in (note or "").lower()

    for tool_name, cmd in (
        ("clang_version", ["clang", "--version"]),
        ("cmake_version", ["cmake", "--version"]),
        ("lld_version", ["ld.lld", "--version"]),
    ):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()
            meta[tool_name] = out[0] if out else "Unknown"
        except Exception:
            meta[tool_name] = "Unknown"

    return meta


def build_project_binaries(root_dir):
    """Kompiluje wszystkie binarki C/C++ przy pomocy CMake oraz Ninja (lub Make)."""
    resolved_root = Path(root_dir).resolve()
    build_dir = resolved_root / "build"
    cache_file = build_dir / "CMakeCache.txt"

    if cache_file.is_file():
        try:
            cache_txt = cache_file.read_text(encoding="utf-8", errors="replace")
            stale_generator = "CMAKE_GENERATOR:INTERNAL=Unix Makefiles" in cache_txt and bool(shutil.which("ninja"))
            home_match = re.search(r"^CMAKE_HOME_DIRECTORY:INTERNAL=(.+)$", cache_txt, re.MULTILINE)
            stale_source_dir = (
                home_match is not None
                and Path(home_match.group(1).strip()).resolve() != resolved_root
            )
            if stale_generator or stale_source_dir:
                cache_file.unlink(missing_ok=True)
                (build_dir / "build.ninja").unlink(missing_ok=True)
                (build_dir / "Makefile").unlink(missing_ok=True)
                shutil.rmtree(build_dir / "CMakeFiles", ignore_errors=True)
        except OSError:
            pass

    jobs = str(max(2, min(os.cpu_count() or 4, 8)))
    if shutil.which("ninja"):
        if not (build_dir / "build.ninja").is_file():
            subprocess.run(["cmake", "-S", str(resolved_root), "-B", str(build_dir), "-G", "Ninja"], check=True)
        subprocess.run(["ninja", "-C", str(build_dir), f"-j{jobs}"], check=True)
    else:
        subprocess.run(["cmake", "-S", str(resolved_root), "-B", str(build_dir)], check=True)
        subprocess.run(["cmake", "--build", str(build_dir), f"-j{jobs}"], check=True)


def plot_results(output_dir):
    """
    Generuje czytelne wykresy PNG wyłącznie na podstawie zapisanych wcześniej plików CSV.
    Jeśli w systemie nie ma matplotlib, funkcja spokojnie kończy pracę bez błędu.
    """
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("  [INFO] Brak biblioteki matplotlib - pominieto rysowanie wykresow PNG.")
        return

    out = Path(output_dir)
    plt.rcParams["axes.grid"] = True
    plt.rcParams["grid.alpha"] = 0.3

    # 1. Wykresy rozmiaru sekcji .text oraz narzutów wydajnościowych
    perf_raw = _read_csv_dicts(out / "benchmark_performance_data.csv")
    perf_sum = _read_csv_dicts(out / "benchmark_summary.csv")

    if perf_raw:
        by_grp = {}
        for r in perf_raw:
            try:
                t_val = float(r["Czas Wewnętrzny (s)"])
                m_val = float(r["RAM (KB)"])
            except (KeyError, TypeError, ValueError):
                continue
            by_grp.setdefault(r["Grupa"], {}).setdefault(r["Wariant"], []).append((t_val, m_val))

        for grp, var_map in by_grp.items():
            ordered_vars = sorted(var_map.keys(), key=variant_sort_key)
            if not ordered_vars:
                continue

            time_series = [[x[0] for x in var_map[v]] for v in ordered_vars]
            ram_series = [[x[1] for x in var_map[v]] for v in ordered_vars]

            meds = [statistics.median(s) for s in time_series if s]
            ratio = (max(meds) / max(min(meds), 1e-6)) if meds else 1.0

            tick_positions = list(range(1, len(ordered_vars) + 1))
            if ratio > 8.0:
                fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))
                ax1.boxplot(time_series)
                ax1.set_xticks(tick_positions)
                ax1.set_xticklabels(ordered_vars)
                ax1.set_title(f"Czas wykonania (skala liniowa) - {grp}", fontweight="bold")
                ax1.set_ylabel("Czas wewnetrzny (s)")
                ax1.tick_params(axis="x", rotation=28)

                ax2.boxplot(time_series)
                ax2.set_xticks(tick_positions)
                ax2.set_xticklabels(ordered_vars)
                ax2.set_yscale("log")
                ax2.set_title(f"Czas wykonania (skala log) - {grp}", fontweight="bold")
                ax2.set_ylabel("Czas wewnetrzny (s, skala log)")
                ax2.tick_params(axis="x", rotation=28)
                fig.tight_layout()
                fig.savefig(out / f"benchmark_time_{grp}.png", dpi=300)
                plt.close(fig)
            else:
                fig, ax = plt.subplots(figsize=(11, 5.5))
                ax.boxplot(time_series)
                ax.set_xticks(tick_positions)
                ax.set_xticklabels(ordered_vars)
                ax.set_title(f"Czas wykonania - {grp}", fontweight="bold")
                ax.set_ylabel("Czas wewnetrzny (s)")
                ax.tick_params(axis="x", rotation=28)
                fig.tight_layout()
                fig.savefig(out / f"benchmark_time_{grp}.png", dpi=300)
                plt.close(fig)

            fig, ax = plt.subplots(figsize=(11, 5.5))
            ax.boxplot(ram_series)
            ax.set_xticks(tick_positions)
            ax.set_xticklabels(ordered_vars)
            ax.set_title(f"Zuzycie pamieci RAM (Peak RSS) - {grp}", fontweight="bold")
            ax.set_ylabel("Peak RSS (KB)")
            ax.tick_params(axis="x", rotation=28)
            fig.tight_layout()
            fig.savefig(out / f"benchmark_ram_{grp}.png", dpi=300)
            plt.close(fig)

    if perf_sum:
        sum_by_grp = {}
        for r in perf_sum:
            sum_by_grp.setdefault(r["Grupa"], []).append(r)

        for grp, rows in sum_by_grp.items():
            valid_rows = [
                r for r in rows
                if r.get("Narzut czasowy (%)") not in ("", None)
                and r.get("Narzut RAM (%)") not in ("", None)
            ]
            valid_rows.sort(key=lambda r: variant_sort_key(r["Wariant"]), reverse=True)
            if not valid_rows:
                continue

            labels = [r["Wariant"] for r in valid_rows]
            t_over = [float(r["Narzut czasowy (%)"]) for r in valid_rows]
            m_over = [float(r["Narzut RAM (%)"]) for r in valid_rows]

            fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))
            c1 = ["#2ecc71" if abs(v) <= 5 else "#f39c12" if abs(v) <= 50 else "#e74c3c" for v in t_over]
            c2 = ["#2ecc71" if abs(v) <= 10 else "#f39c12" if abs(v) <= 100 else "#e74c3c" for v in m_over]

            ax1.barh(labels, t_over, color=c1, edgecolor="black", linewidth=0.5)
            ax1.axvline(0, color="black", linewidth=0.8)
            ax1.set_title(f"Narzut czasu wzgledem base - {grp}", fontweight="bold")
            ax1.set_xlabel("Narzut czasowy (%)")

            ax2.barh(labels, m_over, color=c2, edgecolor="black", linewidth=0.5)
            ax2.axvline(0, color="black", linewidth=0.8)
            ax2.set_title(f"Narzut pamieci wzgledem base - {grp}", fontweight="bold")
            ax2.set_xlabel("Narzut RAM (%)")

            fig.tight_layout()
            fig.savefig(out / f"benchmark_overhead_{grp}.png", dpi=300)
            plt.close(fig)

    # 2. Mapa ciepła skuteczności detekcji (Mechanizm x Atak) z wyraźnym oznaczaniem N/A
    eff_rows = _read_csv_dicts(out / "benchmark_efficacy_data.csv")
    if eff_rows:
        mechs = sorted(
            {
                r["Mechanizm"]
                for r in eff_rows
                if r.get("Mechanizm") not in ("", "base", "lto")
            },
            key=variant_sort_key,
        )
        attacks = []
        for r in eff_rows:
            atk = r.get("Atak")
            if atk and atk not in attacks:
                attacks.append(atk)

        if mechs and attacks:
            grid = [[math.nan for _ in attacks] for _ in mechs]
            for r in eff_rows:
                m = r.get("Mechanizm")
                a = r.get("Atak")
                val = r.get("Skutecznosc_Procent")
                if m in mechs and a in attacks and val not in ("", None):
                    grid[mechs.index(m)][attacks.index(a)] = (
                        0.0 if is_foreign_glibc_detection(r) else float(val)
                    )

            try:
                import numpy as np
            except ImportError:
                np = None

            if np is not None:
                fig, ax = plt.subplots(figsize=(max(12, len(attacks) * 1.1), max(6, len(mechs) * 0.6)))
                cmap = plt.get_cmap("RdYlGn").copy()
                cmap.set_bad(color="#e2e8f0")
                arr = np.array(grid, dtype=float)
                im = ax.imshow(np.ma.masked_invalid(arr), cmap=cmap, vmin=0, vmax=100, aspect="auto")
                plt.colorbar(im, ax=ax, label="Skutecznosc detekcji (%)")

                ax.set_xticks(range(len(attacks)))
                ax.set_xticklabels(attacks, rotation=30, ha="right")
                ax.set_yticks(range(len(mechs)))
                ax.set_yticklabels(mechs)
                ax.set_title(
                    "Macierz skutecznosci mechanizmow ARM64 (% wykrytych waznych prob, N/A = brak pomiaru lub poza zakresem)",
                    fontweight="bold",
                )

                for i in range(len(mechs)):
                    for j in range(len(attacks)):
                        val = grid[i][j]
                        txt = "N/A" if math.isnan(val) else f"{val:.0f}%"
                        color = "#4a5568" if math.isnan(val) else "black"
                        ax.text(j, i, txt, ha="center", va="center", color=color, fontsize=8.5, fontweight="bold")

                fig.tight_layout()
                fig.savefig(out / "benchmark_efficacy_heatmap.png", dpi=300)
                plt.close(fig)

    # 3. Wykres przestrzeni kompromisu (Koszt chmurowy C_cloud vs Skuteczność na badanych scenariuszach)
    score_rows = _read_csv_dicts(out / "benchmark_methodology_scores.csv")
    if score_rows:
        pts = []
        for r in score_rows:
            c_val = r.get("C_cloud (mnoznik)")
            s_val = r.get("Detekcja_testowane_scenariusze (%)")
            if c_val not in ("", None) and s_val not in ("", None):
                pts.append((r["Mechanizm"], float(c_val), float(s_val)))
        if pts:
            fig, ax = plt.subplots(figsize=(10, 6.5))
            xs = [p[1] for p in pts]
            ys = [p[2] for p in pts]
            ax.scatter(xs, ys, s=120, c="#e53e3e", edgecolors="black", zorder=4)
            for name, x_v, y_v in pts:
                ax.annotate(name, (x_v, y_v), xytext=(6, 5), textcoords="offset points", fontsize=9.5, fontweight="bold")
            if max(xs) / max(min(xs), 1e-6) > 3.0:
                ax.set_xscale("log")
            ax.set_xlabel("Mnoznik kosztu chmurowego C_cloud (1.0 = wariant bazowy)")
            ax.set_ylabel("Wykrywalnosc na przetestowanych scenariuszach (%)")
            ax.set_ylim(-5, 108)
            ax.set_title("Kompromis miedzy kosztem chmurowym a wykrywalnoscia bledow", fontweight="bold")
            fig.tight_layout()
            fig.savefig(out / "benchmark_pareto_cloud.png", dpi=300)
            plt.close(fig)

    # 4. Wykresy potwierdzajace wszystkie autorskie metryki wzgledem praktyki firm i chmur
    author_csv = _read_csv_dicts(out / "benchmark_author_metrics.csv")
    abl_csv = _read_csv_dicts(out / "benchmark_metrics_ablation.csv")
    val_csv = _read_csv_dicts(out / "benchmark_metrics_validation.csv")
    cross_csv = _read_csv_dicts(out / "benchmark_cross_validation_matrix.csv")
    scan_json_path = out / "benchmark_system_packages_scan.json"
    scan_data = None
    if scan_json_path.is_file():
        try:
            scan_data = json.loads(scan_json_path.read_text(encoding="utf-8"))
        except Exception:
            scan_data = None
    if author_csv or scan_data:
        plot_validation_charts(
            out,
            author_csv,
            val_csv,
            abl_csv,
            system_scan=scan_data,
            cross_matrix=cross_csv or None,
        )


def _verify_required_datasets(root_dir, active_inputs):
    """
    Sprawdza manifest danych wejściowych przed startem pomiarów.
    Weryfikuje pełne sumy SHA-256 zawsze wtedy, gdy którykolwiek aktywny test korzysta z plików w data/.
    """
    data_dir = Path(root_dir) / "data"
    manifest_path = data_dir / "checksums.sha256"

    uses_dataset_files = any(
        isinstance(inp, (str, Path)) and Path(inp).suffix == ".bin"
        for inp in active_inputs
    )

    if not uses_dataset_files:
        return True

    if not manifest_path.is_file():
        print(
            f"[!] Brak pliku sum kontrolnych {manifest_path}. "
            "Uruchom najpierw: python3 scripts/generate_datasets.py --force"
        )
        return False

    try:
        expected = generate_datasets.read_manifest(manifest_path)
    except ValueError as exc:
        print(f"[!] Nieprawidlowy manifest zbiorow danych ({manifest_path}): {exc}")
        return False

    for name, exp_sha in expected.items():
        fpath = data_dir / name
        if fpath.is_symlink() or not fpath.is_file():
            print(f"[!] Brak wymaganego pliku danych: {fpath}")
            return False
        if generate_datasets.compute_sha256(fpath) != exp_sha:
            print(f"[!] Suma kontrolna pliku {fpath} nie zgadza sie z manifestem!")
            return False

    return True


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Benchmark mechanizmow bezpieczenstwa pamieci ARM64."
    )
    parser.add_argument(
        "--profile",
        "-P",
        choices=["smoke", "quick", "standard", "full", "thesis"],
        default="standard",
        help="Profil pomiarowy: smoke (1), quick (5), standard (30), full (30, large), thesis (50, large).",
    )
    parser.add_argument("--runs", "-n", type=int, default=None, help="Wspolna liczba powtorzen.")
    parser.add_argument("--iterations", "-i", type=int, default=None, help="Liczba powtorzen testow wydajnosci.")
    parser.add_argument("--trials", "-t", type=int, default=None, help="Liczba prob dla kazdego scenariusza ataku.")
    parser.add_argument("--warmup", "-w", type=int, default=None, help="Liczba przebiegow rozgrzewkowych.")
    parser.add_argument(
        "--dataset",
        "-d",
        choices=["small", "medium", "large"],
        default=None,
        help="Rozmiar zbioru danych dla parsera.",
    )
    parser.add_argument("--shuffle", action="store_true", help="Losowa kolejnosc wykonywania wariantow w bloku.")
    parser.add_argument("--seed", type=int, default=42, help="Ziarno losowosci dla opcji --shuffle (domyslnie: 42).")
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Katalog wyjsciowy na wyniki (domyslnie: results/<run_id>). Musi byc nowy lub pusty.",
    )
    parser.add_argument(
        "--environment-note",
        default="",
        help="Dodatkowa notatka zapisywana w benchmark_environment.json (np. typ instancji chmurowej).",
    )
    parser.add_argument(
        "--trap-evidence",
        default=None,
        help="Sciezka do pliku trap_evidence.json z potwierdzonymi adresami pulapek asemblerowych.",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Pomija wywolanie CMake/Ninja i korzysta z gotowych binarek w build/.",
    )
    parser.add_argument(
        "--plots-only",
        "-p",
        action="store_true",
        help="Generuje wylacznie wykresy z istniejacych plikow CSV we wskazanym --output-dir.",
    )
    parser.add_argument("--efficacy-only", "-e", action="store_true", help="Uruchamia tylko testy skutecznosci.")
    parser.add_argument("--perf-only", action="store_true", help="Uruchamia tylko testy wydajnosci.")

    args = parser.parse_args(argv)

    if args.efficacy_only and args.perf_only:
        print("[!] Nie mozna laczyc flag --efficacy-only oraz --perf-only.")
        return 2

    # Tryb samego rysowania wykresów: nie dotyka metadanych, nie kompiluje i nie czyta binarek
    if args.plots_only:
        if not args.output_dir:
            print("[!] W trybie --plots-only podaj katalog przebiegu przez --output-dir.")
            return 2
        out_dir = Path(args.output_dir)
        if not out_dir.is_dir():
            print(f"[!] Katalog z wynikami nie istnieje: {out_dir}")
            return 2
        plot_results(out_dir)
        return 0

    prof = PROFILE_DEFAULTS[args.profile]
    base_runs = args.runs if args.runs is not None else prof["runs"]
    runs_count = args.iterations if args.iterations is not None else base_runs
    trials_count = args.trials if args.trials is not None else base_runs
    warmup_count = args.warmup if args.warmup is not None else prof["warmup"]
    dataset_name = args.dataset if args.dataset is not None else prof["dataset"]

    if runs_count < 1 or trials_count < 1 or warmup_count < 0:
        print("[!] Parametry --runs/--iterations/--trials musza byc >= 1, a --warmup >= 0.")
        return 2

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    if args.output_dir:
        out_dir = Path(args.output_dir)
        if out_dir.exists():
            if not out_dir.is_dir() or any(out_dir.iterdir()):
                print(f"[!] Katalog wyjsciowy musi byc nowy albo pusty: {out_dir}")
                return 2
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        out_dir = Path(ROOT) / "results" / run_id
        out_dir.mkdir(parents=True, exist_ok=True)

    trap_evidence = None
    if args.trap_evidence:
        try:
            trap_evidence = load_trap_evidence(args.trap_evidence)
        except Exception as exc:
            print(f"[!] Nie udalo sie wczytac pliku --trap-evidence: {exc}")
            return 2

    perf_apps, efficacy_apps, attack_classes = workloads(dataset_name, root_dir=ROOT)

    active_inputs = []
    if not args.efficacy_only:
        active_inputs.extend(inp for _, (_, inp) in perf_apps.items())
    if not args.perf_only:
        active_inputs.extend(inp for _, (_, inp) in efficacy_apps.items())

    if not _verify_required_datasets(ROOT, active_inputs):
        return 2

    build_dir = Path(ROOT) / "build"
    if not args.skip_build:
        print("[+] Kompilacja binarek testowych (CMake + Clang)...")
        try:
            build_project_binaries(ROOT)
        except Exception as exc:
            print(f"[!] Blad kompilacji projektu: {exc}")
            return 2

    rng = random.Random(args.seed)
    had_validation_issues = False

    print("=" * 72)
    print("  BENCHMARK MECHANIZMOW BEZPIECZENSTWA PAMIECI W ARM64")
    print(f"  ID przebiegu: {run_id}")
    print(f"  Katalog wynikow: {out_dir}")
    print(f"  Profil: {args.profile} | Wydajnosc: {runs_count} | Ataki: {trials_count} | Seed: {args.seed}")
    print("=" * 72)

    env_meta = gather_environment_metadata(run_id, args, note=args.environment_note)
    env_meta["runs_count"] = runs_count
    env_meta["trials_count"] = trials_count
    env_meta["warmup_count"] = warmup_count
    env_meta["dataset"] = dataset_name
    (out_dir / "benchmark_environment.json").write_text(
        json.dumps(env_meta, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # Faza 1: rozmiary binarek i sekcji .text
    all_exes = set()
    if not args.efficacy_only:
        for _, (exes, _) in perf_apps.items():
            all_exes.update(exes)
    if not args.perf_only:
        for _, (exes, _) in efficacy_apps.items():
            all_exes.update(exes)

    binary_metrics = []
    for exe in sorted(all_exes, key=variant_sort_key):
        t_sz, tot_sz = get_binary_metrics(exe, build_dir=build_dir)
        if t_sz is not None or tot_sz is not None:
            binary_metrics.append({
                "Wariant": exe,
                "Rozmiar .text (B)": t_sz,
                "Rozmiar binarki (B)": tot_sz,
            })
    if binary_metrics:
        _write_csv(
            out_dir / "benchmark_binary_size.csv",
            binary_metrics,
            fieldnames=["Wariant", "Rozmiar .text (B)", "Rozmiar binarki (B)"],
        )

    # Faza 2: pomiary wydajnościowe
    perf_rows = []
    perf_summary_rows = []
    cost_rows = []

    if not args.efficacy_only and perf_apps:
        print("\n[+] Faza wydajnosciowa...")
        perf_log_path = out_dir / "benchmark_performance_log.jsonl"

        with perf_log_path.open("a", encoding="utf-8", buffering=1) as perf_log:
            for app_group, (executables, arg_val) in perf_apps.items():
                print(f"  -> Grupa aplikacji: {app_group}")
                unsupported_exes = set()

                # Rozgrzewka + szybkie wykrycie wariantów nieobsługiwanych przez dany procesor (np. brak MTE w chmurze)
                for exe in executables:
                    for warm_idx in range(warmup_count):
                        w_res = run_performance_test(exe, arg_val, build_dir=build_dir)
                        if w_res.get("Unsupported"):
                            unsupported_exes.add(exe)
                            perf_log.write(
                                json.dumps(
                                    {
                                        "schema_version": 2,
                                        "timestamp": datetime.now(timezone.utc).isoformat(),
                                        "run_id": run_id,
                                        "group": app_group,
                                        "iteration": 0,
                                        "warmup_idx": warm_idx + 1,
                                        **w_res,
                                    },
                                    ensure_ascii=False,
                                )
                                + "\n"
                            )
                            print(f"     [POMINIETO] {exe}: procesor nie wspiera wymaganego trybu (np. brak MTE)")
                            had_validation_issues = True
                            break

                for iter_idx in range(runs_count):
                    block = [e for e in executables if e not in unsupported_exes]
                    if args.shuffle:
                        rng.shuffle(block)

                    for exe in block:
                        res = run_performance_test(exe, arg_val, build_dir=build_dir)
                        log_entry = {
                            "schema_version": 2,
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "run_id": run_id,
                            "group": app_group,
                            "iteration": iter_idx + 1,
                            **res,
                        }
                        perf_log.write(json.dumps(log_entry, ensure_ascii=False) + "\n")

                        if res.get("Unsupported"):
                            unsupported_exes.add(exe)
                            had_validation_issues = True
                            print(f"     [POMINIETO] {exe}: brak wsparcia sprzetowego w tym srodowisku")
                            continue

                        if res.get("Error"):
                            had_validation_issues = True
                            print(f"     [BLAD] {exe} (iteracja {iter_idx + 1}): kod={res.get('ReturnCode')}")
                            continue

                        row_clean = {
                            "Grupa": app_group,
                            "Wariant": exe,
                            "Iteracja": iter_idx + 1,
                            "Czas Wewnętrzny (s)": res["Czas Wewnętrzny (s)"],
                            "Czas Przetwarzania (s)": res["Czas Przetwarzania (s)"],
                            "Czas Alokacji (s)": res["Czas Alokacji (s)"],
                            "Czas Sprzatania (s)": res["Czas Sprzatania (s)"],
                            "RAM (KB)": res["RAM (KB)"],
                        }
                        perf_rows.append(row_clean)

        if perf_rows:
            _write_csv(out_dir / "benchmark_performance_data.csv", perf_rows)
            perf_summary_rows = performance_summary(perf_rows, binary_metrics, expected_runs=runs_count)
            _write_csv(out_dir / "benchmark_summary.csv", perf_summary_rows)

            if any(not r["Kompletne"] for r in perf_summary_rows):
                had_validation_issues = True

            try:
                w_cpu_mc, w_ram_mc = average_multicloud_weights()
                cost_rows = compute_costs(
                    perf_summary_rows,
                    cpu_weight=w_cpu_mc,
                    mem_weight=w_ram_mc,
                )
                _write_csv(out_dir / "benchmark_costs_per_app.csv", cost_rows)
                _write_csv(out_dir / "benchmark_costs_aggregated.csv", aggregate_costs(cost_rows))
            except ValueError as exc:
                had_validation_issues = True
                print(f"  [OSTRZEZENIE] Pominieto model kosztu z powodu niepelnych danych bazowych: {exc}")
        else:
            had_validation_issues = True

    # Faza 3: pomiary skuteczności detekcji ataków
    efficacy_rows = []
    if not args.perf_only and efficacy_apps:
        print("\n[+] Faza skutecznosci detekcji atakow...")
        for atk_name, (executables, arg_val) in efficacy_apps.items():
            print(f"  -> Scenariusz: {atk_name}")
            exec_order = list(executables)
            if args.shuffle:
                rng.shuffle(exec_order)

            for exe in exec_order:
                res = run_efficacy_test(
                    exe,
                    arg_val,
                    trials=trials_count,
                    log_dir=out_dir,
                    build_dir=build_dir,
                    run_id=run_id,
                    trap_evidence=trap_evidence,
                )
                mech = extract_mechanism(exe)
                ci_low, ci_high = wilson_score_interval(res["Wykryte_Proby"], res["Liczba_Prob"])
                res["Atak"] = atk_name
                res["Mechanizm"] = mech
                res["Klasa ataku"] = attack_classes.get(atk_name, "Inna")
                res["CI_95_Dolna (%)"] = ci_low
                res["CI_95_Gorna (%)"] = ci_high
                efficacy_rows.append(res)

                if res["Proby_Niewazne"] > 0 or res["Liczba_Prob"] == 0:
                    had_validation_issues = True

                if res["Liczba_Prob"] == 0:
                    tag = "N/A (srodowisko)"
                elif res["Wykryte_Proby"] == res["Liczba_Prob"]:
                    tag = "WYKRYTO"
                elif res["Wykryte_Proby"] == 0:
                    tag = "BRAK DETEKCJI"
                else:
                    tag = "CZESCIOWO"
                print(f"     [{exe:42s}] {tag:18s} {res['Status']}")

        if efficacy_rows:
            eff_fields = [
                "Atak",
                "Klasa ataku",
                "Wariant",
                "Mechanizm",
                "Status",
                "Zablokowano",
                "Skutecznosc_Procent",
                "Prewencja_Procent",
                "Wykryte_Proby",
                "Zablokowane_Proby",
                "Skutki_Proby",
                "Prewencja_Potwierdzona_Proby",
                "Liczba_Prob",
                "Proby_Niewazne",
                "CI_95_Dolna (%)",
                "CI_95_Gorna (%)",
                "Sanitizer",
                "Sygnal",
                "PC",
                "ReturnCode",
            ]
            _write_csv(out_dir / "benchmark_efficacy_data.csv", efficacy_rows, fieldnames=eff_fields)

            # Macierz skuteczności (mechanizm x scenariusz) z pustymi komórkami dla N/A
            mechs = sorted(
                {r["Mechanizm"] for r in efficacy_rows if r["Mechanizm"] not in ("base", "lto")},
                key=variant_sort_key,
            )
            atks = list(efficacy_apps.keys())
            matrix_rows = []
            for m in mechs:
                m_row = {"Mechanizm": m}
                for a in atks:
                    found = next(
                        (r for r in efficacy_rows if r["Mechanizm"] == m and r["Atak"] == a),
                        None,
                    )
                    if found and found["Skutecznosc_Procent"] is not None:
                        m_row[a] = (
                            0.0
                            if is_foreign_glibc_detection(found)
                            else round(found["Skutecznosc_Procent"], 1)
                        )
                    else:
                        m_row[a] = None
                matrix_rows.append(m_row)
            if matrix_rows:
                _write_csv(
                    out_dir / "benchmark_efficacy_matrix.csv",
                    matrix_rows,
                    fieldnames=["Mechanizm", *atks],
                )

    # Faza 4: zestawienie diagnostyczne (FTS, PPS, analiza wrażliwości)
    if efficacy_rows:
        score_rows = make_scores(efficacy_rows, cost_rows, attack_classes)
        if score_rows:
            _write_csv(out_dir / "benchmark_methodology_scores.csv", score_rows)
            _write_csv(out_dir / "benchmark_cost_efficiency.csv", score_rows)

            if cost_rows:
                sens_rows = sensitivity_analysis(
                    cost_rows,
                    score_rows,
                    score_field="Detekcja_testowane_scenariusze (%)",
                )
                if sens_rows:
                    _write_csv(out_dir / "benchmark_sensitivity_analysis.csv", sens_rows)

        system_scan = None
        if not args.efficacy_only:
            print("\n[+] Audyt zabezpieczen stalej bazy 100 programow i bibliotek ELF systemu...")
            system_scan = scan_system_elf_binaries(max_binaries=100)
            (out_dir / "benchmark_system_packages_scan.json").write_text(
                json.dumps(system_scan, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            scan_rows = [
                {
                    "Cecha_ELF": feat,
                    "Liczba_Pakietow": system_scan["counts"][feat],
                    "Wszystkie_Zbadane_ELF": system_scan["scanned_elf_count"],
                    "Udzial_w_Systemie (%)": system_scan["percentages"][feat],
                    "Architektura_Systemu": system_scan["dominant_elf_arch"],
                }
                for feat in system_scan["counts"]
            ]
            _write_csv(out_dir / "benchmark_system_packages_scan.csv", scan_rows)
            if system_scan.get("flagship_binaries"):
                _write_csv(
                    out_dir / "benchmark_cloud_flagship_binaries.csv",
                    system_scan["flagship_binaries"],
                )
            if system_scan.get("scanned_binaries"):
                _write_csv(
                    out_dir / "benchmark_scanned_elf_list.csv",
                    system_scan["scanned_binaries"],
                )

        _write_csv(out_dir / "benchmark_company_adoption_matrix.csv", build_incidence_table_rows())

        author_rows = compute_author_metrics(
            efficacy_rows,
            perf_summary_rows,
            binary_metrics=binary_metrics,
            attack_classes=attack_classes,
            system_scan=system_scan,
        )
        if author_rows:
            public_author_fields = [k for k in author_rows[0].keys() if not k.startswith("_")]
            _write_csv(out_dir / "benchmark_author_metrics.csv", author_rows, fieldnames=public_author_fields)

            print("\n[+] Zestawienie metryk autorskich (WOC / PPS / FTI):")
            for r_woc in author_rows:
                woc_s = f"#{r_woc['Miejsce_WOC']} ({r_woc['WOC_Chmura (pkt)']:.2f})" if r_woc.get("WOC_Chmura (pkt)") is not None else "N/A"
                pps_s = f"#{r_woc['Miejsce_PPS_Produkt']} ({r_woc['PPS_Produkt (pkt)']:.2f})" if r_woc.get("PPS_Produkt (pkt)") is not None else "N/A"
                fti_s = f"#{r_woc['Miejsce_FTI_Testy']} ({r_woc['FTI_Testy_Fuzzing (pkt)']:.2f})" if r_woc.get("FTI_Testy_Fuzzing (pkt)") is not None else "N/A"
                print(
                    f"    {r_woc['Mechanizm']:32s} | WOC: {woc_s:12s} | "
                    f"PPS: {pps_s:12s} | FTI: {fti_s:12s}"
                )

            val_checks, abl_rows = validate_metrics_against_practice(
                author_rows,
                system_scan=system_scan,
                is_emulated=bool(env_meta.get("is_emulated_cpu")),
            )
            if val_checks:
                _write_csv(out_dir / "benchmark_metrics_validation.csv", val_checks)
                print("\n[+] Podsumowanie walidacji metryk:")
                for chk in val_checks:
                    print(f"  * [{chk['Metryka']}:{chk['Status']}] {chk['Test']} -> {chk['Wartosc']}")
            if abl_rows:
                _write_csv(out_dir / "benchmark_metrics_ablation.csv", abl_rows)

            param_sens_rows = compute_parameter_sensitivity(
                efficacy_rows,
                perf_summary_rows,
                binary_metrics=binary_metrics,
                attack_classes=attack_classes,
                system_scan=system_scan,
            )
            if param_sens_rows:
                _write_csv(out_dir / "benchmark_metrics_sensitivity.csv", param_sens_rows)

            cross_rows = compute_cross_validation_matrix(author_rows)
            if cross_rows:
                _write_csv(out_dir / "benchmark_cross_validation_matrix.csv", cross_rows)

    plot_results(out_dir)

    print("\n" + "=" * 72)
    if had_validation_issues:
        print(f"  Zakonczono z uwagami walidacyjnymi (kod 3). Wyniki zapisano w: {out_dir}")
        print("  (Kod 3 jest normalny np. w chmurze bez MTE, gdzie warianty MTE dostaja status N/A).")
        print("=" * 72)
        return 3

    print(f"  Zakonczono pomyslnie (kod 0). Wszystkie wyniki sa w: {out_dir}")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    sys.exit(main())
