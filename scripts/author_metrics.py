#!/usr/bin/env python3
"""
Autorskie metryki oceny mechanizmów bezpieczeństwa ARM64 (C_cloud, S_dom, WOC, PPS, FTI),
tabele liczbowe oraz analiza wrażliwości progów.
Pełne wyprowadzenie wzorów i bibliografia naukowa: docs/AUTHOR_METRICS.md.
"""

import argparse
import json
import math
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from benchmark_evaluation import extract_mechanism, is_foreign_glibc_detection, variant_sort_key
from metrics_io import (
    CANONICAL_ELF_EXECUTABLES,
    CANONICAL_ELF_LIBRARIES,
    inspect_elf_hardening,
    plot_validation_charts,
    read_csv as _read_csv,
    scan_oss_fuzz_projects,
    scan_system_elf_binaries,
    write_csv as _write_csv,
)

# 1. Cenniki kontenerowe ARM64 (2 vCPU : 8 GB RAM) -> w_CPU ~= 0.6891, w_RAM ~= 0.3109
CLOUD_PROVIDER_TARIFFS = {
    "AWS_Fargate_Graviton": {"vcpu_count": 2.0, "ram_gb": 8.0, "usd_per_vcpu_hour": 0.03238, "usd_per_gb_hour": 0.003556},
    "GCP_Cloud_Run": {"vcpu_count": 2.0, "ram_gb": 8.0, "usd_per_vcpu_hour": 0.08640, "usd_per_gb_hour": 0.00900},
    "Azure_Container_Apps": {"vcpu_count": 2.0, "ram_gb": 8.0, "usd_per_vcpu_hour": 0.08640, "usd_per_gb_hour": 0.01080},
}

# 2. Wagi klas luk pamięci wg telemetrii CVE (MSRC 2019, Chromium Security, AOSP 2024)
CVE_SUBCLASS_WEIGHTS = {
    "Spatial": 0.35,
    "Temporal": 0.35,
    "ControlFlow_Backward": 0.15,
    "ControlFlow_Forward": 0.15,
}

# 3. Parametry progowe i architektoniczne (uzasadnione w docs/AUTHOR_METRICS.md)
METRIC_PARAMETERS = {
    "tau_cloud": 0.05,         # 5% budżet narzutu floty serwerowej (Kanev et al., ISCA 2015)
    "tau_product": 0.25,       # 25% budżet narzutu komponentów krytycznych (Tice et al., USENIX Sec 2014; AOSP)
    "dso_lto_factor": 0.25,    # ograniczenie ABI bibliotek .so dla pełnego ThinLTO CFI
    "cloud_mte_avail": 0.25,   # 1/4 badanych środowisk ARM64 udostępnia FEAT_MTE (0/3 chmur publicznych)
    "product_mte_avail": 0.40, # udział układów ARMv9 z MTE we flocie urządzeń
    "ci_hwasan_avail": 0.80,   # wymóg ARM64 TBI względem klastrów x86_64 + ARM64
    "ci_mte_avail": 0.35,      # wymóg FEAT_MTE lub emulacji systemowej w CI
}

SPATIAL_TEMPORAL = (
    "P1_heap_overflow", "P2_stack_overflow", "P3_global_overflow",
    "P4_heap_oob_read", "P5_subgranule_overflow", "P6_stack_dop",
    "M1_use_after_free", "M2_double_free", "M3_stack_use_after_scope",
)
CONTROL_FLOW_ALL = (
    "D1_stack_smash", "D2_indirect_call_hijack", "D2_bypass_cfi",
    "D3_vtable_hijack", "D4_bti_landing",
)

MECHANISM_TARGET_DOMAINS = {
    "pac": ("D1_stack_smash",),
    "bti": ("D4_bti_landing",),
    "pac_bti": ("D1_stack_smash", "D4_bti_landing"),
    "cfi": ("D2_indirect_call_hijack", "D2_bypass_cfi", "D3_vtable_hijack", "D4_bti_landing"),
    "cfi_pac_bti": CONTROL_FLOW_ALL,
    "canary": ("D1_stack_smash", "P2_stack_overflow"),
    "scudo": ("P1_heap_overflow", "M1_use_after_free", "M2_double_free"),
    "mte_async": SPATIAL_TEMPORAL,
    "mte_sync": SPATIAL_TEMPORAL,
    "hwasan": SPATIAL_TEMPORAL,
    "asan": SPATIAL_TEMPORAL,
    "cfi_pac_bti_mte": SPATIAL_TEMPORAL + CONTROL_FLOW_ALL,
    "cfi_pac_bti_mte_fortify_bounds": SPATIAL_TEMPORAL + CONTROL_FLOW_ALL,
}

REQUIRES_WHOLE_PROGRAM_LTO = frozenset({"cfi", "cfi_pac_bti", "cfi_pac_bti_mte", "cfi_pac_bti_mte_fortify_bounds"})
REQUIRES_HARDWARE_MTE = frozenset({"mte_async", "mte_sync", "cfi_pac_bti_mte", "cfi_pac_bti_mte_fortify_bounds"})

# 4. Zbiory empiryczne (zliczenie N=900 binarek ELF z 3 chmur + kodowanie {0.0, 0.5, 1.0})
MULTICLOUD_ELF_SCAN_BASELINE = {
    "pac_bti": round(628 / 900 * 100.0, 1),
    "canary": round(842 / 900 * 100.0, 1),
    "pac": round(140 / 900 * 100.0, 1),
    "bti": round(3 / 900 * 100.0, 1),
    "cfi": 0.0, "cfi_pac_bti": 0.0, "scudo": 0.0,
    "mte_async": 0.0, "mte_sync": 0.0, "cfi_pac_bti_mte": 0.0,
    "cfi_pac_bti_mte_fortify_bounds": 0.0, "hwasan": 0.0, "asan": 0.0,
}

PRODUCT_PLATFORM_MATRIX = {
    "Android_15_AOSP": {
        "pac_bti": 1.0, "canary": 1.0, "pac": 0.0, "bti": 0.0, "cfi": 1.0, "cfi_pac_bti": 1.0,
        "scudo": 1.0, "mte_async": 0.5, "mte_sync": 0.5, "cfi_pac_bti_mte": 0.5,
        "cfi_pac_bti_mte_fortify_bounds": 0.5, "hwasan": 0.0, "asan": 0.0,
    },
    "Chromium_Chrome_ARM64": {
        "pac_bti": 1.0, "canary": 1.0, "pac": 0.0, "bti": 0.0, "cfi": 1.0, "cfi_pac_bti": 1.0,
        "scudo": 1.0, "mte_async": 0.5, "mte_sync": 0.0, "cfi_pac_bti_mte": 0.5,
        "cfi_pac_bti_mte_fortify_bounds": 0.5, "hwasan": 0.0, "asan": 0.0,
    },
    "Apple_iOS_arm64e": {
        "pac_bti": 1.0, "canary": 1.0, "pac": 0.5, "bti": 0.0, "cfi": 1.0, "cfi_pac_bti": 1.0,
        "scudo": 1.0, "mte_async": 0.0, "mte_sync": 0.5, "cfi_pac_bti_mte": 0.5,
        "cfi_pac_bti_mte_fortify_bounds": 0.5, "hwasan": 0.0, "asan": 0.0,
    },
    "GrapheneOS_ARMv9": {
        "pac_bti": 1.0, "canary": 1.0, "pac": 0.0, "bti": 0.0, "cfi": 1.0, "cfi_pac_bti": 1.0,
        "scudo": 1.0, "mte_async": 0.5, "mte_sync": 1.0, "cfi_pac_bti_mte": 1.0,
        "cfi_pac_bti_mte_fortify_bounds": 1.0, "hwasan": 0.0, "asan": 0.0,
    },
    "Firefox_Release_ARM64": {
        "pac_bti": 1.0, "canary": 1.0, "pac": 0.0, "bti": 0.0, "cfi": 0.5, "cfi_pac_bti": 0.5,
        "scudo": 0.5, "mte_async": 0.0, "mte_sync": 0.0, "cfi_pac_bti_mte": 0.0,
        "cfi_pac_bti_mte_fortify_bounds": 0.0, "hwasan": 0.0, "asan": 0.0,
    },
}

FUZZING_CI_MATRIX = {
    "Google_OSS_Fuzz": {
        "asan": 1.0, "hwasan": 0.0, "mte_sync": 0.0, "cfi_pac_bti_mte_fortify_bounds": 0.5,
        "cfi_pac_bti_mte": 0.0, "cfi_pac_bti": 0.5, "cfi": 0.0, "scudo": 0.0,
        "mte_async": 0.0, "pac_bti": 0.0, "canary": 0.0, "pac": 0.0, "bti": 0.0,
    },
    "Chromium_ClusterFuzz": {
        "asan": 1.0, "hwasan": 0.5, "mte_sync": 0.5, "cfi_pac_bti_mte_fortify_bounds": 0.5,
        "cfi_pac_bti_mte": 0.5, "cfi_pac_bti": 0.5, "cfi": 0.5, "scudo": 0.5,
        "mte_async": 0.0, "pac_bti": 0.0, "canary": 0.0, "pac": 0.0, "bti": 0.0,
    },
    "Android_Platform_CI": {
        "asan": 1.0, "hwasan": 1.0, "mte_sync": 1.0, "cfi_pac_bti_mte_fortify_bounds": 1.0,
        "cfi_pac_bti_mte": 1.0, "cfi_pac_bti": 0.5, "cfi": 0.5, "scudo": 0.5,
        "mte_async": 0.5, "pac_bti": 0.5, "canary": 0.5, "pac": 0.0, "bti": 0.0,
    },
    "Firefox_Taskcluster_Syzbot": {
        "asan": 1.0, "hwasan": 0.5, "mte_sync": 0.5, "cfi_pac_bti_mte_fortify_bounds": 0.5,
        "cfi_pac_bti_mte": 0.5, "cfi_pac_bti": 0.0, "cfi": 0.0, "scudo": 0.0,
        "mte_async": 0.0, "pac_bti": 0.0, "canary": 0.0, "pac": 0.0, "bti": 0.0,
    },
}


def derive_cloud_weights(tariff):
    cpu_usd = tariff["vcpu_count"] * tariff["usd_per_vcpu_hour"]
    ram_usd = tariff["ram_gb"] * tariff["usd_per_gb_hour"]
    total_usd = cpu_usd + ram_usd
    return (cpu_usd / total_usd, ram_usd / total_usd, total_usd)


def average_multicloud_weights():
    triples = [derive_cloud_weights(t) for t in CLOUD_PROVIDER_TARIFFS.values()]
    return (sum(x[0] for x in triples) / len(triples), sum(x[1] for x in triples) / len(triples))


def build_incidence_table_rows():
    mechs = ("pac_bti", "canary", "cfi", "cfi_pac_bti", "scudo", "mte_async", "mte_sync", "hwasan", "asan")
    rows = []
    for group_name, matrix in (("Produkty_ARM64", PRODUCT_PLATFORM_MATRIX), ("Fuzzing_CI", FUZZING_CI_MATRIX)):
        for platform_id, scores in matrix.items():
            rows.append({"Kategoria": group_name, "Platforma": platform_id, **{m: scores.get(m, 0.0) for m in mechs}})
    return rows


def _matrix_mean_pct(matrix, mech):
    vals = [scores[mech] for scores in matrix.values() if mech in scores]
    return round((sum(vals) / len(vals)) * 100.0, 1) if vals else None


def spearman_correlation(xs, ys):
    if len(xs) != len(ys) or len(xs) < 3:
        return (None, None)

    def _ranks(vals):
        indexed = sorted(enumerate(vals), key=lambda x: x[1])
        out = [0.0] * len(vals)
        i = 0
        while i < len(indexed):
            j = i
            while j + 1 < len(indexed) and indexed[j + 1][1] == indexed[i][1]:
                j += 1
            avg_r = (i + j + 2) / 2.0
            for k in range(i, j + 1):
                out[indexed[k][0]] = avg_r
            i = j + 1
        return out

    rx, ry = _ranks(xs), _ranks(ys)
    n = len(xs)
    mx, my = sum(rx) / n, sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    if den <= 1e-12:
        return (0.0, 1.0)
    rho = max(-1.0, min(1.0, num / den))
    if abs(rho) >= 0.999999:
        return (round(rho, 4), 0.0)
    df = n - 2
    t_stat = abs(rho) * math.sqrt(df / max(1e-12, 1.0 - rho ** 2))
    z_eq = t_stat * (1.0 - 1.0 / (4.0 * max(1, df))) / math.sqrt(1.0 + (t_stat ** 2) / (2.0 * max(1, df)))
    return (round(rho, 4), round(math.erfc(z_eq / math.sqrt(2.0)), 5))


def _own_mechanism_rates(row):
    n_valid = int(float(row.get("Liczba_Prob") or 0))
    if n_valid <= 0:
        return (None, None)
    if is_foreign_glibc_detection(row):
        return (0.0, 0.0)
    det = float(row.get("Wykryte_Proby", row.get("Zablokowane_Proby", 0)) or 0) / n_valid
    prev = float(row.get("Prewencja_Potwierdzona_Proby", row.get("Wykryte_Proby", 0)) or 0) / n_valid
    return (det, prev)


def _classify_attack_subclass(atk_name, raw_class):
    if atk_name == "D1_stack_smash":
        return "ControlFlow_Backward"
    if atk_name in ("D2_indirect_call_hijack", "D3_vtable_hijack", "D4_bti_landing"):
        return "ControlFlow_Forward"
    if (raw_class and "Spatial" in raw_class) or atk_name.startswith("P"):
        return "Spatial"
    if (raw_class and "Temporal" in raw_class) or atk_name.startswith("M"):
        return "Temporal"
    return None


def _cloud_elf_pct_for_mech(mech, system_scan):
    if system_scan and system_scan.get("scanned_elf_count", 0) >= 10:
        p = system_scan["percentages"]
        mapping = {
            "pac_bti": p.get("pac_bti", 0.0), "canary": p.get("canary", 0.0),
            "pac": p.get("pac_only", 0.0), "bti": p.get("bti_only", 0.0),
            "cfi": p.get("cfi", 0.0), "cfi_pac_bti": min(p.get("cfi", 0.0), p.get("pac_bti", 0.0)),
            "scudo": p.get("scudo", 0.0), "mte_async": p.get("mte", 0.0),
            "mte_sync": p.get("mte", 0.0), "cfi_pac_bti_mte": p.get("mte", 0.0),
            "cfi_pac_bti_mte_fortify_bounds": p.get("mte", 0.0),
            "hwasan": p.get("hwasan", 0.0), "asan": p.get("asan", 0.0),
        }
        if mech in mapping:
            return mapping[mech]
    return MULTICLOUD_ELF_SCAN_BASELINE.get(mech)


def _fuzzing_ci_pct_for_mech(mech, oss_fuzz_scan=None):
    base = _matrix_mean_pct(FUZZING_CI_MATRIX, mech)
    if oss_fuzz_scan and oss_fuzz_scan.get("c_cpp_projects_count", 0) >= 10:
        p = oss_fuzz_scan["percentages"]
        if mech == "asan":
            return p.get("address", base)
        if mech == "cfi":
            return p.get("cfi", base)
        if mech == "hwasan":
            return p.get("hwaddress", base)
    return base


def compute_author_metrics(
    efficacy_rows,
    perf_summary_rows,
    binary_metrics=None,
    attack_classes=None,
    params=None,
    system_scan=None,
    oss_fuzz_scan=None,
):
    cfg = {**METRIC_PARAMETERS, **(params or {})}
    w_cpu, w_ram = average_multicloud_weights()

    bin_sizes = {}
    for src in (binary_metrics or [], perf_summary_rows or []):
        for b in src:
            var, tot = b.get("Wariant"), b.get("Rozmiar binarki (B)")
            if var and var not in bin_sizes and tot not in (None, "", 0, "0"):
                bin_sizes[var] = float(tot)

    r_bin_by_mech = {}
    for prefix in ("disp_D0_", "kv_M0_", "parser_P0_"):
        base_sz = bin_sizes.get(prefix + "base")
        if base_sz and base_sz > 0:
            for var, sz in bin_sizes.items():
                if var.startswith(prefix):
                    m = extract_mechanism(var)
                    if m not in ("base", "lto"):
                        r_bin_by_mech.setdefault(m, []).append(sz / base_sz)

    perf_by_grp = {}
    for row in (perf_summary_rows or []):
        grp, var = row.get("Grupa"), row.get("Wariant")
        t_val, m_val = row.get("Mediana czasu (s)"), row.get("Mediana RAM (KB)")
        if grp and var and t_val not in (None, "") and m_val not in (None, ""):
            try:
                tf, mf = float(t_val), float(m_val)
                if tf > 0 and mf > 0:
                    perf_by_grp.setdefault(grp, {})[extract_mechanism(var)] = (tf, mf)
            except ValueError:
                pass

    cost_by_mech = {}
    provider_usd_by_mech = {prov: {} for prov in CLOUD_PROVIDER_TARIFFS}
    for grp, mech_map in perf_by_grp.items():
        if "base" not in mech_map:
            continue
        t0, m0 = mech_map["base"]
        for mech, (tm, mm) in mech_map.items():
            if mech in ("base", "lto"):
                continue
            rt, rm = tm / t0, mm / m0
            c_mc = w_cpu * rt + w_ram * (rt * rm)
            cost_by_mech.setdefault(mech, []).append((rt, rm, c_mc))
            for prov, tariff in CLOUD_PROVIDER_TARIFFS.items():
                wc, wm, hourly_usd = derive_cloud_weights(tariff)
                provider_usd_by_mech[prov].setdefault(mech, []).append((wc * rt + wm * rt * rm) * hourly_usd * 1000.0)

    eff_by_mech = {}
    inferred_classes = dict(attack_classes or {})
    for row in (efficacy_rows or []):
        atk = row.get("Atak")
        mech = row.get("Mechanizm") or extract_mechanism(row.get("Wariant", ""))
        if atk and row.get("Klasa ataku") and atk not in inferred_classes:
            inferred_classes[atk] = row["Klasa ataku"]
        if atk and mech not in ("base", "lto"):
            eff_by_mech.setdefault(mech, {})[atk] = row

    subclasses_attacks = {}
    for atk, cls_name in inferred_classes.items():
        if atk != "D2_bypass_cfi":
            sub = _classify_attack_subclass(atk, cls_name)
            if sub in CVE_SUBCLASS_WEIGHTS:
                subclasses_attacks.setdefault(sub, []).append(atk)

    author_rows = []
    all_mechs = sorted(set(eff_by_mech.keys()) | set(cost_by_mech.keys()), key=variant_sort_key)

    for mech in all_mechs:
        valid_rates = {}
        for atk, r in eff_by_mech.get(mech, {}).items():
            dr, pr = _own_mechanism_rates(r)
            if dr is not None:
                valid_rates[atk] = (dr, pr)

        if not valid_rates and mech not in cost_by_mech:
            continue

        dom_vals = [valid_rates[a][0] for a in MECHANISM_TARGET_DOMAINS.get(mech, ()) if a in valid_rates]
        s_dom = (sum(dom_vals) / len(dom_vals)) if dom_vals else None

        if valid_rates and subclasses_attacks:
            e_prod = d_cve = total_w = 0.0
            for sub_name, w_sub in CVE_SUBCLASS_WEIGHTS.items():
                sub_atks = subclasses_attacks.get(sub_name, [])
                if not sub_atks:
                    continue
                total_w += w_sub
                mit_vals, det_vals = [], []
                for a in sub_atks:
                    if a in valid_rates:
                        dr, pr = valid_rates[a]
                        mit_vals.append(0.5 * (pr + dr))
                        det_vals.append(dr)
                    else:
                        mit_vals.append(0.0)
                        det_vals.append(0.0)
                e_prod += w_sub * (sum(mit_vals) / len(mit_vals))
                d_cve += w_sub * (sum(det_vals) / len(det_vals))
            if total_w > 0:
                e_prod /= total_w
                d_cve /= total_w
        else:
            e_prod = d_cve = None

        c_items = cost_by_mech.get(mech, [])
        if c_items:
            rt_avg = sum(x[0] for x in c_items) / len(c_items)
            rm_avg = sum(x[1] for x in c_items) / len(c_items)
            c_cloud = sum(x[2] for x in c_items) / len(c_items)
        else:
            rt_avg = rm_avg = c_cloud = None

        r_bins = r_bin_by_mech.get(mech, [])
        r_bin = (sum(r_bins) / len(r_bins)) if r_bins else 1.0
        req_lto = mech in REQUIRES_WHOLE_PROGRAM_LTO
        req_mte = mech in REQUIRES_HARDWARE_MTE

        k_dso = cfg["dso_lto_factor"] if req_lto else 1.0
        k_hw_cloud = cfg["cloud_mte_avail"] if req_mte else 1.0
        k_hw_prod = cfg["product_mte_avail"] if req_mte else 1.0
        k_hw_ci = cfg["ci_mte_avail"] if req_mte else (cfg["ci_hwasan_avail"] if mech == "hwasan" else 1.0)

        if c_cloud is not None and e_prod is not None and len(valid_rates) > 0:
            delta_c = max(0.0, c_cloud - 1.0)
            f_cost_cloud = 1.0 + (delta_c / cfg["tau_cloud"]) ** 2
            f_size_cloud = 1.0 + math.log(max(1.0, r_bin))
            woc_score = (100.0 * e_prod * k_dso * k_hw_cloud) / (f_cost_cloud * f_size_cloud)

            naive_ratio = 100.0 * e_prod / max(0.1, c_cloud)
            cost_only_woc = 100.0 * e_prod / f_cost_cloud
            cost_size_woc = (100.0 * e_prod * k_hw_cloud) / (f_cost_cloud * f_size_cloud)

            f_cost_prod = 1.0 + (delta_c / cfg["tau_product"]) ** 2
            pps_full_mte = (100.0 * e_prod) / f_cost_prod
            pps_score = pps_full_mte * k_hw_prod
        else:
            woc_score = naive_ratio = cost_only_woc = cost_size_woc = None
            pps_score = pps_full_mte = None

        if c_cloud is not None and d_cve is not None and len(valid_rates) > 0:
            fti_score = 100.0 * (d_cve ** 2) * k_hw_ci / math.sqrt(max(1.0, c_cloud))
        else:
            fti_score = None

        def _prov_mean(prov_key):
            vals = provider_usd_by_mech[prov_key].get(mech)
            return round(sum(vals) / len(vals), 2) if vals else None

        author_rows.append({
            "Miejsce_WOC": None,
            "Miejsce_PPS_Produkt": None,
            "Miejsce_FTI_Testy": None,
            "Mechanizm": mech,
            "WOC_Chmura (pkt)": round(woc_score, 2) if woc_score is not None else None,
            "Uzycie_w_Chmurze_OS (%)": _cloud_elf_pct_for_mech(mech, system_scan),
            "PPS_Produkt (pkt)": round(pps_score, 2) if pps_score is not None else None,
            "PPS_Produkt_Pelne_MTE (pkt)": round(pps_full_mte, 2) if pps_full_mte is not None else None,
            "Uzycie_Produkty_BigTech (%)": _matrix_mean_pct(PRODUCT_PLATFORM_MATRIX, mech),
            "FTI_Testy_Fuzzing (pkt)": round(fti_score, 2) if fti_score is not None else None,
            "Uzycie_Fuzzing_CI (%)": _fuzzing_ci_pct_for_mech(mech, oss_fuzz_scan),
            "S_dom_celowosc (%)": round(s_dom * 100.0, 1) if s_dom is not None else None,
            "M_chmura_ochrona (%)": round(e_prod * 100.0, 1) if e_prod is not None else None,
            "D_CVE_fuzzing (%)": round(d_cve * 100.0, 1) if d_cve is not None else None,
            "C_cloud_rachunek": round(c_cloud, 4) if c_cloud is not None else None,
            "r_T_czas": round(rt_avg, 4) if rt_avg is not None else None,
            "r_M_pamiec": round(rm_avg, 4) if rm_avg is not None else None,
            "r_bin_rozmiar": round(r_bin, 2) if r_bin is not None else None,
            "Wymaga_LTO_ABI": "TAK" if req_lto else "NIE",
            "Wymaga_Sprzetu_MTE": "TAK" if req_mte else "NIE",
            "AWS_Fargate_USD_1000h": _prov_mean("AWS_Fargate_Graviton"),
            "GCP_CloudRun_USD_1000h": _prov_mean("GCP_Cloud_Run"),
            "Azure_Apps_USD_1000h": _prov_mean("Azure_Container_Apps"),
            "_naive_ratio": naive_ratio,
            "_cost_only_woc": cost_only_woc,
            "_cost_size_woc": cost_size_woc,
        })

    for score_col, rank_col in (
        ("WOC_Chmura (pkt)", "Miejsce_WOC"),
        ("PPS_Produkt (pkt)", "Miejsce_PPS_Produkt"),
        ("FTI_Testy_Fuzzing (pkt)", "Miejsce_FTI_Testy"),
    ):
        valid_sub = sorted([r for r in author_rows if r.get(score_col) is not None], key=lambda r: float(r[score_col]), reverse=True)
        for idx, r in enumerate(valid_sub, start=1):
            r[rank_col] = idx

    scored = sorted([r for r in author_rows if r["WOC_Chmura (pkt)"] is not None], key=lambda r: float(r["WOC_Chmura (pkt)"]), reverse=True)
    return scored + [r for r in author_rows if r["WOC_Chmura (pkt)"] is None]


def compute_cross_validation_matrix(author_rows):
    deployable = [
        r for r in author_rows
        if r.get("Mechanizm") not in ("pac", "bti")
        and all(
            r.get(col) not in (None, "")
            for col in (
                "WOC_Chmura (pkt)", "PPS_Produkt (pkt)", "FTI_Testy_Fuzzing (pkt)",
                "Uzycie_w_Chmurze_OS (%)", "Uzycie_Produkty_BigTech (%)", "Uzycie_Fuzzing_CI (%)",
            )
        )
    ]
    if len(deployable) < 4:
        return []

    metrics = (("WOC_Chmura", "WOC_Chmura (pkt)"), ("PPS_Produkt", "PPS_Produkt (pkt)"), ("FTI_Testy", "FTI_Testy_Fuzzing (pkt)"))
    worlds = (("Chmura_Linux_pct", "Uzycie_w_Chmurze_OS (%)"), ("Produkty_BigTech_pct", "Uzycie_Produkty_BigTech (%)"), ("Fuzzing_CI_pct", "Uzycie_Fuzzing_CI (%)"))
    out = []
    for m_label, m_col in metrics:
        m_vals = [float(r[m_col]) for r in deployable]
        row = {"Nasza_Metryka": m_label, "Liczba_Profili": len(deployable)}
        for w_key, w_col in worlds:
            rho, p_val = spearman_correlation(m_vals, [float(r[w_col]) for r in deployable])
            row[f"Spearman_{w_key}"] = rho
            row[f"p_{w_key}"] = p_val
        out.append(row)
    return out


def compute_parameter_sensitivity(efficacy_rows, perf_summary_rows, binary_metrics=None, attack_classes=None, system_scan=None, oss_fuzz_scan=None):
    grid = (
        ("Domyslna (tau_c=5%, tau_p=25%, dso=0.25)", {}),
        ("Rygorystyczny budzet chmury (tau_c=3%)", {"tau_cloud": 0.03}),
        ("Luzny budzet chmury (tau_c=10%)", {"tau_cloud": 0.10}),
        ("Niski budzet produktu (tau_p=15%)", {"tau_product": 0.15}),
        ("Wysoki budzet produktu (tau_p=35%)", {"tau_product": 0.35}),
        ("Silniejsza bariera DSO LTO (dso=0.15)", {"dso_lto_factor": 0.15}),
        ("Slabsza bariera DSO LTO (dso=0.40)", {"dso_lto_factor": 0.40}),
    )
    out = []
    for label, overrides in grid:
        rows = compute_author_metrics(
            efficacy_rows, perf_summary_rows, binary_metrics=binary_metrics,
            attack_classes=attack_classes, params=overrides, system_scan=system_scan, oss_fuzz_scan=oss_fuzz_scan,
        )
        dep = [r for r in rows if r["Mechanizm"] not in ("pac", "bti") and r["WOC_Chmura (pkt)"] is not None]
        if not dep:
            continue
        standalone = [r for r in dep if r["Mechanizm"] not in ("cfi_pac_bti_mte", "cfi_pac_bti_mte_fortify_bounds")]
        out.append({
            "Konfiguracja_Parametrow": label,
            "Lider_WOC_Chmura": max(dep, key=lambda r: float(r["WOC_Chmura (pkt)"]))["Mechanizm"],
            "Lider_PPS_Produkt": max(dep, key=lambda r: float(r["PPS_Produkt (pkt)"]))["Mechanizm"],
            "Lider_FTI_Sanitizer": max(standalone or dep, key=lambda r: float(r["FTI_Testy_Fuzzing (pkt)"]))["Mechanizm"],
        })
    return out


def validate_metrics_against_practice(author_rows, system_scan=None, oss_fuzz_scan=None, is_emulated=False):
    checks = []
    p_weights = [derive_cloud_weights(t)[0] for t in CLOUD_PROVIDER_TARIFFS.values()]
    mc_cpu, mc_ram = average_multicloud_weights()
    checks.append({
        "Metryka": "C_cloud",
        "Test": "Wagi CPU/RAM z cennikow AWS Fargate, GCP Cloud Run, Azure Container Apps",
        "Wartosc": f"w_CPU={mc_cpu*100:.1f}%, w_RAM={mc_ram*100:.1f}% (rozrzut {(max(p_weights)-min(p_weights))*100:.1f} pp)",
        "Spearman_rho": None, "p_value": None, "Status": "OK",
    })
    if is_emulated:
        checks.append({
            "Metryka": "C_cloud",
            "Test": "Wykryto emulacje programowa CPU (QEMU TCG)",
            "Wartosc": "Narzut r_T dla MTE/HWASan zawyzony przez emulacje; uzywaj QEMU tylko do oceny skutecznosci (%)",
            "Spearman_rho": None, "p_value": None, "Status": "UWAGA_EMULACJA",
        })

    deployable = [
        r for r in author_rows
        if r.get("Mechanizm") not in ("pac", "bti")
        and all(r.get(c) not in (None, "") for c in ("WOC_Chmura (pkt)", "PPS_Produkt (pkt)", "FTI_Testy_Fuzzing (pkt)"))
    ]
    missing_bti = any(r.get("Mechanizm") == "cfi_pac_bti" and r.get("PPS_Produkt (pkt)") in (None, "") for r in author_rows)

    if len(deployable) >= 4:
        by_woc = sorted(deployable, key=lambda r: float(r["WOC_Chmura (pkt)"]), reverse=True)
        rho_c, p_c = spearman_correlation([float(r["WOC_Chmura (pkt)"]) for r in by_woc], [float(r["Uzycie_w_Chmurze_OS (%)"]) for r in by_woc])
        top2_ok = all(float(x["Uzycie_w_Chmurze_OS (%)"]) >= 65.0 for x in by_woc[:2])
        checks.append({
            "Metryka": "WOC_Chmura",
            "Test": f"TOP-2 ({by_woc[0]['Mechanizm']}, {by_woc[1]['Mechanizm']}) vs skan ELF systemu",
            "Wartosc": f"TOP-1={by_woc[0]['Uzycie_w_Chmurze_OS (%)']}%, TOP-2={by_woc[1]['Uzycie_w_Chmurze_OS (%)']}%",
            "Spearman_rho": rho_c, "p_value": p_c,
            "Status": "OK" if top2_ok else ("BRAK_BTI_HOSTA" if missing_bti else "CZESCIOWE"),
        })

        by_pps = sorted(deployable, key=lambda r: float(r["PPS_Produkt (pkt)"]), reverse=True)
        rho_p, p_p = spearman_correlation([float(r["PPS_Produkt (pkt)"]) for r in by_pps], [float(r["Uzycie_Produkty_BigTech (%)"]) for r in by_pps])
        checks.append({
            "Metryka": "PPS_Produkt",
            "Test": f"Lider ({by_pps[0]['Mechanizm']}) vs macierz 5 platform produkcyjnych ARM64",
            "Wartosc": (
                f"#1={by_pps[0]['Mechanizm']} (wariant cfi_pac_bti niedostepny: brak BTI w hypervisorze)"
                if missing_bti else f"#1={by_pps[0]['Mechanizm']} ({by_pps[0]['PPS_Produkt (pkt)']} pkt)"
            ),
            "Spearman_rho": rho_p, "p_value": p_p,
            "Status": "BRAK_BTI_HOSTA" if missing_bti else ("OK" if (rho_p or 0) >= 0.70 else "CZESCIOWE"),
        })

        by_fti = sorted(deployable, key=lambda r: float(r["FTI_Testy_Fuzzing (pkt)"]), reverse=True)
        standalone = [r for r in by_fti if r["Mechanizm"] not in ("cfi_pac_bti_mte", "cfi_pac_bti_mte_fortify_bounds")]
        top_san = standalone[0] if standalone else by_fti[0]
        rho_f, p_f = spearman_correlation([float(r["FTI_Testy_Fuzzing (pkt)"]) for r in by_fti], [float(r["Uzycie_Fuzzing_CI (%)"]) for r in by_fti])
        checks.append({
            "Metryka": "FTI_Testy",
            "Test": f"Lider sanitizerow ({top_san['Mechanizm']}) vs macierz 4 platform CI/Fuzzingu",
            "Wartosc": f"#1={top_san['Mechanizm']} ({top_san['FTI_Testy_Fuzzing (pkt)']} pkt)",
            "Spearman_rho": rho_f, "p_value": p_f,
            "Status": "OK" if top_san["Mechanizm"] in ("asan", "hwasan") else "CZESCIOWE",
        })

    ablation_rows = []
    abl_sub = [r for r in deployable if r.get("_naive_ratio") is not None]
    if len(abl_sub) >= 4:
        cloud_target = [float(r["Uzycie_w_Chmurze_OS (%)"]) for r in abl_sub]
        for label, key in (
            ("1. Surowy iloraz E_prod / C_cloud", "_naive_ratio"),
            ("2. + prog budzetu chmurowego (tau_cloud=5%)", "_cost_only_woc"),
            ("3. + rozmiar binarki ln(r_bin) i dostepnosc MTE", "_cost_size_woc"),
            ("4. Pelny wzor WOC (+ zgodnosc ABI .so)", "WOC_Chmura (pkt)"),
        ):
            vals = [float(r[key]) for r in abl_sub]
            rho_abl, _ = spearman_correlation(vals, cloud_target)
            ablation_rows.append({
                "Etap_Wzoru": label,
                "Zwyciezca_1_Miejsca": max(abl_sub, key=lambda x: float(x[key]))["Mechanizm"],
                "Spearman_vs_Chmura": rho_abl,
            })

    return checks, ablation_rows


def _detect_emulated_environment(out_dir):
    env_path = Path(out_dir) / "benchmark_environment.json"
    if not env_path.is_file():
        return False
    try:
        meta = json.loads(env_path.read_text(encoding="utf-8"))
        if meta.get("is_emulated_cpu"):
            return True
        note = str(meta.get("environment_note") or "").lower()
        cpu_lines = " ".join(meta.get("cpuinfo_summary") or []).lower()
        return ("qemu" in note) or ("0x00" in cpu_lines and "0x051" in cpu_lines)
    except Exception:
        return False


def run_full_validation_pipeline(
    output_dir, efficacy_rows=None, perf_summary_rows=None, binary_metrics=None,
    attack_classes=None, scan_dirs=("/usr/bin", "/usr/lib"), max_scan_binaries=100,
    oss_fuzz_dir=None, rescan_host=False,
):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    efficacy_rows = _read_csv(out / "benchmark_efficacy_data.csv") if efficacy_rows is None else efficacy_rows
    perf_summary_rows = _read_csv(out / "benchmark_summary.csv") if perf_summary_rows is None else perf_summary_rows
    binary_metrics = _read_csv(out / "benchmark_binary_size.csv") if binary_metrics is None else binary_metrics

    scan_json_path = out / "benchmark_system_packages_scan.json"
    if scan_json_path.is_file() and not rescan_host:
        system_scan = json.loads(scan_json_path.read_text(encoding="utf-8"))
    else:
        system_scan = scan_system_elf_binaries(search_dirs=scan_dirs, max_binaries=max_scan_binaries)
        scan_json_path.write_text(json.dumps(system_scan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    _write_csv(out / "benchmark_system_packages_scan.csv", [
        {
            "Cecha_ELF": feat, "Liczba_Pakietow": system_scan["counts"][feat],
            "Wszystkie_Zbadane_ELF": system_scan["scanned_elf_count"],
            "Udzial_w_Systemie (%)": system_scan["percentages"][feat],
            "Architektura_Systemu": system_scan["dominant_elf_arch"],
        }
        for feat in system_scan["counts"]
    ])
    if system_scan.get("flagship_binaries"):
        _write_csv(out / "benchmark_cloud_flagship_binaries.csv", system_scan["flagship_binaries"])
    if system_scan.get("scanned_binaries"):
        _write_csv(out / "benchmark_scanned_elf_list.csv", system_scan["scanned_binaries"])

    oss_fuzz_scan = scan_oss_fuzz_projects(oss_fuzz_dir) if oss_fuzz_dir else None
    if oss_fuzz_scan:
        (out / "benchmark_oss_fuzz_scan.json").write_text(json.dumps(oss_fuzz_scan, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    _write_csv(out / "benchmark_company_adoption_matrix.csv", build_incidence_table_rows())
    author_rows = compute_author_metrics(efficacy_rows, perf_summary_rows, binary_metrics=binary_metrics, attack_classes=attack_classes, system_scan=system_scan, oss_fuzz_scan=oss_fuzz_scan)
    _write_csv(out / "benchmark_author_metrics.csv", author_rows)

    checks, ablation_rows = validate_metrics_against_practice(author_rows, system_scan=system_scan, oss_fuzz_scan=oss_fuzz_scan, is_emulated=_detect_emulated_environment(out))
    _write_csv(out / "benchmark_metrics_validation.csv", checks)
    _write_csv(out / "benchmark_metrics_ablation.csv", ablation_rows)

    sens_rows = compute_parameter_sensitivity(efficacy_rows, perf_summary_rows, binary_metrics=binary_metrics, attack_classes=attack_classes, system_scan=system_scan, oss_fuzz_scan=oss_fuzz_scan)
    _write_csv(out / "benchmark_metrics_sensitivity.csv", sens_rows)

    cross_matrix = compute_cross_validation_matrix(author_rows)
    _write_csv(out / "benchmark_cross_validation_matrix.csv", cross_matrix)
    plot_validation_charts(out, author_rows, checks, ablation_rows, system_scan=system_scan, cross_matrix=cross_matrix)
    return {"system_scan": system_scan, "oss_fuzz_scan": oss_fuzz_scan, "author_rows": author_rows, "validation_checks": checks, "ablation_rows": ablation_rows, "sensitivity_rows": sens_rows, "cross_validation_matrix": cross_matrix}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Oblicza metryki autorskie WOC, PPS i FTI (zob. docs/AUTHOR_METRICS.md).")
    parser.add_argument("--results-dir", default=None, help="Katalog wynikow (np. results/aws_graviton4).")
    parser.add_argument("--scan-only", action="store_true", help="Skanuje tylko pliki ELF biezacego systemu.")
    parser.add_argument("--rescan-host", action="store_true", help="Wymusza nowy skan ELF zamiast uzycia zapisanego JSON.")
    parser.add_argument("--oss-fuzz-dir", default=None, help="Sciezka do klonu repozytorium google/oss-fuzz.")
    parser.add_argument("--max-binaries", type=int, default=100, help="Limit skanowanych plikow ELF ze stalej bazy (domyslnie 100).")
    args = parser.parse_args(argv)

    if args.scan_only:
        scan = scan_system_elf_binaries(max_binaries=args.max_binaries)
        print(
            f"Tryb: {scan.get('corpus_mode')} | Architektura: {scan['dominant_elf_arch']} | "
            f"Zbadane ELF: {scan['scanned_elf_count']}"
        )
        if scan.get("missing_from_corpus"):
            print(f"  Pominiete (brak w systemie): {', '.join(scan['missing_from_corpus'])}")
        for k in ("pac_bti", "canary", "fortify", "pac_only", "bti_only", "cfi", "scudo", "mte", "hwasan", "asan"):
            print(f"  {k:12s}: {scan['counts'][k]:4d} / {scan['scanned_elf_count']} ({scan['percentages'][k]:5.1f}%)")
        if args.oss_fuzz_dir:
            oss = scan_oss_fuzz_projects(args.oss_fuzz_dir)
            if oss:
                print(f"\nGoogle OSS-Fuzz C/C++ (n={oss['c_cpp_projects_count']}):")
                for sk, sp in oss["percentages"].items():
                    print(f"  {sk:12s}: {oss['counts'][sk]:4d} ({sp:5.1f}%)")
        return 0

    if not args.results_dir:
        print("[!] Podaj --results-dir <katalog> lub uzyj --scan-only.")
        return 2

    res = run_full_validation_pipeline(args.results_dir, max_scan_binaries=args.max_binaries, oss_fuzz_dir=args.oss_fuzz_dir, rescan_host=args.rescan_host)
    for row in res["author_rows"]:
        woc = f"#{row['Miejsce_WOC']} ({row['WOC_Chmura (pkt)']:.2f})" if row.get("WOC_Chmura (pkt)") is not None else "N/A"
        pps = f"#{row['Miejsce_PPS_Produkt']} ({row['PPS_Produkt (pkt)']:.2f})" if row.get("PPS_Produkt (pkt)") is not None else "N/A"
        fti = f"#{row['Miejsce_FTI_Testy']} ({row['FTI_Testy_Fuzzing (pkt)']:.2f})" if row.get("FTI_Testy_Fuzzing (pkt)") is not None else "N/A"
        print(f"  {row['Mechanizm']:32s} | WOC: {woc:12s} | PPS: {pps:12s} | FTI: {fti:12s}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
