"""
Testy jednostkowe wszystkich autorskich metryk (C_cloud, S_dom, WOC_Chmura, PPS_Produkt, FTI_Testy),
zywego skanera binarek ELF, skanera projektow Google OSS-Fuzz oraz macierzy walidacji krzyzowej 3x3.
"""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from validate_metrics_practice import (
    CLOUD_PROVIDER_TARIFFS,
    COMPANY_ADOPTION_MATRIX,
    average_multicloud_weights,
    compute_author_metrics,
    compute_cross_validation_matrix,
    derive_cloud_weights,
    inspect_elf_hardening,
    scan_oss_fuzz_projects,
    scan_system_elf_binaries,
    spearman_correlation,
    validate_metrics_against_practice,
)


def _sample_armv9_benchmark_dataset(include_mte=False):
    """Buduje realistyczny zestaw wynikow z naszych eksperymentow C/C++ (z MTE lub bez MTE)."""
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

    detected_matrix = {
        "pac": {"D1_stack_smash"},
        "bti": {"D4_bti_landing"},
        "pac_bti": {"D1_stack_smash", "D4_bti_landing"},
        "canary": {"D1_stack_smash", "P2_stack_overflow"},
        "cfi": {"D2_indirect_call_hijack", "D3_vtable_hijack", "D4_bti_landing"},
        "cfi_pac_bti": {"D1_stack_smash", "D2_indirect_call_hijack", "D3_vtable_hijack", "D4_bti_landing"},
        "scudo": {"P1_heap_overflow", "M1_use_after_free", "M2_double_free"},
        "hwasan": {
            "P1_heap_overflow", "P2_stack_overflow", "P3_global_overflow",
            "P4_heap_oob_read", "P5_subgranule_overflow",
            "M1_use_after_free", "M2_double_free", "M3_stack_use_after_scope",
        },
        "asan": {
            "P1_heap_overflow", "P2_stack_overflow", "P3_global_overflow",
            "P4_heap_oob_read", "P5_subgranule_overflow",
            "M1_use_after_free", "M2_double_free", "M3_stack_use_after_scope", "D1_stack_smash",
        },
    }

    perf_rows = [
        {"Grupa": "App", "Wariant": "disp_D0_base", "Mediana czasu (s)": 1.00, "Mediana RAM (KB)": 1000},
        {"Grupa": "App", "Wariant": "disp_D0_pac", "Mediana czasu (s)": 1.01, "Mediana RAM (KB)": 1000},
        {"Grupa": "App", "Wariant": "disp_D0_bti", "Mediana czasu (s)": 1.00, "Mediana RAM (KB)": 1000},
        {"Grupa": "App", "Wariant": "disp_D0_pac_bti", "Mediana czasu (s)": 1.01, "Mediana RAM (KB)": 1000},
        {"Grupa": "App", "Wariant": "disp_D0_canary", "Mediana czasu (s)": 1.03, "Mediana RAM (KB)": 1000},
        {"Grupa": "App", "Wariant": "disp_D0_cfi", "Mediana czasu (s)": 1.02, "Mediana RAM (KB)": 1000},
        {"Grupa": "App", "Wariant": "disp_D0_cfi_pac_bti", "Mediana czasu (s)": 1.02, "Mediana RAM (KB)": 1000},
        {"Grupa": "App", "Wariant": "disp_D0_scudo", "Mediana czasu (s)": 1.18, "Mediana RAM (KB)": 1150},
        {"Grupa": "App", "Wariant": "disp_D0_hwasan", "Mediana czasu (s)": 3.20, "Mediana RAM (KB)": 1800},
        {"Grupa": "App", "Wariant": "disp_D0_asan", "Mediana czasu (s)": 2.50, "Mediana RAM (KB)": 2600},
    ]

    bin_metrics = [
        {"Wariant": "disp_D0_base", "Rozmiar binarki (B)": 15_000},
        {"Wariant": "disp_D0_pac", "Rozmiar binarki (B)": 16_000},
        {"Wariant": "disp_D0_bti", "Rozmiar binarki (B)": 16_000},
        {"Wariant": "disp_D0_pac_bti", "Rozmiar binarki (B)": 16_000},
        {"Wariant": "disp_D0_canary", "Rozmiar binarki (B)": 16_500},
        {"Wariant": "disp_D0_cfi", "Rozmiar binarki (B)": 15_500},
        {"Wariant": "disp_D0_cfi_pac_bti", "Rozmiar binarki (B)": 16_000},
        {"Wariant": "disp_D0_scudo", "Rozmiar binarki (B)": 146_000},
        {"Wariant": "disp_D0_hwasan", "Rozmiar binarki (B)": 767_000},
        {"Wariant": "disp_D0_asan", "Rozmiar binarki (B)": 1_800_000},
    ]

    if include_mte:
        detected_matrix.update({
            "mte_async": {
                "P1_heap_overflow", "P2_stack_overflow", "P4_heap_oob_read",
                "M1_use_after_free", "M2_double_free", "M3_stack_use_after_scope",
            },
            "mte_sync": {
                "P1_heap_overflow", "P2_stack_overflow", "P4_heap_oob_read",
                "M1_use_after_free", "M2_double_free", "M3_stack_use_after_scope",
            },
            "cfi_pac_bti_mte": {
                "P1_heap_overflow", "P2_stack_overflow", "P4_heap_oob_read",
                "M1_use_after_free", "M2_double_free", "M3_stack_use_after_scope",
                "D1_stack_smash", "D2_indirect_call_hijack", "D3_vtable_hijack", "D4_bti_landing",
            },
            "cfi_pac_bti_mte_fortify_bounds": {
                "P1_heap_overflow", "P2_stack_overflow", "P3_global_overflow",
                "P4_heap_oob_read", "P5_subgranule_overflow",
                "M1_use_after_free", "M2_double_free", "M3_stack_use_after_scope",
                "D1_stack_smash", "D2_indirect_call_hijack", "D3_vtable_hijack", "D4_bti_landing",
            },
        })
        perf_rows.extend([
            {"Grupa": "App", "Wariant": "disp_D0_mte_async", "Mediana czasu (s)": 1.18, "Mediana RAM (KB)": 1120},
            {"Grupa": "App", "Wariant": "disp_D0_mte_sync", "Mediana czasu (s)": 1.24, "Mediana RAM (KB)": 1120},
            {"Grupa": "App", "Wariant": "disp_D0_cfi_pac_bti_mte", "Mediana czasu (s)": 1.25, "Mediana RAM (KB)": 1130},
            {"Grupa": "App", "Wariant": "disp_D0_cfi_pac_bti_mte_fortify_bounds", "Mediana czasu (s)": 1.27, "Mediana RAM (KB)": 1130},
        ])
        bin_metrics.extend([
            {"Wariant": "disp_D0_mte_async", "Rozmiar binarki (B)": 146_000},
            {"Wariant": "disp_D0_mte_sync", "Rozmiar binarki (B)": 146_000},
            {"Wariant": "disp_D0_cfi_pac_bti_mte", "Rozmiar binarki (B)": 152_000},
            {"Wariant": "disp_D0_cfi_pac_bti_mte_fortify_bounds", "Rozmiar binarki (B)": 152_000},
        ])

    efficacy_rows = []
    for mech, hits in detected_matrix.items():
        for atk, cls_name in attack_classes.items():
            is_hit = atk in hits
            delayed = (
                (mech == "canary" and atk == "P2_stack_overflow")
                or (mech == "scudo" and atk == "P1_heap_overflow")
                or (mech == "mte_async" and is_hit)
            )
            prev = 0 if delayed else (10 if is_hit else 0)
            efficacy_rows.append({
                "Atak": atk,
                "Klasa ataku": cls_name,
                "Wariant": f"sim_{mech}",
                "Mechanizm": mech,
                "Liczba_Prob": 10,
                "Wykryte_Proby": 10 if is_hit else 0,
                "Prewencja_Potwierdzona_Proby": prev,
                "Sanitizer": mech if is_hit else "Brak",
            })

    mock_cloud_scan = {
        "scanned_elf_count": 300,
        "dominant_elf_arch": "aarch64",
        "percentages": {
            "pac_bti": 95.0,
            "canary": 92.0,
            "fortify": 88.0,
            "pac_only": 0.0,
            "bti_only": 0.0,
            "cfi": 1.0,
            "scudo": 0.0,
            "mte": 0.0,
            "hwasan": 0.0,
            "asan": 0.0,
        },
    }
    return attack_classes, efficacy_rows, perf_rows, bin_metrics, mock_cloud_scan


class AuthorMetricsValidationTests(unittest.TestCase):
    def test_cloud_weights_are_derived_from_real_provider_tariffs(self):
        # Dla proporcji 2 vCPU : 8 GB RAM we wszystkich trzech chmurach udzial CPU to ok. 66-71%
        for name, tariff in CLOUD_PROVIDER_TARIFFS.items():
            with self.subTest(provider=name):
                w_cpu, w_ram, hourly_usd = derive_cloud_weights(tariff)
                self.assertAlmostEqual(w_cpu + w_ram, 1.0, places=6)
                self.assertGreater(w_cpu, 0.65)
                self.assertLess(w_cpu, 0.72)
                self.assertGreater(hourly_usd, 0.0)

        mc_cpu, mc_ram = average_multicloud_weights()
        self.assertAlmostEqual(mc_cpu + mc_ram, 1.0, places=6)

    def test_company_adoption_matrix_covers_all_three_real_environments(self):
        # Sprawdzamy, czy baza wdrozen zawiera udokumentowane firmy dla wszystkich 3 metryk
        self.assertGreaterEqual(len(COMPANY_ADOPTION_MATRIX), 12)
        covered_metrics = {row["Metryka_Docelowa"] for row in COMPANY_ADOPTION_MATRIX}
        self.assertEqual(covered_metrics, {"WOC_Chmura", "PPS_Produkt", "FTI_Testy"})
        for row in COMPANY_ADOPTION_MATRIX:
            self.assertTrue(row["Zrodlo_Weryfikowalne"])

    def test_glibc_baseline_double_free_is_not_credited_to_stack_canary(self):
        # W scenariuszu M2 komunikat z alokatora glibc nie moze nabijac punktow kanarkowi stosu
        efficacy = [
            {
                "Atak": "M2_double_free",
                "Klasa ataku": "Temporal (pamiec)",
                "Wariant": "kv_M2_canary",
                "Mechanizm": "canary",
                "Liczba_Prob": 10,
                "Wykryte_Proby": 10,
                "Prewencja_Potwierdzona_Proby": 10,
                "Sanitizer": "glibc allocator",
            },
            {
                "Atak": "D1_stack_smash",
                "Klasa ataku": "Control Flow",
                "Wariant": "disp_D1_canary",
                "Mechanizm": "canary",
                "Liczba_Prob": 10,
                "Wykryte_Proby": 10,
                "Prewencja_Potwierdzona_Proby": 10,
                "Sanitizer": "Stack Canary",
            },
        ]
        perf = [
            {"Grupa": "KV_Store", "Wariant": "kv_M0_base", "Mediana czasu (s)": 1.0, "Mediana RAM (KB)": 1000},
            {"Grupa": "KV_Store", "Wariant": "kv_M0_canary", "Mediana czasu (s)": 1.02, "Mediana RAM (KB)": 1000},
        ]
        rows = compute_author_metrics(efficacy, perf)
        canary_row = next(r for r in rows if r["Mechanizm"] == "canary")
        self.assertEqual(canary_row["S_dom_celowosc (%)"], 100.0)
        self.assertLess(canary_row["D_CVE_fuzzing (%)"], 55.0)

    def test_all_three_author_metrics_match_their_respective_industry_usage(self):
        # Sprawdzamy na raz wszystkie 3 metryki decyzyjne (WOC_Chmura, PPS_Produkt, FTI_Testy)
        # zarowno dla instancji chmurowych bez MTE, jak i dla pelnego srodowiska z MTE (QEMU).
        for include_mte in (False, True):
            with self.subTest(include_mte=include_mte):
                atk_cls, eff, perf, bins, scan = _sample_armv9_benchmark_dataset(include_mte=include_mte)
                author_rows = compute_author_metrics(
                    eff,
                    perf,
                    binary_metrics=bins,
                    attack_classes=atk_cls,
                    system_scan=scan,
                )
                checks, ablation = validate_metrics_against_practice(author_rows, system_scan=scan)
                cross = compute_cross_validation_matrix(author_rows)

                # 1. WOC_Chmura: #1 pac_bti, #2 canary, a na koncu asan i hwasan
                self.assertEqual(author_rows[0]["Mechanizm"], "pac_bti")
                self.assertEqual(author_rows[1]["Mechanizm"], "canary")
                self.assertIn(author_rows[-1]["Mechanizm"], ("asan", "hwasan"))

                # 2. PPS_Produkt (produkty Big Tech jak Chrome, Android, iOS):
                # bez MTE #1 musi wygrac cfi_pac_bti, a przy pelnym sprzecie MTE (PPS_Produkt_Pelne_MTE) profil z MTE
                by_pps = sorted(author_rows, key=lambda r: r["PPS_Produkt (pkt)"], reverse=True)
                self.assertEqual(by_pps[0]["Mechanizm"], "cfi_pac_bti")
                self.assertIn(by_pps[-1]["Mechanizm"], ("asan", "hwasan"))
                if include_mte:
                    by_future_mte = sorted(author_rows, key=lambda r: r["PPS_Produkt_Pelne_MTE (pkt)"], reverse=True)
                    self.assertIn("mte", by_future_mte[0]["Mechanizm"])

                # 3. FTI_Testy (fuzzing i CI/CD jak OSS-Fuzz, ClusterFuzz, Android CI):
                # wsrod pojedynczych sanitizerow #1 to asan, a #2 to hwasan
                standalone_fti = [
                    r for r in author_rows
                    if r["Mechanizm"] not in ("cfi_pac_bti_mte", "cfi_pac_bti_mte_fortify_bounds")
                ]
                standalone_fti.sort(key=lambda r: r["FTI_Testy_Fuzzing (pkt)"], reverse=True)
                self.assertEqual(standalone_fti[0]["Mechanizm"], "asan")
                self.assertEqual(standalone_fti[1]["Mechanizm"], "hwasan")

                # 4. Macierz walidacji krzyzowej 3x3:
                # przekatna musi miec silna dodatnia korelacje Spearmana (>= 0.78), a produkcja vs fuzzing ujemna!
                self.assertEqual(len(cross), 3)
                self.assertGreaterEqual(cross[0]["Spearman_Chmura_Linux_pct"], 0.85)
                self.assertGreaterEqual(cross[1]["Spearman_Produkty_BigTech_pct"], 0.90)
                self.assertGreaterEqual(cross[2]["Spearman_Fuzzing_CI_pct"], 0.78)
                self.assertLess(cross[0]["Spearman_Fuzzing_CI_pct"], -0.45)
                self.assertLess(cross[2]["Spearman_Chmura_Linux_pct"], -0.45)

                # 5. Analiza ablacyjna potwierdza koniecznosc wszystkich czlonow wzoru WOC
                self.assertNotEqual(ablation[0]["Zwyciezca_1_Miejsca"], "pac_bti")
                self.assertEqual(ablation[-1]["Zwyciezca_1_Miejsca"], "pac_bti")
                self.assertTrue(all("POTWIERDZONO" in c["Wniosek"] for c in checks if c["Metryka"] in ("C_cloud", "PPS_Produkt", "FTI_Testy")))

    def test_oss_fuzz_project_yaml_scanner_counts_sanitizers_accurately(self):
        # Sprawdzamy dzialanie zywego parsera plikow project.yaml z repozytorium google/oss-fuzz
        with tempfile.TemporaryDirectory() as tmp:
            projects = Path(tmp) / "projects"
            for idx in range(10):
                pdir = projects / f"lib_c_{idx}"
                pdir.mkdir(parents=True)
                if idx < 7:
                    # Domyslna konfiguracja C++ z jawna lista sanitizerow
                    content = "language: c++\nsanitizers:\n  - address\n  - undefined\n"
                elif idx < 9:
                    # Projekt z wlaczonym dodatkowo Clang CFI (np. biblioteka multimedialna)
                    content = "language: c\nsanitizers:\n  - address\n  - cfi\n"
                else:
                    # Projekt bez sekcji sanitizers (wg specyfikacji OSS-Fuzz dostaje domyslnie address + undefined)
                    content = "language: c++\nmain_repo: https://example.com/repo.git\n"
                (pdir / "project.yaml").write_text(content, encoding="utf-8")

            # Projekt w Pythonie powinien zostac zignorowany przy liczeniu C/C++
            py_dir = projects / "py_proj"
            py_dir.mkdir(parents=True)
            (py_dir / "project.yaml").write_text("language: python\nsanitizers:\n  - address\n", encoding="utf-8")

            res = scan_oss_fuzz_projects(tmp)
            self.assertIsNotNone(res)
            self.assertEqual(res["c_cpp_projects_count"], 10)
            self.assertEqual(res["percentages"]["address"], 100.0)
            self.assertEqual(res["percentages"]["cfi"], 20.0)

    def test_live_elf_scanner_reads_real_binaries(self):
        build_asan = Path(__file__).resolve().parents[1] / "build" / "disp_D0_asan"
        if build_asan.is_file():
            info = inspect_elf_hardening(build_asan)
            self.assertIsNotNone(info)
            self.assertEqual(info["arch"], "aarch64")
            self.assertTrue(info["asan"])

        build_dir = Path(__file__).resolve().parents[1] / "build"
        build_cfi = build_dir / "disp_D0_cfi"
        if build_cfi.is_file():
            info_cfi = inspect_elf_hardening(build_cfi)
            self.assertIsNotNone(info_cfi)
            self.assertTrue(info_cfi["cfi"])

        for bname, exp_pac, exp_bti in (
            ("disp_D0_base", False, False),
            ("disp_D0_pac", True, False),
            ("disp_D0_bti", False, True),
            ("disp_D0_pac_bti", True, True),
        ):
            bpath = build_dir / bname
            if bpath.is_file():
                binfo = inspect_elf_hardening(bpath)
                self.assertEqual(binfo["pac"], exp_pac, bname)
                self.assertEqual(binfo["bti"], exp_bti, bname)
                self.assertEqual(binfo["pac_bti"], exp_pac and exp_bti, bname)

        scan = scan_system_elf_binaries(search_dirs=("/usr/bin", "/usr/lib"), max_binaries=40)
        if scan["scanned_elf_count"] > 0:
            self.assertIn("canary", scan["percentages"])
            self.assertEqual(scan["percentages"]["asan"], 0.0)
            if scan["dominant_elf_arch"] in ("aarch64", "x86_64"):
                self.assertGreater(scan["percentages"]["pac_bti"], 50.0)

    def test_woc_top2_validation_ignores_standalone_pac_even_with_higher_canary_overhead(self):
        atk_cls, eff, perf, bins, scan = _sample_armv9_benchmark_dataset(include_mte=False)
        for row in perf:
            if row["Wariant"] == "disp_D0_canary":
                row["Mediana czasu (s)"] = 1.04
        author_rows = compute_author_metrics(
            eff, perf, binary_metrics=bins, attack_classes=atk_cls, system_scan=scan
        )
        checks, _ = validate_metrics_against_practice(author_rows, system_scan=scan)
        top2_check = next(c for c in checks if "TOP-2" in c["Test_Walidacyjny"])
        self.assertIn("POTWIERDZONO", top2_check["Wniosek"])
        self.assertIn("pac_bti", top2_check["Test_Walidacyjny"])
        self.assertIn("canary", top2_check["Test_Walidacyjny"])

    def test_oss_fuzz_inline_list_is_case_insensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "projects" / "demo"
            pdir.mkdir(parents=True)
            (pdir / "project.yaml").write_text("language: C++\nsanitizers: [Address, CFI]\n", encoding="utf-8")
            res = scan_oss_fuzz_projects(tmp)
            self.assertIsNotNone(res)
            self.assertEqual(res["counts"]["address"], 1)
            self.assertEqual(res["counts"]["cfi"], 1)

    def test_spearman_handles_ties_and_perfect_monotonic_data(self):
        rho_pos, p_pos = spearman_correlation([1, 2, 3, 4, 5], [10, 20, 30, 40, 50])
        self.assertEqual(rho_pos, 1.0)
        self.assertEqual(p_pos, 0.0)

        rho_neg, _ = spearman_correlation([1, 2, 3, 4, 5], [50, 40, 30, 20, 10])
        self.assertEqual(rho_neg, -1.0)


if __name__ == "__main__":
    unittest.main()
