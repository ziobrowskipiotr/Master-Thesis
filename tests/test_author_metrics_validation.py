"""
Testy regresyjne modułu author_metrics.py:
- wyprowadzenie wag C_cloud z cenników 3 chmur,
- jawność macierzy incydencji {0.0, 0.5, 1.0} bez sztucznych ułamków,
- rankingi WOC, PPS i FTI oraz analiza wrażliwości progów,
- obsługa braku BTI (Azure Hyper-V) i ostrzeżenia o emulacji (QEMU TCG),
- deterministyczny test skanera ELF64 niezależny od dystrybucji hosta.
"""

from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from author_metrics import (
    CANONICAL_ELF_EXECUTABLES,
    CANONICAL_ELF_LIBRARIES,
    CLOUD_PROVIDER_TARIFFS,
    FUZZING_CI_MATRIX,
    PRODUCT_PLATFORM_MATRIX,
    average_multicloud_weights,
    build_incidence_table_rows,
    compute_author_metrics,
    compute_cross_validation_matrix,
    compute_parameter_sensitivity,
    derive_cloud_weights,
    inspect_elf_hardening,
    scan_oss_fuzz_projects,
    scan_system_elf_binaries,
    spearman_correlation,
    validate_metrics_against_practice,
)


def _sample_armv9_benchmark_dataset(include_mte=False):
    """Syntetyczny zbiór regresyjny sprawdzający logikę wzorów WOC, PPS i FTI."""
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
            "pac_bti": 69.8,
            "canary": 93.6,
            "fortify": 85.3,
            "pac_only": 15.6,
            "bti_only": 0.3,
            "cfi": 0.0,
            "scudo": 0.0,
            "mte": 0.0,
            "hwasan": 0.0,
            "asan": 0.0,
        },
    }
    return attack_classes, efficacy_rows, perf_rows, bin_metrics, mock_cloud_scan


def _build_synthetic_aarch64_elf_with_pac_bti():
    """Tworzy minimalny poprawny plik ELF64 AArch64 z notatką GNU_PROPERTY PAC+BTI do testów na dowolnym hoście."""
    desc = struct.pack("<III", 0xC0000000, 4, 0x3) + b"\x00\x00\x00\x00"
    note = struct.pack("<III", 4, len(desc), 5) + b"GNU\x00" + desc
    ehdr_size = 64
    phdr_size = 56
    note_off = ehdr_size + phdr_size
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,              # ET_DYN (PIE)
        183,            # EM_AARCH64
        1,
        0,
        ehdr_size,      # e_phoff
        0,              # e_shoff
        0,
        ehdr_size,
        phdr_size,
        1,              # e_phnum
        64,
        0,
        0,
    )
    phdr = struct.pack("<IIQQQQQQ", 0x6474E553, 4, note_off, 0, 0, len(note), len(note), 8)
    return ehdr + phdr + note


class AuthorMetricsValidationTests(unittest.TestCase):
    def test_cloud_weights_are_derived_from_real_provider_tariffs(self):
        for name, tariff in CLOUD_PROVIDER_TARIFFS.items():
            with self.subTest(provider=name):
                w_cpu, w_ram, hourly_usd = derive_cloud_weights(tariff)
                self.assertAlmostEqual(w_cpu + w_ram, 1.0, places=6)
                self.assertGreater(w_cpu, 0.65)
                self.assertLess(w_cpu, 0.72)
                self.assertGreater(hourly_usd, 0.0)

        mc_cpu, mc_ram = average_multicloud_weights()
        self.assertAlmostEqual(mc_cpu + mc_ram, 1.0, places=6)

    def test_incidence_matrices_contain_only_discrete_coding(self):
        # Macierze odniesienia mogą zawierać wyłącznie jawne kodowanie {0.0, 0.5, 1.0}, bez zgadywanych ułamków
        for matrix in (PRODUCT_PLATFORM_MATRIX, FUZZING_CI_MATRIX):
            for platform_name, scores in matrix.items():
                for mech, val in scores.items():
                    self.assertIn(val, (0.0, 0.5, 1.0), f"{platform_name}:{mech}={val}")

        flat_rows = build_incidence_table_rows()
        self.assertEqual(len(flat_rows), len(PRODUCT_PLATFORM_MATRIX) + len(FUZZING_CI_MATRIX))

    def test_glibc_baseline_double_free_is_not_credited_to_stack_canary(self):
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

    def test_author_metrics_regression_and_parameter_sensitivity(self):
        for include_mte in (False, True):
            with self.subTest(include_mte=include_mte):
                atk_cls, eff, perf, bins, scan = _sample_armv9_benchmark_dataset(include_mte=include_mte)
                author_rows = compute_author_metrics(
                    eff, perf, binary_metrics=bins, attack_classes=atk_cls, system_scan=scan
                )
                checks, ablation = validate_metrics_against_practice(author_rows, system_scan=scan)
                cross = compute_cross_validation_matrix(author_rows)
                sens = compute_parameter_sensitivity(
                    eff, perf, binary_metrics=bins, attack_classes=atk_cls, system_scan=scan
                )

                deployable_woc = [r for r in author_rows if r["Mechanizm"] not in ("pac", "bti")]
                self.assertEqual(deployable_woc[0]["Mechanizm"], "pac_bti")
                self.assertEqual(deployable_woc[1]["Mechanizm"], "canary")
                self.assertIn(deployable_woc[-1]["Mechanizm"], ("asan", "hwasan"))

                by_pps = sorted(deployable_woc, key=lambda r: r["PPS_Produkt (pkt)"], reverse=True)
                self.assertEqual(by_pps[0]["Mechanizm"], "cfi_pac_bti")
                if include_mte:
                    by_future_mte = sorted(deployable_woc, key=lambda r: r["PPS_Produkt_Pelne_MTE (pkt)"], reverse=True)
                    self.assertIn("mte", by_future_mte[0]["Mechanizm"])

                standalone_fti = [
                    r for r in deployable_woc
                    if r["Mechanizm"] not in ("cfi_pac_bti_mte", "cfi_pac_bti_mte_fortify_bounds")
                ]
                standalone_fti.sort(key=lambda r: r["FTI_Testy_Fuzzing (pkt)"], reverse=True)
                self.assertEqual(standalone_fti[0]["Mechanizm"], "asan")
                self.assertEqual(standalone_fti[1]["Mechanizm"], "hwasan")

                # Uwaga statystyczna: gdy 9 z 11 profili ma w skanie ELF chmury dokładnie 0.0% (remis rang),
                # górne ograniczenie Cauchy'ego-Schwarza dla korelacji Spearmana wynosi sqrt(50/110) ~= 0.6742.
                self.assertEqual(len(cross), 3)
                self.assertGreater(cross[0]["Spearman_Chmura_Linux_pct"], 0.65)
                self.assertGreater(cross[1]["Spearman_Produkty_BigTech_pct"], 0.70)
                self.assertGreater(cross[2]["Spearman_Fuzzing_CI_pct"], 0.65)
                self.assertLess(cross[0]["Spearman_Fuzzing_CI_pct"], -0.40)

                self.assertNotEqual(ablation[0]["Zwyciezca_1_Miejsca"], "pac_bti")
                self.assertEqual(ablation[-1]["Zwyciezca_1_Miejsca"], "pac_bti")
                self.assertTrue(all(c["Status"] == "OK" for c in checks))

                # Liderzy wszystkich 3 metryk muszą być stabilni przy perturbacji progów
                self.assertEqual(len(sens), 7)
                for s_row in sens:
                    self.assertIn(s_row["Lider_WOC_Chmura"], ("pac_bti", "canary"))
                    self.assertEqual(s_row["Lider_PPS_Produkt"], "cfi_pac_bti")
                    self.assertEqual(s_row["Lider_FTI_Sanitizer"], "asan")

    def test_emulation_and_missing_bti_statuses_are_explicit(self):
        atk_cls, eff, perf, bins, scan = _sample_armv9_benchmark_dataset(include_mte=False)
        # Symulacja Azure Hyper-V: warianty wymagające BTI kończą się kodem 78 (0 ważnych prób)
        eff_no_bti = [
            ({**r, "Liczba_Prob": 0, "Wykryte_Proby": 0} if "bti" in r["Mechanizm"] else r)
            for r in eff
        ]
        rows = compute_author_metrics(eff_no_bti, perf, binary_metrics=bins, attack_classes=atk_cls, system_scan=scan)
        checks, _ = validate_metrics_against_practice(rows, system_scan=scan, is_emulated=True)
        statuses = {c["Metryka"]: c["Status"] for c in checks}
        self.assertEqual(statuses["PPS_Produkt"], "BRAK_BTI_HOSTA")
        self.assertTrue(any(c["Status"] == "UWAGA_EMULACJA" for c in checks))

    def test_oss_fuzz_project_yaml_scanner_counts_sanitizers_accurately(self):
        with tempfile.TemporaryDirectory() as tmp:
            projects = Path(tmp) / "projects"
            for idx in range(10):
                pdir = projects / f"lib_c_{idx}"
                pdir.mkdir(parents=True)
                if idx < 7:
                    content = "language: c++\nsanitizers:\n  - address\n  - undefined\n"
                elif idx < 9:
                    content = "language: c\nsanitizers:\n  - address\n  - cfi\n"
                else:
                    content = "language: c++\nmain_repo: https://example.com/repo.git\n"
                (pdir / "project.yaml").write_text(content, encoding="utf-8")

            py_dir = projects / "py_proj"
            py_dir.mkdir(parents=True)
            (py_dir / "project.yaml").write_text("language: python\nsanitizers:\n  - address\n", encoding="utf-8")

            res = scan_oss_fuzz_projects(tmp)
            self.assertIsNotNone(res)
            self.assertEqual(res["c_cpp_projects_count"], 10)
            self.assertEqual(res["percentages"]["address"], 100.0)
            self.assertEqual(res["percentages"]["cfi"], 20.0)

    def test_elf_scanner_is_deterministic_and_host_independent(self):
        # 1. Deterministyczny test na syntetycznym pliku ELF64 AArch64 (nie zależy od dystrybucji hosta)
        with tempfile.TemporaryDirectory() as tmp:
            elf_path = Path(tmp) / "synthetic_arm64_pac_bti"
            elf_path.write_bytes(_build_synthetic_aarch64_elf_with_pac_bti())
            info_syn = inspect_elf_hardening(elf_path)
            self.assertIsNotNone(info_syn)
            self.assertEqual(info_syn["arch"], "aarch64")
            self.assertTrue(info_syn["pac"])
            self.assertTrue(info_syn["bti"])
            self.assertTrue(info_syn["pac_bti"])

        # 2. Jeśli w build/ są zbudowane binarki projektu, weryfikujemy je dodatkowo
        build_dir = Path(__file__).resolve().parents[1] / "build"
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

        # 3. Stała baza kanoniczna musi liczyć dokładnie 50 programów + 50 bibliotek = 100 unikalnych pozycji
        self.assertEqual(len(CANONICAL_ELF_EXECUTABLES), 50)
        self.assertEqual(len(CANONICAL_ELF_LIBRARIES), 50)
        self.assertEqual(len(set(CANONICAL_ELF_EXECUTABLES)), 50)
        self.assertEqual(len(set(CANONICAL_ELF_LIBRARIES)), 50)

        scan = scan_system_elf_binaries(search_dirs=("/usr/bin", "/usr/lib"), max_binaries=30)
        if scan["scanned_elf_count"] > 0:
            self.assertEqual(scan["corpus_mode"], "canonical_100")
            self.assertEqual(scan["percentages"]["asan"], 0.0)
            self.assertEqual(len(scan["scanned_binaries"]), scan["scanned_elf_count"])
            self.assertTrue(all(item["Nazwa_Kanoniczna"] in CANONICAL_ELF_EXECUTABLES for item in scan["scanned_binaries"]))
            for pct in scan["percentages"].values():
                self.assertGreaterEqual(pct, 0.0)
                self.assertLessEqual(pct, 100.0)

    def test_woc_top2_validation_ignores_standalone_pac_even_with_higher_canary_overhead(self):
        atk_cls, eff, perf, bins, scan = _sample_armv9_benchmark_dataset(include_mte=False)
        for row in perf:
            if row["Wariant"] == "disp_D0_canary":
                row["Mediana czasu (s)"] = 1.04
        author_rows = compute_author_metrics(
            eff, perf, binary_metrics=bins, attack_classes=atk_cls, system_scan=scan
        )
        checks, _ = validate_metrics_against_practice(author_rows, system_scan=scan)
        woc_check = next(c for c in checks if c["Metryka"] == "WOC_Chmura")
        self.assertEqual(woc_check["Status"], "OK")
        self.assertIn("pac_bti", woc_check["Test"])
        self.assertIn("canary", woc_check["Test"])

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
