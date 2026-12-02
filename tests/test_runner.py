"""
Testy integracyjne głównego skryptu pomiarowego (run_benchmarks.py).
Sprawdzają obsługę trybu --plots-only, kompletność pomiarów oraz kody wyjścia walidacji.
"""

import csv
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("runner_under_test", SCRIPTS / "run_benchmarks.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def test_ci_is_undefined_without_valid_trials(self):
        # Przedział ufności dla 0 prób musi zwracać (None, None), a nie zera
        self.assertEqual(runner.wilson_score_interval(0, 0), (None, None))
        lo95, hi95 = runner.wilson_score_interval(5, 10, confidence=0.95)
        lo99, hi99 = runner.wilson_score_interval(5, 10, confidence=0.99)
        self.assertLess(lo99, lo95)
        self.assertGreater(hi99, hi95)
        with self.assertRaises(ValueError):
            runner.wilson_score_interval(5, 10, confidence=1.5)

    def test_make_scores_ignores_foreign_glibc_credit_and_separates_prod_prevention(self):
        rows = [
            {
                "Mechanizm": "canary",
                "Atak": "M2_double_free",
                "Liczba_Prob": 5,
                "Wykryte_Proby": 5,
                "Prewencja_Potwierdzona_Proby": 5,
                "Sanitizer": "glibc allocator",
            },
            {
                "Mechanizm": "canary",
                "Atak": "P2_stack_overflow",
                "Liczba_Prob": 5,
                "Wykryte_Proby": 5,
                "Prewencja_Potwierdzona_Proby": 0,
                "Sanitizer": "Stack Canary",
            },
        ]
        result = runner.make_scores(
            rows,
            [],
            {"M2_double_free": "Temporal", "P2_stack_overflow": "Spatial"},
        )[0]
        self.assertEqual(result["Detekcja_testowane_scenariusze (%)"], 50.0)
        self.assertGreater(result["S_dom_test (%)"], result["S_dom_prod (%)"])
        self.assertEqual(result["S_dom_prod (%)"], 0.0)

    def test_stale_cmake_source_directory_is_cleaned_before_configure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            build_dir = root / "build"
            build_dir.mkdir(parents=True)
            (build_dir / "CMakeCache.txt").write_text(
                "CMAKE_HOME_DIRECTORY:INTERNAL=/stara/sciezka/Master-Thesis\n",
                encoding="utf-8",
            )
            (build_dir / "build.ninja").write_text("# stale\n", encoding="utf-8")
            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with (
                patch.object(runner.shutil, "which", return_value="/usr/bin/ninja"),
                patch.object(runner.subprocess, "run", side_effect=fake_run),
            ):
                runner.build_project_binaries(root)

            self.assertEqual(calls[0][0], "cmake")
            self.assertEqual(calls[1][0], "ninja")
            self.assertFalse((build_dir / "CMakeCache.txt").exists())

    def test_cmake_targets_match_runner_workloads(self):
        import re
        cmake_text = (Path(__file__).resolve().parents[1] / "CMakeLists.txt").read_text(encoding="utf-8")
        cmake_targets = set(re.findall(r"add_(?:disp|kv|parser)_variant\(\s*(\S+)", cmake_text))
        perf, eff, _ = runner.workloads()
        runner_targets = {exe for _, (exes, _) in (*perf.items(), *eff.items()) for exe in exes}
        self.assertEqual(runner_targets, cmake_targets)

    def test_invalid_cli_run_counts_return_exit_code_2(self):
        self.assertEqual(runner.main(["--runs", "0"]), 2)
        self.assertEqual(runner.main(["--warmup", "-1"]), 2)

    def test_cost_scores_do_not_fill_missing_scenarios_with_zero(self):
        # Brak pomiaru w jednym ze scenariuszy nie może być cicho zamieniany na 0%
        rows = [{"Mechanizm": "asan", "Atak": "P1", "Liczba_Prob": 2, "Wykryte_Proby": 2}]
        result = runner.make_scores(rows, [], {"P1": "Spatial", "P2": "Spatial"})[0]
        self.assertEqual(result["Detekcja_testowane_scenariusze (%)"], 100)
        self.assertEqual(result["Pokrycie_pakietu (%)"], 50)
        self.assertIsNone(result["S_sys_prod (%)"])
        self.assertIsNone(result["PPS_System (pkt)"])

    def test_performance_requires_timing_and_rss(self):
        # Pomiar wydajności jest ważny tylko wtedy, gdy mamy zarówno czas w ns, jak i Peak RSS z GNU time
        process = SimpleNamespace(returncode=0, stdout="Czas_wykonania_ns:42\n", stderr="")
        with patch.object(runner.subprocess, "run", return_value=process):
            self.assertTrue(runner.run_performance_test("disp_D0_base", 1)["Error"])
        process.stderr = "Maximum resident set size (kbytes): 1024\n"
        with patch.object(runner.subprocess, "run", return_value=process):
            observed = runner.run_performance_test("disp_D0_base", 1)
        self.assertFalse(observed["Error"])
        self.assertEqual(observed["Czas Wewnętrzny (s)"], 42 / 1e9)

    def test_incomplete_measurements_are_explicit(self):
        rows = [
            {
                "Grupa": "Parser",
                "Wariant": "parser_P0_base",
                "Czas Wewnętrzny (s)": 1,
                "Czas Przetwarzania (s)": 1,
                "Czas Alokacji (s)": 0,
                "Czas Sprzatania (s)": 0,
                "RAM (KB)": 100,
            }
        ]
        summary = runner.performance_summary(rows, [], expected_runs=2)
        self.assertFalse(summary[0]["Kompletne"])
        self.assertEqual(summary[0]["Udane_Pomiary"], 1)

    def test_plots_only_never_rewrites_metadata_or_reads_binaries(self):
        # Tryb --plots-only ma wyłącznie rysować wykresy z CSV i nie ruszać metadanych przebiegu
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            metadata = root / "benchmark_environment.json"
            metadata.write_text('{"schema_version":2,"run_id":"original"}', encoding="utf-8")
            before = metadata.read_bytes()
            with (
                patch.object(runner, "ROOT", root),
                patch.object(runner, "plot_results") as plotting,
                patch.object(runner.subprocess, "run", side_effect=AssertionError("no subprocess in plots-only")),
            ):
                self.assertEqual(runner.main(["--plots-only", "--output-dir", str(root)]), 0)
            self.assertEqual(metadata.read_bytes(), before)
            plotting.assert_called_once()

    def test_efficacy_pipeline_keeps_invalid_trials_and_full_logs(self):
        # Gdy część wariantów kończy się błędem środowiska (kod 78), runner zwraca kod 3 i zostawia puste N/A w CSV
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "data").mkdir()
            (root / "data/checksums.sha256").write_text("# test manifest\n")
            (root / "build").mkdir()
            for name in ("parser_P1_base", "parser_P1_asan"):
                (root / "build" / name).write_bytes(b"test-binary")
            output = root / "out"

            def process(command, **kwargs):
                exe = Path(command[0]).name
                if exe == "parser_P1_asan":
                    return SimpleNamespace(
                        returncode=1,
                        stdout="",
                        stderr="ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n",
                    )
                if exe == "parser_P1_base":
                    return SimpleNamespace(
                        returncode=78,
                        stdout="",
                        stderr="[SECURITY_INIT_ERROR] mocked failure\n",
                    )
                return SimpleNamespace(returncode=0, stdout="test tool version\n", stderr="")

            config = ({}, {"P1": (["parser_P1_base", "parser_P1_asan"], 1)}, {"P1": "Spatial"})
            with (
                patch.object(runner, "ROOT", root),
                patch.object(runner, "workloads", return_value=config),
                patch.object(runner, "plot_results"),
                patch.object(runner.subprocess, "run", side_effect=process),
            ):
                code = runner.main(
                    ["--profile", "smoke", "--efficacy-only", "--skip-build", "--output-dir", str(output)]
                )
            self.assertEqual(code, 3)
            with (output / "benchmark_efficacy_data.csv").open() as stream:
                rows = {row["Wariant"]: row for row in csv.DictReader(stream)}
            self.assertEqual(rows["parser_P1_base"]["Skutecznosc_Procent"], "")
            self.assertEqual(rows["parser_P1_base"]["Liczba_Prob"], "0")
            self.assertEqual(float(rows["parser_P1_asan"]["Skutecznosc_Procent"]), 100)
            records = [json.loads(line) for line in (output / "benchmark_trials_log.jsonl").read_text().splitlines()]
            self.assertEqual(len(records), 2)
            self.assertIn("heap-buffer-overflow", records[1]["stderr"])
            self.assertTrue(records[1]["binary_sha256"])

    def test_shuffle_with_same_seed_is_deterministic(self):
        # Dwa przebiegi z flagą --shuffle i tym samym --seed muszą dawać identyczną kolejność uruchomień
        exes = ["var_a", "var_b", "var_c", "var_d", "var_e"]

        def run_with_seed(seed_val):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "data").mkdir()
                (root / "data/checksums.sha256").write_text("# test\n")
                (root / "build").mkdir()
                for name in exes:
                    (root / "build" / name).write_bytes(b"bin")
                out = root / "out"
                executed = []

                def fake_eff(exe, *args, **kwargs):
                    executed.append(exe)
                    return {
                        "Wariant": exe,
                        "Status": "WYKRYTO (1/1)",
                        "Zablokowano": 1,
                        "Skutecznosc_Procent": 100.0,
                        "Prewencja_Procent": 100.0,
                        "Wykryte_Proby": 1,
                        "Zablokowane_Proby": 1,
                        "Skutki_Proby": 0,
                        "Prewencja_Potwierdzona_Proby": 1,
                        "Liczba_Prob": 1,
                        "Proby_Niewazne": 0,
                        "Sanitizer": "ASan",
                        "Sygnal": "SIGABRT",
                        "PC": "0x1",
                        "ReturnCode": 1,
                    }

                cfg = ({}, {"P1_heap_overflow": (list(exes), 1)}, {"P1_heap_overflow": "Spatial"})
                with (
                    patch.object(runner, "ROOT", root),
                    patch.object(runner, "workloads", return_value=cfg),
                    patch.object(runner, "run_efficacy_test", side_effect=fake_eff),
                    patch.object(runner, "plot_results"),
                ):
                    runner.main([
                        "--profile", "smoke", "--efficacy-only", "--skip-build",
                        "--shuffle", "--seed", str(seed_val), "--output-dir", str(out),
                    ])
                return executed

        order_42_first = run_with_seed(42)
        order_42_second = run_with_seed(42)
        order_99 = run_with_seed(99)
        self.assertEqual(order_42_first, order_42_second)
        self.assertNotEqual(order_42_first, exes)
        self.assertNotEqual(order_42_first, order_99)


if __name__ == "__main__":
    unittest.main()
