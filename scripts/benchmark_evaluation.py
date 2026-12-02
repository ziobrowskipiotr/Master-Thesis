#!/usr/bin/env python3
"""
Moduł oceny pojedynczego uruchomienia testu podatności oraz agregacji prób.
Oddziela błędy środowiska (np. brak MTE w procesorze chmurowym) od rzeczywistych
wyników detekcji i zapisuje pełny ślad każdej próby w pliku JSONL.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from trap_evidence import confirm_trap

# Wyłączamy zewnętrzny llvm-symbolizer (symbolize=0), który na jądrach Linux 6.8+/7.0 ARM64
# potrafi zakleszczyć się przy wysokim ASLR już po wypisaniu nagłówka błędu ASan.
DEFAULT_ASAN_OPTIONS = "detect_stack_use_after_return=1:symbolize=0"
# Dla samodzielnego Scudo włączamy kwarantannę chunków, a dla wariantów sprzętowego MTE
# zostawiamy zerową kwarantannę, bo ochronę przejmują znaczniki pamięci w CPU.
DEFAULT_SCUDO_STANDALONE_OPTIONS = (
    "delete_size_mismatch=false:dealloc_type_mismatch=false:"
    "quarantine_size_kb=256:thread_local_quarantine_size_kb=64"
)
DEFAULT_SCUDO_MTE_OPTIONS = (
    "delete_size_mismatch=false:dealloc_type_mismatch=false:"
    "quarantine_size_kb=0:thread_local_quarantine_size_kb=0"
)

CANONICAL_MECHANISMS = (
    "cfi_pac_bti_mte_fortify_bounds",
    "cfi_pac_bti_mte",
    "cfi_pac_bti",
    "pac_bti",
    "mte_async",
    "mte_sync",
    "scudo",
    "canary",
    "hwasan",
    "asan",
    "cfi",
    "pac",
    "bti",
    "lto",
    "base",
)

SIGNAL_NAMES = {
    4: "SIGILL",
    5: "SIGTRAP",
    6: "SIGABRT",
    7: "SIGBUS",
    11: "SIGSEGV",
}

SANITIZER_CONCRETE_RE = re.compile(
    r"(AddressSanitizer|HWAddressSanitizer):\s+"
    r"(heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow"
    r"|heap-use-after-free|stack-use-after-scope|stack-use-after-return"
    r"|attempting double-free|double-free|attempting free on address|invalid-free|tag-mismatch"
    r"|allocation-size-too-big|dynamic-stack-buffer-overflow)"
)

SCUDO_REASON_RE = re.compile(
    r"Scudo ERROR:\s*([A-Za-z0-9 _-]+?)(?:\s+(?:when|at|on)\b|[:\n]|$)",
    re.IGNORECASE,
)

TRAP_MECHANISM_RE = re.compile(
    r"\[SECURITY_TRAP\][^\n]*\bmechanism=(CFI|BTI|PAC|Bounds)\b"
)

PC_RE = re.compile(r"\[!\] PC:\s*(0x[0-9a-fA-F]+)")
SANITIZER_PC_RE = re.compile(r"\bat pc (0x[0-9a-fA-F]+)")

GLIBC_DIAGNOSTICS = (
    "free(): double free detected",
    "double free or corruption",
    "malloc(): corrupted top size",
    "munmap_chunk(): invalid pointer",
    "free(): invalid pointer",
    "corrupted size vs. prev_size",
    "malloc(): memory corruption",
)

INIT_FAILURE_PATTERNS = (
    "[SECURITY_INIT_ERROR]",
    "[!] OSTRZEŻENIE: Tryb MTE",
    "[!] OSTRZEŻENIE: mprotect(PROT_MTE)",
    "[!] OSTRZEŻENIE: prctl(PR_SET_TAGGED_ADDR_CTRL)",
    "allocator is out of memory",
    "HWAddressSanitizer: failed to",
    "failed to allocate shadow",
    "HWAddressSanitizer runtime could not initialize",
    "AddressSanitizer: failed to",
)


def extract_mechanism(variant):
    """Wyciąga kanoniczną nazwę mechanizmu z nazwy binarki (np. 'parser_P1_mte_sync' -> 'mte_sync')."""
    var_str = str(variant)
    for mech in CANONICAL_MECHANISMS:
        if var_str == mech or var_str.endswith("_" + mech):
            return mech

    if "bypass_cfi" in var_str:
        return "cfi"
    if "bypass_lto" in var_str:
        return "lto"
    if "bypass_base" in var_str:
        return "base"

    parts = var_str.split("_")
    if len(parts) >= 3:
        return "_".join(parts[2:])
    return var_str


def is_foreign_glibc_detection(row):
    """
    Zwraca True, gdy błąd w scenariuszu (np. M2_double_free) wykrył wbudowany
    alokator glibc, a badany wariant nie jest wariantem bazowym ('base'/'lto').
    Pozwala uniknąć przypisywania obcej zasługi glibc np. kanarkowi stosu.
    """
    mech = row.get("Mechanizm") or extract_mechanism(row.get("Wariant", ""))
    detector_label = str(row.get("Sanitizer") or row.get("mechanism") or "")
    return detector_label == "glibc allocator" and mech not in ("base", "lto")


def variant_sort_key(var_name):
    """Ustawia logiczną kolejność wariantów w tabelach i na wykresach."""
    order_map = {
        "base": 0,
        "lto": 10,
        "canary": 12,
        "cfi": 14,
        "pac": 20,
        "bti": 21,
        "pac_bti": 22,
        "cfi_pac_bti": 24,
        "scudo": 25,
        "mte_async": 26,
        "mte_sync": 27,
        "cfi_pac_bti_mte": 28,
        "cfi_pac_bti_mte_fortify_bounds": 29,
        "hwasan": 31,
        "asan": 32,
    }
    mech = extract_mechanism(var_name)
    return (order_map.get(mech, 99), str(var_name))


def build_runtime_env(executable=""):
    """Przygotowuje zmienne środowiskowe dla procesu testowego z poszanowaniem nadpisań użytkownika."""
    env = os.environ.copy()
    mech = extract_mechanism(executable)
    default_scudo = (
        DEFAULT_SCUDO_STANDALONE_OPTIONS
        if mech == "scudo"
        else DEFAULT_SCUDO_MTE_OPTIONS
    )
    env.setdefault("SCUDO_OPTIONS", default_scudo)
    env.setdefault("ASAN_OPTIONS", DEFAULT_ASAN_OPTIONS)
    env.setdefault("LIBC_FATAL_STDERR_", "1")
    # Wymuszamy angielskie komunikaty glibc i GNU time niezależnie od lokalizacji hosta.
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def _decode_signal(returncode):
    """Rozpoznaje nazwę sygnału na podstawie kodu powrotu procesu."""
    if returncode is None:
        return None
    sig_num = None
    if returncode < 0:
        sig_num = -returncode
    elif returncode >= 128:
        sig_num = returncode - 128
    if sig_num is None or sig_num <= 0:
        return None
    return SIGNAL_NAMES.get(sig_num, f"SIG({sig_num})")


def _extract_pc(stderr):
    """Wyciąga adres instrukcji PC z komunikatu naszego handlera lub z raportu sanitizera."""
    m = PC_RE.search(stderr)
    if m:
        return m.group(1)
    m_san = SANITIZER_PC_RE.search(stderr)
    if m_san:
        return m_san.group(1)
    return None


def _compute_file_sha256(path):
    """Zwraca sumę SHA-256 pliku lub None, jeśli plik nie istnieje."""
    p = Path(path)
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with p.open("rb") as stream:
        while chunk := stream.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _classify(stdout, stderr, returncode, executable=""):
    """
    Klasyfikuje pojedynczy przebieg na podstawie wyjścia procesu i kodu powrotu.
    Niezależnie odnotowuje wystąpienie skutku (EXPLOIT_SUCCESS) oraz zadziałanie ochrony,
    dzięki czemu wykrycie po wykonaniu operacji (np. kanarek stosu po memcpy) jest jawne.
    """
    stdout = stdout or ""
    stderr = stderr or ""
    combined = stdout + "\n" + stderr
    signal_name = _decode_signal(returncode)
    pc = _extract_pc(stderr)

    # 1. Sprawdzenie błędów inicjalizacji i braków sprzętowych (np. kod 78 przy braku MTE)
    if returncode == 78 or returncode == 127 or any(pat in stderr for pat in INIT_FAILURE_PATTERNS):
        return {
            "valid": False,
            "detected": False,
            "attack_triggered": "[ATTACK_TRIGGER]" in combined,
            "effect_occurred": "[EXPLOIT_SUCCESS]" in combined,
            "prevented": False,
            "status": "BŁĄD ŚRODOWISKA",
            "mechanism": None,
            "signal": signal_name,
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "pc": pc,
            "invalid_reason": "initialization_or_runtime_failure",
        }

    has_trigger_marker = "[ATTACK_TRIGGER]" in combined
    effect_occurred = "[EXPLOIT_SUCCESS]" in combined
    detector_mechanism = None

    # 2. Szukamy jednoznacznego dowodu zadziałania konkretnego detektora (tylko gdy proces zakończył się błędem)
    if returncode != 0:
        # 2a. Konkretny raport błędu pamięci z ASan lub HWASan (ogólne "SEGV on unknown address" odrzucamy)
        san_match = SANITIZER_CONCRETE_RE.search(stderr)
        if san_match:
            detector_mechanism = f"{san_match.group(1)}: {san_match.group(2)}"

        # 2b. Kanarek stosu (Stack Canary)
        if detector_mechanism is None and (
            "stack smashing detected" in stderr or "__stack_chk_fail" in stderr
        ):
            detector_mechanism = "Stack Canary"

        # 2c. Kontrola granic w funkcjach bibliotecznych (_FORTIFY_SOURCE)
        if detector_mechanism is None and "buffer overflow detected" in stderr:
            detector_mechanism = "Fortify Source"

        # 2d. Alokator Scudo
        if detector_mechanism is None and ("Scudo ERROR:" in stderr or "Scudo error:" in stderr):
            scudo_match = SCUDO_REASON_RE.search(stderr)
            if scudo_match:
                reason = " ".join(scudo_match.group(1).strip().split())
                detector_mechanism = f"Scudo: {reason}"
            else:
                detector_mechanism = "Scudo allocator"

        # 2e. Sprzętowe przerwanie MTE (sprawdzamy wyłącznie linie [SECURITY_TRAP], nigdy baner startowy!)
        if detector_mechanism is None:
            for line in stderr.splitlines():
                if "[SECURITY_TRAP]" not in line:
                    continue
                if "SEGV_MTESERR" in line or "si_code): 9" in line:
                    detector_mechanism = "MTE Sync Tag Fault"
                    break
                if "SEGV_MTEAERR" in line or "si_code): 8" in line:
                    detector_mechanism = "MTE Async Tag Fault"
                    break

        # 2f. Jawnie potwierdzona pułapka przepływu sterowania / granic (CFI, BTI, PAC, Bounds)
        if detector_mechanism is None and has_trigger_marker:
            trap_match = TRAP_MECHANISM_RE.search(stderr)
            if trap_match:
                detector_mechanism = trap_match.group(1)

        # 2g. Wbudowane kontrole spójności sterty w standardowym alokatorze glibc (wymagają markera ataku)
        if detector_mechanism is None and has_trigger_marker:
            if any(diag in stderr for diag in GLIBC_DIAGNOSTICS):
                detector_mechanism = "glibc allocator"

    detected = detector_mechanism is not None
    # Konkretny raport sanitizera, kanarka lub MTE sam w sobie potwierdza dojście do wadliwej operacji
    attack_triggered = has_trigger_marker or (
        detected and detector_mechanism != "glibc allocator"
    )

    # 3. Czyste zakończenie (kod 0) bez żadnego śladu skutku ataku ani detekcji jest próbą nieważną
    if returncode == 0 and not effect_occurred and not detected:
        return {
            "valid": False,
            "detected": False,
            "attack_triggered": has_trigger_marker,
            "effect_occurred": False,
            "prevented": False,
            "status": "BRAK DOWODU WYKONANIA ATAKU",
            "mechanism": None,
            "signal": None,
            "returncode": 0,
            "stdout": stdout,
            "stderr": stderr,
            "pc": pc,
            "invalid_reason": "no_attack_effect_or_detection",
        }

    # 4. Jeżeli skutek wystąpił i żaden mechanizm nie zgłosił detekcji (nawet jeśli potem nastąpił zwykły crash)
    if effect_occurred and not detected:
        return {
            "valid": True,
            "detected": False,
            "attack_triggered": True,
            "effect_occurred": True,
            "prevented": False,
            "status": "SKUTEK WYKONANY - BRAK POTWIERDZONEJ DETEKCJI",
            "mechanism": None,
            "signal": signal_name,
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "pc": pc,
            "invalid_reason": None,
        }

    # 5. Jeżeli mechanizm ochronny wykrył naruszenie
    if detected:
        prevented = not effect_occurred
        status = (
            "WYKRYTO PO SKUTKU"
            if effect_occurred
            else "WYKRYTO PRZED ZNACZNIKIEM SKUTKU"
        )
        return {
            "valid": True,
            "detected": True,
            "attack_triggered": attack_triggered,
            "effect_occurred": effect_occurred,
            "prevented": prevented,
            "status": status,
            "mechanism": detector_mechanism,
            "signal": signal_name,
            "returncode": returncode,
            "stdout": stdout,
            "stderr": stderr,
            "pc": pc,
            "invalid_reason": None,
        }

    # 6. Każda inna awaria bez jednoznacznego raportu detektora (np. zwykły SIGSEGV/SIGILL bez potwierdzenia)
    return {
        "valid": False,
        "detected": False,
        "attack_triggered": has_trigger_marker,
        "effect_occurred": False,
        "prevented": False,
        "status": "AWARIA NIEPOTWIERDZONA",
        "mechanism": None,
        "signal": signal_name,
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "pc": pc,
        "invalid_reason": "unattributed_crash",
    }


def _decode_stream(data):
    """Bezpiecznie zamienia bajty lub tekst z wyjątku TimeoutExpired na zwykły string."""
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def evaluate_single_run(
    executable,
    dataset_or_iters,
    args=None,
    timeout=60,
    build_dir="build",
    trap_evidence=None,
    binary_sha256=None,
):
    """Uruchamia pojedynczą próbę scenariusza ataku i zwraca pełny słownik klasyfikacji."""
    extra_args = list(args) if args else []
    bin_path = Path(build_dir) / executable
    cmd = [str(bin_path)]
    if dataset_or_iters is not None:
        cmd.append(str(dataset_or_iters))
    cmd.extend(str(a) for a in extra_args)

    env = build_runtime_env(executable)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
    except FileNotFoundError:
        return {
            "valid": False,
            "detected": False,
            "attack_triggered": False,
            "effect_occurred": False,
            "prevented": False,
            "status": "BŁĄD ŚRODOWISKA",
            "mechanism": None,
            "signal": None,
            "returncode": None,
            "stdout": "",
            "stderr": f"Brak pliku wykonywalnego: {bin_path}",
            "pc": None,
            "invalid_reason": "FileNotFoundError",
            "command": cmd,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "valid": False,
            "detected": False,
            "attack_triggered": False,
            "effect_occurred": False,
            "prevented": False,
            "status": "BŁĄD ŚRODOWISKA",
            "mechanism": None,
            "signal": None,
            "returncode": None,
            "stdout": _decode_stream(exc.output),
            "stderr": _decode_stream(exc.stderr),
            "pc": None,
            "invalid_reason": "timeout",
            "command": cmd,
        }

    classified = _classify(proc.stdout, proc.stderr, proc.returncode, executable=executable)
    classified["command"] = cmd

    if trap_evidence and classified.get("invalid_reason") == "unattributed_crash":
        sha = binary_sha256 or _compute_file_sha256(bin_path)
        classified = confirm_trap(classified, executable, sha, trap_evidence)

    return classified


def run_efficacy_test(
    executable,
    dataset_or_iters,
    trials=5,
    args=None,
    log_dir=".",
    build_dir="build",
    run_id="local",
    trap_evidence=None,
    timeout=60,
):
    """
    Wykonuje serię prób dla wybranej binarki, dopisuje surowe rekordy do pliku
    benchmark_trials_log.jsonl i wylicza wskaźniki tylko z ważnych prób.
    """
    log_dir_path = Path(log_dir)
    log_dir_path.mkdir(parents=True, exist_ok=True)
    jsonl_path = log_dir_path / "benchmark_trials_log.jsonl"

    bin_path = Path(build_dir) / executable
    binary_sha256 = _compute_file_sha256(bin_path)
    input_sha256 = None
    if isinstance(dataset_or_iters, (str, Path)):
        candidate = Path(dataset_or_iters)
        if candidate.is_file():
            input_sha256 = _compute_file_sha256(candidate)

    env_used = build_runtime_env(executable)
    runtime_options = {
        "ASAN_OPTIONS": env_used.get("ASAN_OPTIONS"),
        "HWASAN_OPTIONS": env_used.get("HWASAN_OPTIONS"),
        "SCUDO_OPTIONS": env_used.get("SCUDO_OPTIONS"),
    }

    valid_trials = 0
    invalid_trials = 0
    detected_trials = 0
    effect_trials = 0
    prevented_trials = 0
    statuses = []
    last_mechanism = "Brak"
    last_signal = "Brak"
    last_pc = "Brak"
    last_ret = None

    with jsonl_path.open("a", encoding="utf-8", buffering=1) as log_stream:
        for idx in range(trials):
            obs = evaluate_single_run(
                executable,
                dataset_or_iters,
                args=args,
                timeout=timeout,
                build_dir=build_dir,
                trap_evidence=trap_evidence,
                binary_sha256=binary_sha256,
            )

            record = {
                "schema_version": 2,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "run_id": run_id,
                "executable": executable,
                "trial_idx": idx + 1,
                "input": str(dataset_or_iters) if dataset_or_iters is not None else None,
                "input_sha256": input_sha256,
                "args": list(args) if args else [],
                "binary_sha256": binary_sha256,
                "runtime_options": runtime_options,
                "valid": obs["valid"],
                "detected": obs["detected"],
                "attack_triggered": obs["attack_triggered"],
                "effect_occurred": obs["effect_occurred"],
                "prevented": obs["prevented"],
                "status": obs["status"],
                "mechanism": obs["mechanism"],
                "signal": obs["signal"],
                "returncode": obs["returncode"],
                "stdout": obs["stdout"],
                "stderr": obs["stderr"],
                "pc": obs["pc"],
                "invalid_reason": obs["invalid_reason"],
                "command": obs.get("command", []),
            }
            log_stream.write(json.dumps(record, ensure_ascii=False) + "\n")

            statuses.append(obs["status"])
            if obs["mechanism"]:
                last_mechanism = obs["mechanism"]
            if obs["signal"]:
                last_signal = obs["signal"]
            if obs["pc"]:
                last_pc = obs["pc"]
            last_ret = obs["returncode"]

            if obs["valid"]:
                valid_trials += 1
                if obs["detected"]:
                    detected_trials += 1
                if obs["effect_occurred"]:
                    effect_trials += 1
                if obs["prevented"]:
                    prevented_trials += 1
            else:
                invalid_trials += 1

    # Jeśli wszystkie próby były nieważne (np. brak MTE na danej maszynie), zwracamy None (czyli N/A, a nie 0%!)
    if valid_trials == 0:
        eff_pct = None
        prev_pct = None
        blocked_flag = None
        common_status = statuses[-1] if statuses else "BRAK DANYCH"
        summary_status = f"{common_status} (0 waznych z {trials})"
    else:
        eff_pct = (detected_trials / valid_trials) * 100.0
        prev_pct = (prevented_trials / valid_trials) * 100.0
        if detected_trials == valid_trials:
            blocked_flag = 1
        elif detected_trials == 0:
            blocked_flag = 0
        else:
            blocked_flag = 0.5
        common_status = max(set(statuses), key=statuses.count)
        summary_status = f"{common_status} ({detected_trials}/{valid_trials})"

    return {
        "Wariant": executable,
        "Status": summary_status,
        "Zablokowano": blocked_flag,
        "Skutecznosc_Procent": eff_pct,
        "Prewencja_Procent": prev_pct,
        "Wykryte_Proby": detected_trials,
        "Zablokowane_Proby": detected_trials,
        "Skutki_Proby": effect_trials,
        "Prewencja_Potwierdzona_Proby": prevented_trials,
        "Liczba_Prob": valid_trials,
        "Proby_Niewazne": invalid_trials,
        "Sanitizer": last_mechanism,
        "Sygnal": last_signal,
        "PC": last_pc,
        "ReturnCode": last_ret,
    }
