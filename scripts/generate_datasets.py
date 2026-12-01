#!/usr/bin/env python3
"""
Generator powtarzalnych zbiorów danych binarnych dla testów parsera (P0..P6).
Każdy plik ma własny, stały seed wyliczony z jego kanonicznej nazwy, dzięki czemu
zestawy danych są w 100% identyczne niezależnie od katalogu docelowego i maszyny.
"""

import argparse
import hashlib
import os
from pathlib import Path
import random
import re
import struct
import sys
import tempfile

SEED = 42

RECORD_COUNTS = {
    "dataset_small.bin": 10_000,
    "dataset_medium.bin": 100_000,
    "dataset_large.bin": 1_000_000,
}

DATASET_NAMES = (
    "dataset_small.bin",
    "dataset_medium.bin",
    "dataset_large.bin",
    "dataset_p1_malicious.bin",
    "dataset_p2_malicious.bin",
    "dataset_p3_malicious.bin",
    "dataset_p4_malicious.bin",
    "dataset_p5_malicious.bin",
    "dataset_p6_malicious.bin",
)

HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def compute_sha256(filepath):
    """Liczy sumę kontrolną SHA-256 wskazanego pliku."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _get_file_rng(canonical_name):
    """Tworzy izolowany generator liczb losowych powiązany wyłącznie z nazwą pliku."""
    digest = hashlib.sha256(f"{SEED}:{canonical_name}".encode("utf-8")).digest()
    seed_val = int.from_bytes(digest[:4], "big")
    return random.Random(seed_val)


def _write_tlv_records(stream, num_records, rng):
    """Zapisuje strumień poprawnych rekordów TLV (typ, długość, losowe bajty)."""
    for _ in range(num_records):
        rec_type = rng.randint(1, 255)
        rec_len = rng.randint(1, 128)
        payload = bytes(rng.randint(0, 255) for _ in range(rec_len))
        stream.write(struct.pack("BB", rec_type, rec_len))
        stream.write(payload)


def _write_dataset_bytes(canonical_name, dest_path):
    """Generuje zawartość pojedynczego zbioru danych do wskazanego pliku."""
    if canonical_name in RECORD_COUNTS:
        rng = _get_file_rng(canonical_name)
        with open(dest_path, "wb") as f:
            _write_tlv_records(f, RECORD_COUNTS[canonical_name], rng)
        return

    with open(dest_path, "wb") as f:
        if canonical_name == "dataset_p1_malicious.bin":
            # P1: rekord 16B, po którym następuje przepełnienie o 8B na stercie
            f.write(struct.pack("BB", 1, 16))
            f.write(b"A" * 16)
            f.write(struct.pack("BB", 2, 255))
            f.write(b"\x00" * 128)
        elif canonical_name == "dataset_p2_malicious.bin":
            # P2: rekord wyzwalający zapis 64B do 16-bajtowego bufora na stosie
            f.write(struct.pack("BB", 1, 16))
            f.write(b"B" * 16)
            f.write(struct.pack("BB", 2, 255))
            f.write(b"\x00" * 128)
        elif canonical_name == "dataset_p3_malicious.bin":
            # P3: rekord wyzwalający zapis 48B do 16-bajtowego bufora globalnego
            f.write(struct.pack("BB", 1, 16))
            f.write(b"C" * 16)
            f.write(struct.pack("BB", 2, 255))
            f.write(b"\x00" * 128)
        elif canonical_name == "dataset_p4_malicious.bin":
            # P4: nagłówek obiecuje 200 bajtów, ale w pliku są tylko 4 bajty
            rng = _get_file_rng(canonical_name)
            f.write(struct.pack("BB", 1, 200))
            f.write(bytes(rng.randint(0, 255) for _ in range(4)))
        elif canonical_name == "dataset_p5_malicious.bin":
            # P5: dane do testu małego przepełnienia wewnątrz kafelka 16B MTE
            f.write(struct.pack("BB", 1, 16))
            f.write(b"E" * 16)
            f.write(struct.pack("BB", 2, 255))
            f.write(b"\x00" * 128)
        elif canonical_name == "dataset_p6_malicious.bin":
            # P6: dane wejściowe wyzwalające ścieżkę nadpisania pola is_admin w strukturze
            f.write(struct.pack("BB", 1, 16))
            f.write(b"F" * 16)
            f.write(struct.pack("BB", 2, 255))
            f.write(b"\x00" * 128)
        else:
            raise ValueError(f"Nieznana nazwa zbioru danych: {canonical_name}")


def read_manifest(manifest_path):
    """
    Wczytuje i rygorystycznie sprawdza plik checksums.sha256.
    Odrzuca duplikaty, nieznane ścieżki, błędne hashe oraz niekompletne listy plików.
    """
    manifest_path = Path(manifest_path)
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError(f"Brak poprawnego pliku manifestu: {manifest_path}")

    entries = {}
    raw_text = manifest_path.read_text(encoding="utf-8")
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"Nieprawidlowy wiersz w manifescie: {raw_line}")
        sha, name = parts
        if not HEX_SHA256_RE.match(sha):
            raise ValueError(f"Nieprawidlowy format sumy SHA-256 dla {name}")
        if name not in DATASET_NAMES:
            raise ValueError(f"Nieznany lub niedozwolony plik w manifescie: {name}")
        if name in entries:
            raise ValueError(f"Zduplikowany wpis w manifescie: {name}")
        entries[name] = sha

    if set(entries.keys()) != set(DATASET_NAMES):
        raise ValueError("Manifest nie zawiera pelnego kompletu 9 zbiorow danych")

    return entries


def _atomic_write_manifest(output_dir, hashes_by_name):
    """Zapisuje manifest atomowo przez plik tymczasowy i os.replace."""
    manifest_path = output_dir / "checksums.sha256"
    fd, tmp_path_str = tempfile.mkstemp(prefix=".manifest_", suffix=".tmp", dir=str(output_dir))
    tmp_path = Path(tmp_path_str)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("# Deterministyczne sumy kontrolne zbiorow danych (SEED=42)\n")
            for name in DATASET_NAMES:
                f.write(f"{hashes_by_name[name]}  {name}\n")
        os.replace(tmp_path, manifest_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _check_not_symlink(path):
    """Zwraca True jeśli ścieżka jest dowiązaniem symbolicznym."""
    return Path(path).is_symlink()


def _generate_to_temp(output_dir, name):
    """Tworzy zbiór danych w pliku tymczasowym wewnątrz katalogu docelowego."""
    fd, tmp_path_str = tempfile.mkstemp(prefix=f".{name}.", suffix=".tmp", dir=str(output_dir))
    os.close(fd)
    tmp_path = Path(tmp_path_str)
    try:
        _write_dataset_bytes(name, tmp_path)
        return tmp_path
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generator deterministycznych zbiorow danych dla benchmarku ARM64."
    )
    parser.add_argument(
        "--output-dir",
        default="data",
        help="Katalog docelowy na pliki .bin oraz checksums.sha256 (domyslnie: data).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Wymusza odtworzenie wszystkich 9 zbiorow danych i zapis nowego manifestu.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Sprawdza zgodnosc wszystkich plikow z istniejacym manifestem SHA-256.",
    )
    parser.add_argument(
        "--update-manifest",
        action="store_true",
        help="Jawnie aktualizuje manifest na podstawie kompletu istniejacych plikow.",
    )
    args = parser.parse_args(argv)

    output_dir = Path(args.output_dir)
    manifest_path = output_dir / "checksums.sha256"

    # Tryb 1: sama weryfikacja sum kontrolnych (niczego nie tworzy ani nie zmienia)
    if args.verify:
        if not output_dir.exists() or output_dir.is_symlink() or not output_dir.is_dir():
            print(f"[!] Katalog danych nie istnieje lub jest nieprawidlowy: {output_dir}")
            return 1
        try:
            expected = read_manifest(manifest_path)
        except ValueError as exc:
            print(f"[!] Blad walidacji manifestu: {exc}")
            return 1

        # Najpierw odrzucamy symlinki i brakujące pliki zanim wywołamy compute_sha256
        for name in DATASET_NAMES:
            target = output_dir / name
            if _check_not_symlink(target) or not target.is_file():
                print(f"[!] Brak zwyklego pliku zbioru danych: {target}")
                return 1

        mismatches = []
        for name in DATASET_NAMES:
            actual = compute_sha256(output_dir / name)
            if actual != expected[name]:
                mismatches.append((name, expected[name], actual))

        if mismatches:
            for name, exp_h, act_h in mismatches:
                print(f"  [BLAD] Niezgodna suma dla {name}: oczekiwano {exp_h[:12]}..., jest {act_h[:12]}...")
            return 1

        for name in DATASET_NAMES:
            print(f"  [OK] {name}")
        return 0

    # Odrzucamy sytuację, w której sam katalog wyjściowy jest symlinkiem
    if output_dir.is_symlink():
        print(f"[!] Katalog wyjsciowy nie moze byc dowiazaniem symbolicznym: {output_dir}")
        return 1

    # Tryb 2: jawna aktualizacja manifestu dla istniejącego kompletu plików
    if args.update_manifest and not args.force:
        if not output_dir.exists() or not output_dir.is_dir():
            print(f"[!] Katalog danych nie istnieje: {output_dir}")
            return 1
        if manifest_path.is_symlink():
            print(f"[!] Plik manifestu nie moze byc symlinkiem: {manifest_path}")
            return 1
        for name in DATASET_NAMES:
            target = output_dir / name
            if _check_not_symlink(target) or not target.is_file():
                print(f"[!] Do aktualizacji manifestu wymagany jest komplet plikow (brak: {name})")
                return 1

        hashes = {name: compute_sha256(output_dir / name) for name in DATASET_NAMES}
        try:
            _atomic_write_manifest(output_dir, hashes)
        except OSError as exc:
            print(f"[!] Nie udalo sie zapisac manifestu: {exc}")
            return 1
        print("[+] Zaktualizowano manifest sum kontrolnych SHA-256.")
        return 0

    # Tryb 3: pełne wymuszone wygenerowanie całego zestawu od zera (--force)
    if args.force:
        output_dir.mkdir(parents=True, exist_ok=True)
        for name in DATASET_NAMES:
            if _check_not_symlink(output_dir / name):
                print(f"[!] Wykryto niedozwolony symlink: {output_dir / name}")
                return 1
        if _check_not_symlink(manifest_path):
            print(f"[!] Wykryto niedozwolony symlink manifestu: {manifest_path}")
            return 1

        staged = {}
        hashes = {}
        try:
            for name in DATASET_NAMES:
                print(f"[+] Generowanie {name}...")
                tmp_file = _generate_to_temp(output_dir, name)
                staged[name] = tmp_file
                hashes[name] = compute_sha256(tmp_file)
            for name, tmp_file in staged.items():
                os.replace(tmp_file, output_dir / name)
            staged.clear()
            _atomic_write_manifest(output_dir, hashes)
        except Exception as exc:
            for tmp_file in staged.values():
                tmp_file.unlink(missing_ok=True)
            print(f"[!] Blad podczas generowania zbiorow danych: {exc}")
            return 1

        print("[+] Wygenerowano komplet zbiorow danych i zapisano nowy manifest.")
        return 0

    # Tryb 4: domyślne uruchomienie bez flag
    if not manifest_path.exists():
        if manifest_path.is_symlink():
            print("[!] Plik manifestu jest uszkodzonym symlinkiem.")
            return 1
        # Jeśli katalog już istnieje i są w nim jakieś pliki bez manifestu, nie akceptujemy ich w ciemno
        if output_dir.exists() and any(output_dir.iterdir()):
            print(
                "[!] Znaleziono pliki w katalogu danych bez manifestu checksums.sha256. "
                "Uzyj --force (odtworzenie) lub --update-manifest (akceptacja)."
            )
            return 1

        output_dir.mkdir(parents=True, exist_ok=True)
        staged = {}
        hashes = {}
        try:
            for name in DATASET_NAMES:
                print(f"[+] Generowanie {name}...")
                tmp_file = _generate_to_temp(output_dir, name)
                staged[name] = tmp_file
                hashes[name] = compute_sha256(tmp_file)
            for name, tmp_file in staged.items():
                os.replace(tmp_file, output_dir / name)
            staged.clear()
            _atomic_write_manifest(output_dir, hashes)
        except Exception as exc:
            for tmp_file in staged.values():
                tmp_file.unlink(missing_ok=True)
            print(f"[!] Blad podczas tworzenia zbiorow danych: {exc}")
            return 1

        print("[+] Utworzono komplet zbiorow danych oraz manifest SHA-256.")
        return 0

    # Manifest istnieje: najpierw sprawdzamy jego poprawność oraz wszystkie obecne na dysku pliki
    try:
        expected = read_manifest(manifest_path)
    except ValueError as exc:
        print(f"[!] Nieprawidlowy manifest: {exc}")
        return 1

    for name in DATASET_NAMES:
        target = output_dir / name
        if _check_not_symlink(target):
            print(f"[!] Niedozwolony symlink zamiast pliku danych: {target}")
            return 1

    missing_names = []
    for name in DATASET_NAMES:
        target = output_dir / name
        if target.exists():
            if not target.is_file():
                print(f"[!] Sciezka nie jest zwyklym plikiem: {target}")
                return 1
            actual = compute_sha256(target)
            if actual != expected[name]:
                print(f"[!] Plik {name} nie zgadza sie z suma w manifescie. Przerwano bez zapisu.")
                return 1
        else:
            missing_names.append(name)

    if not missing_names:
        print("[i] Wszystkie zbiory danych sa kompletne i zgodne z manifestem.")
        return 0

    # Odtwarzamy brakujące pliki, ale publikujemy je dopiero po potwierdzeniu zgodności SHA-256
    staged = {}
    try:
        for name in missing_names:
            tmp_file = _generate_to_temp(output_dir, name)
            staged[name] = tmp_file
            reconstructed_sha = compute_sha256(tmp_file)
            if reconstructed_sha != expected[name]:
                raise ValueError(
                    f"Odtworzony plik {name} ma inna sume SHA-256 niz zapisana w manifescie"
                )
        for name, tmp_file in staged.items():
            os.replace(tmp_file, output_dir / name)
        staged.clear()
    except Exception as exc:
        for tmp_file in staged.values():
            tmp_file.unlink(missing_ok=True)
        print(f"[!] Nie udalo sie bezpiecznie odtworzyc brakujacych plikow: {exc}")
        return 1

    print(f"[+] Odtworzono brakujace pliki ({len(missing_names)}) zgodnie z manifestem.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
