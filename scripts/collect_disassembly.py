#!/usr/bin/env python3
"""
Pomocniczy skrypt zrzucający kod asemblera wszystkich zbudowanych binarek ARM64
oraz tworzący pusty szablon trap_evidence.template.json z aktualnymi sumami SHA-256.
Przydaje się do ręcznego potwierdzenia dokładnych adresów pułapek CFI, PAC i BTI.
"""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


def compute_sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def pick_objdump(requested):
    if requested:
        found = shutil.which(requested)
        if found:
            return found
        if Path(requested).is_file():
            return requested
        return None
    for candidate in ("llvm-objdump", "aarch64-linux-gnu-objdump", "objdump"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


def inspect_elf_pie(path):
    """Zwraca (is_elf, is_pie) na podstawie nagłówka ELF (e_type == ET_DYN == 3)."""
    if not path.is_file() or path.is_symlink():
        return (False, False)
    try:
        with path.open("rb") as f:
            hdr = f.read(20)
        if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
            return (False, False)
        endian = "<" if hdr[5] == 1 else ">"
        e_type = int.from_bytes(hdr[16:18], "little" if endian == "<" else "big")
        return (True, e_type == 3)
    except OSError:
        return (False, False)


def is_elf_binary(path):
    return inspect_elf_pie(path)[0]


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Zrzuca deasemblacje binarek z katalogu build/ i generuje szablon trap_evidence."
    )
    parser.add_argument(
        "--objdump",
        default=None,
        help="Narzedzie do deasemblacji (np. llvm-objdump lub aarch64-linux-gnu-objdump).",
    )
    parser.add_argument(
        "--build-dir",
        default="build",
        help="Katalog ze skompilowanymi binarkami (domyslnie: build).",
    )
    parser.add_argument(
        "--output-dir",
        default="assembly_review",
        help="Katalog wyjsciowy na pliki .s i szablon JSON (domyslnie: assembly_review).",
    )
    args = parser.parse_args(argv)

    objdump_bin = pick_objdump(args.objdump)
    if not objdump_bin:
        print("[!] Nie znaleziono programu objdump / llvm-objdump.")
        return 1

    build_dir = Path(args.build_dir)
    if not build_dir.is_dir():
        print(f"[!] Katalog kompilacji nie istnieje: {build_dir}")
        return 1

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    binaries = sorted(
        p for p in build_dir.iterdir()
        if p.name.startswith(("disp_", "kv_", "parser_")) and is_elf_binary(p)
    )
    if not binaries:
        print(f"[!] Nie znaleziono skompilowanych binarek ELF w {build_dir}")
        return 1

    template = {"schema_version": 1, "binaries": {}}
    print(f"[+] Uzywam narzedzia: {objdump_bin}")

    for bin_path in binaries:
        sha = compute_sha256(bin_path)
        _, is_pie = inspect_elf_pie(bin_path)
        if not is_pie:
            print(
                f"  [OSTRZEZENIE] {bin_path.name} nie jest skompilowany jako PIE (ET_DYN) - "
                "sprawdz baze obrazu wzgledem PC_OFFSET z utils.h!"
            )
        template["binaries"][bin_path.name] = {
            "sha256": sha,
            "is_pie": is_pie,
            "sites": [],
        }
        asm_path = out_dir / f"{bin_path.name}.s"
        res = subprocess.run(
            [objdump_bin, "-d", "-C", str(bin_path)],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            asm_path.write_text(res.stdout, encoding="utf-8")
            print(f"  [OK] Zapisano {asm_path}")
        else:
            print(f"  [OSTRZEZENIE] Nie udalo sie zdeasemblowac {bin_path.name}: {res.stderr.strip()}")

    template_path = out_dir / "trap_evidence.template.json"
    template_path.write_text(json.dumps(template, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[+] Zapisano szablon dowodow pulapek w {template_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
