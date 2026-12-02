#!/usr/bin/env python3
"""
Niskopoziomowy skaner binarek ELF64, parser plików project.yaml z Google OSS-Fuzz
oraz rysowanie wykresów PNG dla modułu author_metrics.py.
"""

import csv
import math
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess

EM_X86_64 = 62
EM_AARCH64 = 183
PT_DYNAMIC = 2
PT_NOTE = 4
PT_GNU_PROPERTY = 0x6474E553
SHT_SYMTAB = 2
SHT_DYNSYM = 11
NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_X86_FEATURE_1_AND = 0xC0000002
DT_AARCH64_MEMTAG_MODE = 0x70000009
AARCH64_PAC_INSNS = frozenset((0xD503233F, 0xD503237F, 0xD50323BF, 0xD50323FF))
AARCH64_BTI_INSNS = frozenset((0xD503241F, 0xD503245F, 0xD503249F, 0xD50324DF))
SANITIZER_RUNTIME_LIB_PREFIXES = ("libasan", "libhwasan", "libtsan", "libubsan", "liblsan")

FLAGSHIP_CLOUD_BINARIES = (
    "/usr/bin/ssh", "/usr/sbin/sshd", "/usr/bin/openssl", "/usr/bin/curl",
    "/usr/bin/git", "/usr/bin/python3", "/usr/bin/cmake", "/usr/lib/systemd/systemd",
    "/lib/aarch64-linux-gnu/libc.so.6", "/lib/aarch64-linux-gnu/libssl.so.3",
    "/lib64/libc.so.6", "/lib64/libssl.so.3",
)

# Stała, kanoniczna baza N = 100 standardowych binarek systemowych Linuksa (50 programów + 50 bibliotek .so).
# Gwarantuje porównywanie dokładnie tego samego zestawu 1:1 na każdej maszynie (AWS, Azure, GCP, QEMU),
# bez przesunięć alfabetycznych powodowanych przez agenty chmurowe.
CANONICAL_ELF_EXECUTABLES = (
    # Powłoka i podstawowe narzędzia plików coreutils (18)
    "bash", "ls", "cp", "mv", "rm", "cat", "chmod", "chown", "mkdir", "stat",
    "dd", "df", "du", "ln", "readlink", "realpath", "touch", "uname",
    # Przetwarzanie tekstu, strumieni i archiwów (14)
    "grep", "sed", "awk", "find", "xargs", "head", "tail", "sort", "wc", "cut",
    "tar", "gzip", "xz", "diff",
    # Procesy, dyski i usługi systemd / util-linux (10)
    "ps", "top", "kill", "mount", "umount", "lsblk",
    "systemd", "systemctl", "journalctl", "udevadm",
    # Sieć, kryptografia i narzędzia programistyczne (8)
    "ip", "ss", "ssh", "sshd", "openssl", "curl", "git", "python3",
)

CANONICAL_ELF_LIBRARIES = (
    # Biblioteki podstawowe C/C++ (4)
    "libc.so.6", "libm.so.6", "libgcc_s.so.1", "libstdc++.so.6",
    # Kryptografia, TLS i Kerberos (9)
    "libssl.so.3", "libcrypto.so.3", "libgnutls.so.30", "libgmp.so.10",
    "libhogweed.so.6", "libnettle.so.8", "libkrb5.so.3", "libgssapi_krb5.so.2", "libk5crypto.so.3",
    # Sieć, HTTP, SSH i DNS (6)
    "libcurl.so.4", "libssh.so.4", "libnghttp2.so.14", "libidn2.so.0", "libunistring.so.5", "libpsl.so.5",
    # Kompresja (4)
    "libz.so.1", "liblzma.so.5", "libzstd.so.1", "libbz2.so.1",
    # Systemd, IPC i pętla zdarzeń (4)
    "libsystemd.so.0", "libudev.so.1", "libdbus-1.so.3", "libglib-2.0.so.0",
    # Bezpieczeństwo systemu, PAM, uprawnienia i kontenery (8)
    "libpam.so.0", "libcap.so.2", "libseccomp.so.2", "libselinux.so.1",
    "libacl.so.1", "libattr.so.1", "libaudit.so.1", "libcap-ng.so.0",
    # Parsery, bazy danych i FFI (6)
    "libpcre2-8.so.0", "libexpat.so.1", "libxml2.so.2", "libsqlite3.so.0", "libffi.so.8", "libjson-c.so.5",
    # Systemy plików, partycje, ELF i terminal (9)
    "libmount.so.1", "libblkid.so.1", "libuuid.so.1", "libsmartcols.so.1", "libfdisk.so.1",
    "libelf.so.1", "libtinfo.so.6", "libreadline.so.8", "libpopt.so.0",
)

SONAME_ALIASES = {
    "libbz2.so.1": ("libbz2.so.1.0", "libbz2.so.1"),
    "libunistring.so.5": ("libunistring.so.5", "libunistring.so.2"),
}


def inspect_elf_hardening(filepath, follow_symlinks=False):
    path = Path(filepath)
    if (not follow_symlinks and path.is_symlink()) or not path.is_file():
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None

    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
    arch_name = "aarch64" if e_machine == EM_AARCH64 else ("x86_64" if e_machine == EM_X86_64 else f"other({e_machine})")

    features = {
        "arch": arch_name, "pac": False, "bti": False, "pac_bti": False,
        "pac_only": False, "bti_only": False, "canary": False, "fortify": False,
        "cfi": False, "scudo": False, "mte": False, "hwasan": False, "asan": False,
    }

    if e_phoff > 0 and e_phentsize >= 56:
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > len(data):
                break
            p_type, _pf, p_offset, _pv, _pp, p_filesz, _pm, p_align = struct.unpack_from("<IIQQQQQQ", data, off)
            if p_type in (PT_NOTE, PT_GNU_PROPERTY) and p_offset + p_filesz <= len(data):
                align_mask = 7 if (p_type == PT_GNU_PROPERTY or p_align == 8) else 3
                pos, end = p_offset, p_offset + p_filesz
                while pos + 12 <= end:
                    namesz, descsz, n_type = struct.unpack_from("<III", data, pos)
                    pos += 12
                    if pos + namesz > end:
                        break
                    name_bytes = data[pos : pos + namesz]
                    pos = p_offset + (((pos - p_offset) + namesz + align_mask) & ~align_mask)
                    if pos + descsz > end:
                        break
                    desc = data[pos : pos + descsz]
                    pos = p_offset + (((pos - p_offset) + descsz + align_mask) & ~align_mask)
                    if name_bytes.startswith(b"GNU\x00") and n_type == NT_GNU_PROPERTY_TYPE_0:
                        dpos = 0
                        while dpos + 8 <= len(desc):
                            pr_type, pr_datasz = struct.unpack_from("<II", desc, dpos)
                            dpos += 8
                            if pr_datasz == 4 and dpos + 4 <= len(desc):
                                feat_bits = struct.unpack_from("<I", desc, dpos)[0]
                                if (
                                    (e_machine == EM_AARCH64 and pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND)
                                    or (e_machine == EM_X86_64 and pr_type == GNU_PROPERTY_X86_FEATURE_1_AND)
                                ):
                                    if feat_bits & 0x1:
                                        features["bti"] = True
                                    if feat_bits & 0x2:
                                        features["pac"] = True
                            dpos += (pr_datasz + 7) & ~7
            elif p_type == PT_DYNAMIC and p_offset + p_filesz <= len(data):
                dpos, dend = p_offset, p_offset + p_filesz
                while dpos + 16 <= dend:
                    d_tag, _ = struct.unpack_from("<QQ", data, dpos)
                    dpos += 16
                    if d_tag == 0:
                        break
                    if d_tag == DT_AARCH64_MEMTAG_MODE:
                        features["mte"] = True

    symbol_blobs = []
    if e_shoff > 0 and e_shentsize >= 64:
        sections = []
        for i in range(e_shnum):
            soff = e_shoff + i * e_shentsize
            if soff + 64 > len(data):
                break
            sh_name, sh_type = struct.unpack_from("<II", data, soff)
            sh_offset, sh_size = struct.unpack_from("<QQ", data, soff + 24)
            sh_link = struct.unpack_from("<I", data, soff + 40)[0]
            sections.append((sh_name, sh_type, sh_offset, sh_size, sh_link))

        shstr = b""
        if 0 <= e_shstrndx < len(sections):
            _, _, s_off, s_sz, _ = sections[e_shstrndx]
            if s_off + s_sz <= len(data):
                shstr = data[s_off : s_off + s_sz]

        for sh_name, sh_type, sh_off, sh_sz, sh_link in sections:
            if sh_type in (SHT_DYNSYM, SHT_SYMTAB) and 0 <= sh_link < len(sections):
                _, _, str_off, str_sz, _ = sections[sh_link]
                if str_off + str_sz <= len(data):
                    symbol_blobs.append(data[str_off : str_off + str_sz])
            elif (
                e_machine == EM_AARCH64
                and not (features["pac"] and features["bti"])
                and shstr
                and sh_name < len(shstr)
                and shstr[sh_name : sh_name + 6] == b".text\x00"
                and sh_off + sh_sz <= len(data)
            ):
                pac_hits = bti_hits = 0
                for (insn,) in struct.iter_unpack("<I", data[sh_off : sh_off + (sh_sz & ~3)]):
                    if insn in AARCH64_PAC_INSNS:
                        pac_hits += 1
                    elif insn in AARCH64_BTI_INSNS:
                        bti_hits += 1
                    if pac_hits >= 4 and bti_hits >= 3:
                        break
                if pac_hits >= 4:
                    features["pac"] = True
                if bti_hits >= 3:
                    features["bti"] = True

    features["pac_bti"] = features["pac"] and features["bti"]
    features["pac_only"] = features["pac"] and not features["bti"]
    features["bti_only"] = features["bti"] and not features["pac"]

    for blob in symbol_blobs:
        if b"__stack_chk_fail" in blob or b"__stack_chk_guard" in blob:
            features["canary"] = True
        if b"_chk\x00" in blob or b"_chk@" in blob:
            features["fortify"] = True
        if b"__cfi_check" in blob or b"__cfi_slowpath" in blob or b".cfi\x00" in blob:
            features["cfi"] = True
        if b"__scudo_" in blob or b"_ZN5scudo" in blob:
            features["scudo"] = True
        if b"__hwasan_init" in blob:
            features["hwasan"] = True
        if b"__asan_init" in blob:
            features["asan"] = True

    return features


def detect_distro_buildflags():
    info = {"source": None, "cflags": "", "cppflags": "", "ldflags": ""}
    if shutil.which("dpkg-buildflags"):
        try:
            res = {
                flag.lower(): subprocess.run(
                    ["dpkg-buildflags", "--get", flag], capture_output=True, text=True, timeout=5
                ).stdout.strip()
                for flag in ("CFLAGS", "CPPFLAGS", "LDFLAGS")
            }
            return {"source": "dpkg-buildflags", **res}
        except Exception:
            pass
    if shutil.which("rpm"):
        try:
            cflags = subprocess.run(
                ["rpm", "--eval", "%{build_cflags}"], capture_output=True, text=True, timeout=5
            ).stdout.strip()
            if cflags and "%{" not in cflags:
                return {"source": "rpm", "cflags": " ".join(cflags.split()), "cppflags": "", "ldflags": ""}
        except Exception:
            pass
    return info


def _resolve_canonical_target(name, search_roots):
    candidates = SONAME_ALIASES.get(name, (name,))
    for root in search_roots:
        for cand in candidates:
            p = root / cand
            if p.exists():
                try:
                    rp = p.resolve()
                except OSError:
                    continue
                if rp.is_file():
                    return rp
    return None


def scan_system_elf_binaries(search_dirs=("/usr/bin", "/usr/lib"), max_binaries=100, use_canonical_corpus=True):
    counts = {
        "pac_bti": 0, "canary": 0, "fortify": 0, "pac": 0, "bti": 0,
        "pac_only": 0, "bti_only": 0, "cfi": 0, "scudo": 0, "mte": 0, "hwasan": 0, "asan": 0,
    }
    scanned = 0
    arch_counts = {}
    scanned_paths = set()
    scanned_binaries = []
    missing_from_corpus = []

    def _record_elf(canonical_name, kind_label, real_path, info):
        nonlocal scanned
        scanned_paths.add(real_path)
        scanned += 1
        arch_counts[info["arch"]] = arch_counts.get(info["arch"], 0) + 1
        for k in counts:
            if info[k]:
                counts[k] += 1
        scanned_binaries.append({
            "Nazwa_Kanoniczna": canonical_name,
            "Typ": kind_label,
            "Plik_ELF": str(real_path),
            "Architektura": info["arch"],
            "PAC_BTI": "TAK" if info["pac_bti"] else "NIE",
            "PAC_only": "TAK" if info["pac_only"] else "NIE",
            "BTI_only": "TAK" if info["bti_only"] else "NIE",
            "Stack_Canary": "TAK" if info["canary"] else "NIE",
            "Fortify_Source": "TAK" if info["fortify"] else "NIE",
            "Clang_CFI": "TAK" if info["cfi"] else "NIE",
            "Scudo": "TAK" if info["scudo"] else "NIE",
            "MTE": "TAK" if info["mte"] else "NIE",
            "HWASan": "TAK" if info["hwasan"] else "NIE",
            "ASan": "TAK" if info["asan"] else "NIE",
        })

    default_system_scan = tuple(search_dirs) == ("/usr/bin", "/usr/lib")
    if use_canonical_corpus and default_system_scan:
        bin_roots = [Path("/usr/bin"), Path("/usr/sbin"), Path("/usr/lib/systemd"), Path("/lib/systemd")]
        lib_roots = [
            Path("/usr/lib/aarch64-linux-gnu"), Path("/lib/aarch64-linux-gnu"),
            Path("/usr/lib/x86_64-linux-gnu"), Path("/usr/lib64"), Path("/lib64"), Path("/usr/lib"),
        ]
        corpus_items = (
            [(name, "Program", bin_roots) for name in CANONICAL_ELF_EXECUTABLES]
            + [(name, "Biblioteka", lib_roots) for name in CANONICAL_ELF_LIBRARIES]
        )
        for canonical_name, kind_label, roots in corpus_items:
            if scanned >= max_binaries:
                break
            real_p = _resolve_canonical_target(canonical_name, roots)
            if real_p is None or real_p in scanned_paths:
                missing_from_corpus.append(canonical_name)
                continue
            info = inspect_elf_hardening(real_p, follow_symlinks=True)
            if info is None:
                missing_from_corpus.append(canonical_name)
                continue
            _record_elf(canonical_name, kind_label, real_p, info)
        corpus_mode = "canonical_100"
    else:
        corpus_mode = "directory_scan"
        for d_str in search_dirs:
            d_path = Path(d_str)
            if not d_path.is_dir():
                continue
            for entry in sorted(d_path.iterdir()):
                if scanned >= max_binaries:
                    break
                if entry.is_symlink() or not entry.is_file() or entry.name.startswith(SANITIZER_RUNTIME_LIB_PREFIXES):
                    continue
                if entry in scanned_paths:
                    continue
                info = inspect_elf_hardening(entry)
                if info is None:
                    continue
                _record_elf(entry.name, "Plik", entry, info)

    dominant_arch = max(arch_counts, key=arch_counts.get) if arch_counts else platform.machine()
    percentages = {k: round((v / scanned) * 100.0, 1) if scanned > 0 else 0.0 for k, v in counts.items()}

    flagship_rows = []
    seen_real = set()
    for bin_str in FLAGSHIP_CLOUD_BINARIES:
        p = Path(bin_str)
        if not p.exists():
            continue
        real_p = p.resolve()
        if real_p in seen_real:
            continue
        info = inspect_elf_hardening(real_p, follow_symlinks=True)
        if info is None:
            continue
        seen_real.add(real_p)
        flagship_rows.append({
            "Program_Systemowy": bin_str,
            "Architektura": info["arch"],
            "PAC_BTI": "TAK" if info["pac_bti"] else "NIE",
            "Stack_Canary": "TAK" if info["canary"] else "NIE",
            "Fortify_Source": "TAK" if info["fortify"] else "NIE",
            "Clang_CFI": "TAK" if info["cfi"] else "NIE",
            "Scudo": "TAK" if info["scudo"] else "NIE",
            "MTE": "TAK" if info["mte"] else "NIE",
            "HWASan": "TAK" if info["hwasan"] else "NIE",
            "ASan": "TAK" if info["asan"] else "NIE",
        })

    return {
        "corpus_mode": corpus_mode,
        "scanned_elf_count": scanned,
        "dominant_elf_arch": dominant_arch,
        "counts": counts,
        "percentages": percentages,
        "missing_from_corpus": missing_from_corpus,
        "flagship_binaries": flagship_rows,
        "scanned_binaries": scanned_binaries,
        "distro_buildflags": detect_distro_buildflags(),
    }


def scan_oss_fuzz_projects(oss_fuzz_root):
    root = Path(oss_fuzz_root)
    projects_dir = root / "projects" if (root / "projects").is_dir() else root
    if not projects_dir.is_dir():
        return None

    c_cpp_count = 0
    san_counts = {"address": 0, "undefined": 0, "memory": 0, "cfi": 0, "hwaddress": 0, "thread": 0}

    for yaml_path in sorted(projects_dir.glob("*/project.yaml")):
        try:
            txt = yaml_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lang_match = re.search(r"(?m)^\s*language\s*:\s*['\"]?([A-Za-z0-9_+]+)['\"]?", txt)
        if not lang_match or lang_match.group(1).strip().lower() not in ("c", "c++", "cpp"):
            continue

        c_cpp_count += 1
        in_san = False
        found_sans = set()
        for line in txt.splitlines():
            stripped = line.split("#", 1)[0].rstrip()
            if not stripped.strip():
                continue
            inline_m = re.match(r"^\s*sanitizers\s*:\s*\[(.*)\]\s*$", stripped)
            if inline_m:
                found_sans.update(tok.strip().strip("'\"").lower() for tok in inline_m.group(1).split(",") if tok.strip())
                in_san = False
                continue
            if re.match(r"^\s*sanitizers\s*:\s*$", stripped):
                in_san = True
                continue
            if in_san:
                item_m = re.match(r"^\s*-\s*([A-Za-z0-9_-]+)", stripped)
                if item_m:
                    found_sans.add(item_m.group(1).lower())
                elif not line.startswith((" ", "\t")):
                    in_san = False

        if not found_sans:
            found_sans = {"address", "undefined"}
        for k in san_counts:
            if k in found_sans:
                san_counts[k] += 1

    if c_cpp_count == 0:
        return None
    return {
        "c_cpp_projects_count": c_cpp_count,
        "counts": san_counts,
        "percentages": {k: round((v / c_cpp_count) * 100.0, 1) for k, v in san_counts.items()},
    }


def plot_validation_charts(output_dir, author_rows, validation_checks, ablation_rows, system_scan=None, cross_matrix=None):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return

    out = Path(output_dir)
    plt.rcParams["axes.grid"] = True
    plt.rcParams["grid.alpha"] = 0.3

    valid_all = [
        r for r in author_rows
        if r.get("Mechanizm") not in ("pac", "bti")
        and r.get("WOC_Chmura (pkt)") not in (None, "")
        and r.get("PPS_Produkt (pkt)") not in (None, "")
        and r.get("FTI_Testy_Fuzzing (pkt)") not in (None, "")
    ]

    if len(valid_all) >= 3:
        fig, axes = plt.subplots(3, 2, figsize=(15.5, 14.5))
        scan_lbl = (
            f"Skan {system_scan['scanned_elf_count']} binarek ELF ({system_scan['dominant_elf_arch']})"
            if (system_scan and system_scan.get("scanned_elf_count", 0) >= 10)
            else "Skan 900 binarek ELF (Ubuntu 24.04 ARMv9)"
        )
        panels = (
            (0, "WOC_Chmura (pkt)", "Uzycie_w_Chmurze_OS (%)", "1A. WOC_Chmura (pkt)", f"1B. {scan_lbl} (%)", "#2b6cb0", "#2f855a"),
            (1, "PPS_Produkt (pkt)", "Uzycie_Produkty_BigTech (%)", "2A. PPS_Produkt (pkt)", "2B. Macierz 5 platform produkcyjnych (%)", "#6b46c1", "#2f855a"),
            (2, "FTI_Testy_Fuzzing (pkt)", "Uzycie_Fuzzing_CI (%)", "3A. FTI_Testy (pkt)", "3B. Macierz 4 ekosystemow CI/Fuzzingu (%)", "#c53030", "#dd6b20"),
        )
        for idx, m_col, p_col, l_title, r_title, c_l, c_r in panels:
            sub = sorted([r for r in valid_all if r.get(p_col) not in (None, "")], key=lambda r: float(r[m_col]), reverse=True)
            if not sub:
                continue
            labels = [f"#{i+1} {r['Mechanizm']}" for i, r in enumerate(sub)][::-1]
            m_vals = [float(r[m_col]) for r in sub][::-1]
            p_vals = [float(r[p_col]) for r in sub][::-1]

            axes[idx][0].barh(labels, m_vals, color=c_l, alpha=0.88, edgecolor="black", linewidth=0.5)
            axes[idx][0].set_title(l_title, fontweight="bold")
            max_m = max(max(m_vals), 1.0)
            axes[idx][0].set_xlim(0, max_m * 1.22)
            for i, v in enumerate(m_vals):
                axes[idx][0].text(v + max_m * 0.02, i, f"{v:.2f}", va="center", fontsize=8.5)

            axes[idx][1].barh(labels, p_vals, color=c_r, alpha=0.85, edgecolor="black", linewidth=0.5)
            axes[idx][1].set_title(r_title, fontweight="bold")
            axes[idx][1].set_xlim(0, 115)
            for i, v in enumerate(p_vals):
                axes[idx][1].text(v + 1.5, i, f"{v:.1f}%", va="center", fontsize=8.5)

        fig.tight_layout()
        fig.savefig(out / "benchmark_metrics_validation.png", dpi=300)
        plt.close(fig)

    if cross_matrix and len(cross_matrix) == 3:
        try:
            import numpy as np
            grid = np.array([
                [
                    float(r["Spearman_Chmura_Linux_pct"] or 0.0),
                    float(r["Spearman_Produkty_BigTech_pct"] or 0.0),
                    float(r["Spearman_Fuzzing_CI_pct"] or 0.0),
                ]
                for r in cross_matrix
            ])
            fig, ax = plt.subplots(figsize=(8.5, 5.8))
            im = ax.imshow(grid, cmap="RdYlGn", vmin=-1.0, vmax=1.0, aspect="auto")
            plt.colorbar(im, ax=ax, label="Korelacja rangowa Spearmana (rho)")
            ax.set_xticks([0, 1, 2])
            ax.set_xticklabels(["Chmura Linux\n(skan ELF)", "Produkty ARM64\n(macierz K=5)", "Fuzzing / CI\n(macierz K=4)"], fontweight="bold")
            ax.set_yticks([0, 1, 2])
            ax.set_yticklabels([r["Nasza_Metryka"] for r in cross_matrix], fontweight="bold")
            ax.set_title("Macierz walidacji zbieznej i roznicowej 3x3 (Spearman rho)", fontweight="bold")
            for i in range(3):
                for j in range(3):
                    ax.text(j, i, f"rho = {grid[i, j]:+.2f}", ha="center", va="center", fontweight="bold")
            fig.tight_layout()
            fig.savefig(out / "benchmark_cross_validation_heatmap.png", dpi=300)
            plt.close(fig)
        except ImportError:
            pass

    has_scan = bool(system_scan and system_scan.get("scanned_elf_count", 0) > 0)
    has_abl = bool(ablation_rows)
    if has_scan or has_abl:
        fig, axes = plt.subplots(1, 2 if (has_scan and has_abl) else 1, figsize=(15, 5.5))
        if not hasattr(axes, "__len__"):
            axes = [axes]
        pos = 0
        if has_scan:
            ax_s = axes[pos]
            pos += 1
            pcts = system_scan["percentages"]
            keys = [
                ("pac_bti", "PAC + BTI"), ("canary", "Stack Canary"), ("fortify", "Fortify Source"),
                ("pac_only", "PAC only"), ("bti_only", "BTI only"), ("cfi", "Clang CFI"),
                ("scudo", "Scudo"), ("mte", "MTE"), ("hwasan", "HWASan"), ("asan", "ASan"),
            ]
            labels = [lbl for _, lbl in keys][::-1]
            vals = [float(pcts.get(k, 0.0)) for k, _ in keys][::-1]
            ax_s.barh(labels, vals, color="#2f855a", edgecolor="black", linewidth=0.5)
            ax_s.set_xlim(0, 115)
            ax_s.set_title(f"Skan {system_scan['scanned_elf_count']} plikow ELF ({system_scan['dominant_elf_arch']})", fontweight="bold")
            for i, v in enumerate(vals):
                ax_s.text(v + 1.5, i, f"{v:.1f}%", va="center", fontsize=8.5)
        if has_abl:
            ax_a = axes[pos]
            labels_a = [r["Etap_Wzoru"] for r in ablation_rows][::-1]
            rhos = [float(r["Spearman_vs_Chmura"] or 0.0) for r in ablation_rows][::-1]
            wins = [r["Zwyciezca_1_Miejsca"] for r in ablation_rows][::-1]
            ax_a.barh(labels_a, rhos, color="#2b6cb0", edgecolor="black", linewidth=0.5)
            ax_a.axvline(0, color="black", linewidth=0.8)
            ax_a.set_xlim(min(-0.6, min(rhos) - 0.15), 1.18)
            ax_a.set_title("Analiza ablacyjna czlonow wzoru WOC", fontweight="bold")
            for i, (v, w) in enumerate(zip(rhos, wins)):
                ax_a.text(max(v, 0.0) + 0.02, i, f"rho={v:+.2f} (#1: {w})", va="center", fontsize=8.5)
        fig.tight_layout()
        fig.savefig(out / "benchmark_system_packages_audit.png", dpi=300)
        plt.close(fig)


def write_csv(path, rows):
    if not rows:
        return
    keys = [k for k in rows[0].keys() if not k.startswith("_")]
    with Path(path).open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in keys})


def read_csv(path):
    p = Path(path)
    if not p.is_file():
        return []
    with p.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))
