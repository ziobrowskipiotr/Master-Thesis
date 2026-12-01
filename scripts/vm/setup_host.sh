#!/usr/bin/env bash
set -e

# Instaluje na Fedorze pakiety potrzebne do uruchomienia lokalnej maszyny ARM64 w QEMU
echo "[+] Instalacja pakietow QEMU i narzedzi pomocniczych na Fedorze..."
sudo dnf install -y \
    qemu-system-aarch64 \
    qemu-img \
    edk2-aarch64 \
    genisoimage \
    curl \
    openssh-clients

echo "[+] Wszystkie pakiety zainstalowano pomyslnie!"
