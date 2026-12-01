#!/usr/bin/env bash
# Wygodny skrót do logowania przez SSH na lokalną maszynę QEMU (port 2222)
echo "[+] Laczenie z lokalna maszyna ARM64 przez SSH (port 2222)..."
echo "    Haslo uzytkownika (jesli zapyta): thesis"
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 piotr@localhost "$@"
