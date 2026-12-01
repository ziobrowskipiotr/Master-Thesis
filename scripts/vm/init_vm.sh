#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="$DIR/vm_data"

mkdir -p "$VM_DIR"
cd "$VM_DIR"

IMG_NAME="noble-server-cloudimg-arm64.img"
IMG_URL="https://cloud-images.ubuntu.com/noble/current/$IMG_NAME"

# Pobieramy bazowy obraz Ubuntu 24.04 ARM64 tylko wtedy, gdy jeszcze go nie ma na dysku
if [ ! -f "$IMG_NAME" ]; then
    echo "[+] Pobieranie obrazu Ubuntu 24.04 Noble ARM64 (~650 MB)..."
    curl -L -o "$IMG_NAME" "$IMG_URL"
else
    echo "[+] Obraz bazowy $IMG_NAME juz istnieje."
fi

# Tworzymy dysk roboczy qcow2 oparty na obrazie bazowym
if [ ! -f "ubuntu-arm64.qcow2" ]; then
    echo "[+] Tworzenie dysku roboczego qcow2 (25 GB)..."
    qemu-img create -f qcow2 -b "$IMG_NAME" -F qcow2 ubuntu-arm64.qcow2 25G
fi

echo "[+] Przygotowywanie konfiguracji startowej cloud-init..."

SSH_KEY_BLOCK=""
if [ -f "$HOME/.ssh/id_ed25519.pub" ]; then
    SSH_KEY_BLOCK=$(printf '    ssh_authorized_keys:\n      - %s' "$(cat "$HOME/.ssh/id_ed25519.pub")")
elif [ -f "$HOME/.ssh/id_rsa.pub" ]; then
    SSH_KEY_BLOCK=$(printf '    ssh_authorized_keys:\n      - %s' "$(cat "$HOME/.ssh/id_rsa.pub")")
fi

cat <<EOF > user-data
#cloud-config
hostname: arm64-thesis-vm
users:
  - name: piotr
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    plain_text_passwd: thesis
    lock_passwd: false
${SSH_KEY_BLOCK}

ssh_pwauth: true
chpasswd:
  expire: false

package_update: true
packages:
  - build-essential
  - clang
  - llvm
  - lld
  - ccache
  - cmake
  - ninja-build
  - time
  - git
  - binutils
  - python3
  - python3-pip
  - python3-numpy
  - python3-pandas
  - python3-matplotlib
  - python3-seaborn

runcmd:
  - mkdir -p /home/piotr/Master-Thesis
  - chown -R piotr:piotr /home/piotr/Master-Thesis
  - echo "thesis /home/piotr/Master-Thesis 9p trans=virtio,version=9p2000.L,rw 0 0" >> /etc/fstab
  - mount -a || true
  - echo "Maszyna QEMU ARM64 (MTE + PAC + BTI) jest gotowa do pracy!" > /etc/motd
EOF

cat <<EOF > meta-data
instance-id: arm64-thesis-01
local-hostname: arm64-thesis-vm
EOF

echo "[+] Tworzenie plyty seed.iso dla cloud-init..."
genisoimage -output seed.iso -volid cidata -joliet -rock user-data meta-data

# Szukamy pliku firmware UEFI dla architektury AArch64
if [ ! -f "QEMU_EFI.fd" ]; then
    echo "[+] Szukanie firmware UEFI (EDK2) w systemie..."
    if [ -f "/usr/share/edk2/aarch64/QEMU_EFI.fd" ]; then
        cp /usr/share/edk2/aarch64/QEMU_EFI.fd ./QEMU_EFI.fd
    elif [ -f "/usr/share/AAVMF/AAVMF_CODE.fd" ]; then
        cp /usr/share/AAVMF/AAVMF_CODE.fd ./QEMU_EFI.fd
    else
        echo "[!] Uwaga: nie znaleziono pliku QEMU_EFI.fd. Zainstaluj pakiet edk2-aarch64."
    fi
fi

echo "[+] Gotowe! Mozesz teraz uruchomic maszyne skryptem ./scripts/vm/start_vm.sh"
