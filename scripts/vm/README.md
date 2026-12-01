# Lokalna maszyna wirtualna QEMU ARM64 (z pełną obsługą MTE, PAC i BTI)

Skrypty w tym katalogu stawiają na Twoim komputerze z Linuksem (np. Fedora) maszynę wirtualną **ARM64 (Ubuntu 24.04 LTS)** w emulatorze QEMU.

W przeciwieństwie do maszyn w chmurze (AWS, Azure, GCP), tutaj mamy włączoną pełną emulację:
- **ARM MTE** (`-M virt,mte=on`)
- **ARM PAC oraz BTI** (`-cpu max`)

> **Ważna uwaga do pracy:** QEMU na laptopie x86_64 tłumaczy instrukcje ARM64 programowo (tryb TCG). Świetnie nadaje się do sprawdzania, **czy dany atak zostaje wykryty przez MTE**, ale czasy wykonania MTE są w emulatorze wielokrotnie zawyżone względem fizycznego procesora. Dlatego czasy i koszty chmurowe mierzymy na prawdziwych procesorach ARMv9 w chmurze (`infra/aws`, `infra/azure`, `infra/gcp`), a QEMU służy do pełnej weryfikacji skuteczności detekcji (w tym MTE).

## Instrukcja krok po kroku

### 1. Instalacja pakietów QEMU na hoście (jednorazowo)
```bash
./scripts/vm/setup_host.sh
```

### 2. Pobranie obrazu Ubuntu 24.04 ARM64 i utworzenie dysku (jednorazowo)
```bash
./scripts/vm/init_vm.sh
```
Skrypt pobierze oficjalny obraz chmurowy Ubuntu, utworzy użytkownika `piotr` (hasło: `thesis`), doinstaluje `clang`, `lld`, `cmake` i podmontuje katalog projektu pod `/home/piotr/Master-Thesis`.

### 3. Uruchomienie maszyny wirtualnej
```bash
./scripts/vm/start_vm.sh
```
Przy pierwszym uruchomieniu poczekaj około 2-3 minuty, aż `cloud-init` zainstaluje kompilatory. Aby wyjść z konsoli QEMU, naciśnij `Ctrl + A`, a potem `X`.

### 4. Połączenie przez SSH z drugiego terminala
```bash
./scripts/vm/connect_vm.sh
```

### 5. Uruchomienie testów wewnątrz maszyny ARM64
```bash
cd ~/Master-Thesis
python3 scripts/generate_datasets.py --force
python3 scripts/run_benchmarks.py --profile standard --efficacy-only --shuffle --seed 42 \
  --environment-note "QEMU AArch64 (-M virt,mte=on -cpu max)" \
  --output-dir results/qemu_mte_efficacy
```
