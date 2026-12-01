# Azure ARM64 (Microsoft Cobalt) - środowisko pomiarowe

Ta konfiguracja Terraform uruchamia maszynę wirtualną **ARM64** w chmurze Microsoft Azure z procesorem z rodziny **Microsoft Cobalt** (**ARMv9-A**: domyślnie `Standard_D2ps_v6` na rdzeniach Neoverse-N2 Cobalt 100 lub opcjonalnie `Standard_D2ps_v7` na Cobalt 200).

Parametry domyślnej maszyny:
- **2 vCPU** oraz **8 GB RAM** w regionie `swedencentral`
- Sprzętowe wsparcie dla **PAC** (`paca`, `pacg`), **BTI** (`bti`) oraz **TBI** (dla `HWASan` i `Scudo`)
- Brak ekspozycji flagi `mte` dla maszyn wirtualnych gości (warianty MTE otrzymają w wynikach status `N/A`)
- Wbudowany wyłącznik bezpieczeństwa gaszący maszynę o 21:00

## Instrukcja krok po kroku

### 1. Logowanie do Azure CLI
```bash
az login
```

### 2. Postawienie maszyny przez Terraform
```bash
cd infra/azure
terraform init
terraform apply -auto-approve
```
*(Jeśli masz odblokowany limit na nowszą serię v7, możesz dodać `-var="vm_size=Standard_D2ps_v7"`).*

### 3. Sprawdzenie flag procesora i zakończenia instalacji pakietów
```bash
ssh -i id_cobalt_rsa -o StrictHostKeyChecking=no piotr@<PUBLIC_IP> "cloud-init status --wait && lscpu && grep -E '(mte|paca|pacg|bti)' /proc/cpuinfo"
```

### 4. Uruchomienie pomiarów
Zaloguj się przez SSH:
```bash
ssh -i id_cobalt_rsa -o StrictHostKeyChecking=no piotr@<PUBLIC_IP>
```
A następnie na maszynie:
```bash
cd ~/Master-Thesis
git pull
python3 scripts/generate_datasets.py --force
python3 scripts/run_benchmarks.py --profile thesis --shuffle --seed 42 \
  --environment-note "Azure Cobalt ARM64 (2 vCPU, 8 GB RAM)" \
  --output-dir results/azure_cobalt
```

### 5. Pobranie wyników na laptopa
```bash
mkdir -p results
scp -i infra/azure/id_cobalt_rsa -r piotr@<PUBLIC_IP>:/home/piotr/Master-Thesis/results/azure_cobalt ./results/
```

### 6. Usunięcie maszyny po zakończeniu pracy
```bash
cd infra/azure
terraform destroy -auto-approve
```
