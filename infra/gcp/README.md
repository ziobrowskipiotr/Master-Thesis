# Google Cloud ARM64 (Google Axion) - środowisko pomiarowe

Ta konfiguracja Terraform uruchamia maszynę wirtualną **ARMv9-A** w chmurze Google Cloud Platform (GCP) z rodziny **Google Axion** (`n4a-standard-2` na rdzeniach Neoverse-N3 lub `c4a-standard-2` na rdzeniach Neoverse-V2).

Parametry domyślnej maszyny:
- **2 vCPU** oraz **8 GB RAM** (DDR5, dysk `hyperdisk-balanced`) w strefie `europe-west4-b`
- Sprzętowe wsparcie dla **PAC** (`paca`, `pacg`), **BTI** (`bti`) oraz **TBI** (dla `HWASan` i `Scudo`)
- Podobnie jak w AWS i Azure, hypervisor GCP nie udostępnia flagi `mte` maszynom wirtualnym gości (warianty MTE otrzymają w wynikach status `N/A`)

## Instrukcja krok po kroku

### 1. Logowanie do Google Cloud
```bash
gcloud auth application-default login
```

### 2. Uruchomienie maszyny
```bash
cd infra/gcp
terraform init
terraform apply -auto-approve -var="project_id=TWOJ_PROJECT_ID"
```
*(Aby użyć serii C4A zamiast N4A, dodaj `-var="machine_type=c4a-standard-2"`).*

### 3. Sprawdzenie flag procesora i zakończenia instalacji pakietów
```bash
ssh -i id_gcp_rsa -o StrictHostKeyChecking=no piotr@<PUBLIC_IP> "cloud-init status --wait && lscpu && grep -E '(mte|paca|pacg|bti)' /proc/cpuinfo"
```

### 4. Uruchomienie pomiarów
Zaloguj się przez SSH:
```bash
ssh -i id_gcp_rsa -o StrictHostKeyChecking=no piotr@<PUBLIC_IP>
```
A następnie wewnątrz maszyny:
```bash
cd ~/Master-Thesis
git pull
python3 scripts/generate_datasets.py --force
python3 scripts/run_benchmarks.py --profile thesis --shuffle --seed 42 \
  --environment-note "GCP Axion ARM64 (2 vCPU, 8 GB RAM)" \
  --output-dir results/gcp_axion
```

### 5. Pobranie wyników na laptopa
```bash
mkdir -p results
scp -i infra/gcp/id_gcp_rsa -r piotr@<PUBLIC_IP>:/home/piotr/Master-Thesis/results/gcp_axion ./results/
```

### 6. Usunięcie maszyny po zakończeniu pracy
```bash
cd infra/gcp
terraform destroy -auto-approve -var="project_id=TWOJ_PROJECT_ID"
```
