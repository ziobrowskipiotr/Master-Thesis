# AWS ARM64 (Amazon Graviton4) - środowisko pomiarowe

Ta konfiguracja Terraform stawia maszynę wirtualną **ARM64** w chmurze AWS z procesorem **AWS Graviton4** (rdzenie **ARMv9-A / Neoverse-V2**).

Domyślna instancja **`m8g.large`** daje:
- **2 vCPU** (fizyczne rdzenie bez współdzielenia wątków SMT)
- **8 GB RAM** (DDR5)
- Sprzętowe wsparcie dla **PAC** (`paca`, `pacg`), **BTI** (`bti`) oraz **TBI** (dla `HWASan` i `Scudo`)
- Brak flagi `mte` po stronie maszyny wirtualnej (skrypt automatycznie oznaczy warianty MTE jako `N/A`)

## Instrukcja krok po kroku

### 1. Logowanie do AWS
Ustaw swoje klucze dostępowe w terminalu (albo użyj `aws configure`):
```bash
export AWS_ACCESS_KEY_ID="TWOJ_ACCESS_KEY_ID"
export AWS_SECRET_ACCESS_KEY="TWOJ_SECRET_ACCESS_KEY"
export AWS_DEFAULT_REGION="eu-central-1"
```

### 2. Uruchomienie maszyny
```bash
cd infra/aws
terraform init
terraform apply -auto-approve
```

### 3. Sprawdzenie flag procesora i zakończenia instalacji pakietów
Po starcie maszyny poczekaj chwilę, aż `cloud-init` doinstaluje pakiety w tle:
```bash
ssh -i id_aws_rsa -o StrictHostKeyChecking=no ubuntu@<PUBLIC_IP> "cloud-init status --wait && lscpu && grep -E '(mte|paca|pacg|bti)' /proc/cpuinfo"
```

### 4. Uruchomienie pomiarów na maszynie
Zaloguj się przez SSH:
```bash
ssh -i id_aws_rsa -o StrictHostKeyChecking=no ubuntu@<PUBLIC_IP>
```
A następnie wewnątrz maszyny uruchom:
```bash
cd ~/Master-Thesis
git pull
python3 scripts/generate_datasets.py --force
python3 scripts/run_benchmarks.py --profile thesis --shuffle --seed 42 \
  --environment-note "AWS EC2 m8g.large (Graviton4 / Neoverse-V2)" \
  --output-dir results/aws_graviton4
```

### 5. Pobranie wyników na laptopa
Na swoim komputerze:
```bash
mkdir -p results
scp -i infra/aws/id_aws_rsa -r ubuntu@<PUBLIC_IP>:/home/ubuntu/Master-Thesis/results/aws_graviton4 ./results/
```

### 6. Usunięcie zasobów po pomiarach (żeby nie naliczało opłat)
```bash
cd infra/aws
terraform destroy -auto-approve
```
