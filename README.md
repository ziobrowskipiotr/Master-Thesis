# Badanie mechanizmów bezpieczeństwa pamięci w architekturze ARM64

Repozytorium pracy magisterskiej poświęconej praktycznej ocenie narzutu wydajnościowego, kosztu chmurowego oraz skuteczności detekcji błędów pamięci i przepływu sterowania na procesorach **ARM64 (ARMv8.3-A / ARMv8.5-A / ARMv9-A)**.

## Co dokładnie bada ten projekt?

Projekt zestawia ze sobą **3 autorskie mikro-aplikacje w C/C++** zawierające łącznie **14 kontrolowanych scenariuszy ataków** oraz warianty poprawnej pracy (`P0`, `M0`, `D0`):

1. **Parser binarny TLV (`apps/parser/parser.c`) - błędy przestrzenne (Spatial):**
   - `P1`: przepełnienie bufora na stercie (*Heap Buffer Overflow*)
   - `P2`: przepełnienie bufora na stosie (*Stack Buffer Overflow*)
   - `P3`: przepełnienie tablicy w sekcji globalnej (*Global Buffer Overflow*)
   - `P4`: odczyt poza granicą bufora na stercie (*Heap Out-of-Bounds Read*)
   - `P5`: małe przepełnienie wewnątrz jednego 16-bajtowego bloku MTE (*Sub-granule Overflow*: alokacja 8 B, zapis 12 B)
   - `P6`: podmiana pola `is_admin` wewnątrz tej samej struktury na stosie (*Data-Oriented Programming / Intra-object Overflow*)
2. **Magazyn klucz-wartość (`apps/key_value_store/key_value_store.cpp`) - błędy czasowe (Temporal):**
   - `M1`: zapis do zwolnionego bloku na stercie (*Heap Use-After-Free*)
   - `M2`: podwójne zwolnienie tego samego wskaźnika (*Heap Double-Free*)
   - `M3`: użycie zmiennej lokalnej po wyjściu poza jej zasięg (*Stack Use-After-Scope*)
3. **Dispatcher zdarzeń (`apps/dispatcher/dispatcher.cpp`) - ataki na przepływ sterowania (Control Flow):**
   - `D1`: nadpisanie rejestru powrotu `x30 (LR)` na stosie (*Stack Smashing / ROP*)
   - `D2`: podmiana wskaźnika funkcji na funkcję o niezgodnym typie argumentów (*Forward-Edge Indirect Call Hijack*)
   - `D2_bypass`: podmiana wskaźnika na funkcję o zgodnej sygnaturze (pokazuje praktyczną granicę ochrony `CFI`)
   - `D3`: podmiana tablicy metod wirtualnych `vtable` w obiekcie C++ (*Vtable Hijack*)
   - `D4`: skok pośredni o `+4` bajty w głąb funkcji z pominięciem instrukcji lądowiska `BTI`

### Badane warstwy zabezpieczeń
- **Kompilatorowe:** `Stack Canary` (`-fstack-protector-strong`), `ThinLTO + Clang CFI`, `_FORTIFY_SOURCE=3 + Bounds`
- **Sprzętowe ARM64:** `PAC` (`pac-ret`), `BTI` (`bti`), `MTE Sync` oraz `MTE Async` (`armv8.5-a+memtag`)
- **Alokator utwardzony:** samodzielny `Scudo` (sumy kontrolne nagłówków i kwarantanna chunków bez sprzętowego MTE)
- **Sanitizery referencyjne:** `AddressSanitizer (ASan)` oraz `HWAddressSanitizer (HWASan / ARM TBI)`
- **Profile wielowarstwowe:** `cfi_pac_bti`, `cfi_pac_bti_mte`, `cfi_pac_bti_mte_fortify_bounds`

## Struktura katalogów

- `apps/` oraz `common/utils.h` - kod źródłowy aplikacji testowych i obsługi sygnałów sprzętowych
- `CMakeLists.txt` - definicje wszystkich wariantów kompilacji dla `Clang` i linkera `LLD`
- `scripts/` - generator danych wejściowych, klasyfikator wyników, model kosztów i skrypt pomiarowy
- `scripts/vm/` - skrypty uruchamiające lokalną maszynę `QEMU ARM64` z pełną obsługą `MTE`, `PAC` i `BTI`
- `infra/aws/`, `infra/azure/`, `infra/gcp/` - gotowe konfiguracje `Terraform` dla fizycznych procesorów chmurowych ARMv9 (`AWS Graviton4`, `Azure Cobalt`, `Google Cloud Axion`)
- `tests/` - 61 testów jednostkowych pilnujących poprawności klasyfikatora, manifestów danych, modelu kosztów i walidacji wszystkich metryk autorskich

## Szybki start

### 1. Uruchomienie testów jednostkowych i wygenerowanie zbiorów danych
```bash
python3 -m unittest discover -s tests -v

python3 scripts/generate_datasets.py --force
python3 scripts/generate_datasets.py --verify
```

### 2. Uruchomienie pomiarów na maszynie AArch64 (w chmurze lub w QEMU)
Wymagane narzędzia na maszynie pomiarowej: `Python 3.10+`, `Clang/Clang++`, `LLD`, `CMake`, `Ninja` (lub `Make`), `GNU time` (`/usr/bin/time`) oraz `readelf`.

```bash
# Szybki test sprawdzający konfigurację (po 1 powtórzeniu):
python3 scripts/run_benchmarks.py --profile smoke --shuffle --seed 42

# Pełny przebieg pomiarowy do pracy magisterskiej (50 powtórzeń, duży zbiór danych):
python3 scripts/run_benchmarks.py --profile thesis --shuffle --seed 42 \
  --environment-note "Opis maszyny, np. AWS Graviton4 m8g.large" \
  --output-dir results/moj_pomiar
```

Aby przerysować same wykresy z zapisanych wcześniej plików CSV (bez ponownego budowania i uruchamiania binarek):
```bash
python3 scripts/run_benchmarks.py --plots-only --output-dir results/moj_pomiar
```

### Kody wyjścia skryptu `run_benchmarks.py`
- `0` - wszystkie zaplanowane testy wykonały się w komplecie bez prób nieważnych.
- `2` - błąd przygotowania (np. brak danych wejściowych, niepusty katalog docelowy, błąd kompilacji).
- `3` - wyniki i wykresy zostały poprawnie zapisane, ale część wariantów miała próby nieważne lub nieobsługiwane sprzętowo (jest to zupełnie normalny kod na maszynach w chmurze AWS, Azure i GCP, gdzie procesor nie udostępnia `MTE` i takie warianty dostają status `N/A`).

## Jak interpretowane są wyniki pojedynczej próby?

Pełny zapis każdej próby trafia do pliku `benchmark_trials_log.jsonl`, a pliki CSV służą do wygodnego podglądu i wykresów:

| Pole w JSONL | Co oznacza w praktyce |
| :--- | :--- |
| `valid` | Próba nadaje się do oceny (brak wsparcia MTE w CPU lub błąd startu daje `valid=false` i nie fałszuje średniej jako `0%`). |
| `attack_triggered` | Program doszedł do testowanej podatnej operacji. |
| `effect_occurred` | Wypisano znacznik `[EXPLOIT_SUCCESS]`, czyli nielegalny zapis/odczyt/skok zdążył się wykonać. |
| `detected` | Konkretny mechanizm ochronny zgłosił wykrycie naruszenia. |
| `prevented` | Ochrona zatrzymała program zanim pojawił się znacznik `[EXPLOIT_SUCCESS]`. |

Dzięki rozdzieleniu pól `detected` oraz `prevented` skrypt uczciwie odróżnia ochronę natychmiastową (np. `ASan` lub `MTE Sync` zatrzymujące błędne `memcpy` w trakcie zapisu) od detekcji opóźnionej (np. `Stack Canary` wykrywający nadpisanie stosu dopiero przy wyjściu z funkcji w `P2`).

## Rodzina autorskich metryk oceny i ich potwierdzenie danymi z prawdziwych firm i chmur

Projekt wylicza w pliku `scripts/validate_metrics_practice.py` (uruchamianym automatycznie na końcu `run_benchmarks.py`) komplet spójnych metryk autorskich opisujących trzy różne zastosowania inżynieryjne i weryfikuje każdą z nich na twardych danych wdrożeniowych z przemysłu:

1. **Autorski model rachunku chmurowego `C_cloud` oraz celowość domenowa `S_dom`:**
   - wagi udziału CPU (`~69%`) i RAM (`~31%`) wyprowadzone z cenników kontenerowych **AWS Fargate Graviton4**, **Google Cloud Run** i **Azure Container Apps** dla maszyn `2 vCPU : 8 GB RAM`, potwierdzone publikacjami Google/USENIX o budżecie produkcyjnym (`1-2%` we flocie serwerowej),
   - `S_dom` mierzy skuteczność każdego mechanizmu wewnątrz jego własnej klasy błędów, wyjaśniając składanie ochrony warstwowej (*Defense-in-Depth*).
2. **Metryka chmurowa `WOC_Chmura` (serwery ogólne, kontenery i dystrybucje Linuksa):**
   - uwzględnia budżet chmurowy (`10%`), narzut rozmiaru binarki ELF `r_bin` oraz barierę kompatybilności bibliotek dynamicznych `.so` przy globalnym LTO,
   - **potwierdzenie empiryczne:** żywy skan 300 plików ELF z `/usr/bin` i `/usr/lib` oraz usług (`ssh`, `openssl`, `curl`, `systemd`, `libc.so.6`) na serwerach AWS Graviton4, Azure Cobalt i Google Cloud Axion + standard **OpenSSF**, **Ubuntu 24.04** i **RHEL 9** (`#1 pac_bti` i `#2 canary` działają w `>90%` pakietów chmury, a ostatnie miejsca `asan`/`hwasan` mają `0%`).
3. **Metryka produktów krytycznych `PPS_Produkt` (przeglądarki, systemy mobilne i demony wysokiego ryzyka):**
   - modeluje sytuację, w której jedna firma sama kompiluje cały produkt z `ThinLTO` (brak bariery `.so`) i akceptuje umiarkowany budżet ochrony dla powierzchni narażonych na ataki zdalne,
   - **potwierdzenie empiryczne:** oficjalne wdrożenia produkcyjne w **Google Chrome**, **Google Android AOSP (>3 mld urządzeń)**, **Apple iOS `arm64e`**, **Mozilla Firefox** oraz **GrapheneOS**, gdzie na 1. miejsce wskakuje pełne `cfi_pac_bti` (oraz profile z `MTE` na układach ARMv9 jak Pixel 8/9), wysoko punktują `pac_bti`, `canary` i `scudo` (100% procesów Androida), a `asan`/`hwasan` mają `0%`.
4. **Metryka testowo-fuzzingowa `FTI_Testy` (farmy fuzzingu i potoki CI/CD):**
   - premiuje kwadrat wykrywalności i natychmiastowej lokalizacji błędów w linii zapisu (`D_diag^2`) przy podpierwiastkowym koszcie przepustowości klastra testowego (`sqrt(C_cloud)`),
   - **potwierdzenie empiryczne:** opublikowane dane z **Google OSS-Fuzz (>1 000 projektów C/C++, badanie Ding & Le Goues, IEEE/ACM MSR 2021 - 23 907 błędów)**, **Chromium ClusterFuzz**, **Mozilla Taskcluster**, **Linux syzbot** oraz **Android Platform HWASan / MTE Sync CI**, gdzie `#1` miejsce wśród sanitizerów zajmuje `asan` (`~96-98%` projektów fuzzingowych), a `#2` miejsce `hwasan`.

Skrypt generuje m.in. pełną tabelę 12 firm i platform (`benchmark_company_adoption_matrix.csv`), macierz walidacji krzyżowej 3x3 (`benchmark_cross_validation_matrix.csv` oraz `benchmark_cross_validation_heatmap.png`) oraz zestawienie wszystkich 3 rankingów (`benchmark_metrics_validation.png`).

Audyt bieżącej maszyny (oraz opcjonalnie lokalnego klonu repozytorium `google/oss-fuzz`) możesz uruchomić poleceniem:
```bash
python3 scripts/validate_metrics_practice.py --scan-only
# Opcjonalnie ze zliczeniem plikow project.yaml z lokalnego klonu Google OSS-Fuzz:
python3 scripts/validate_metrics_practice.py --scan-only --oss-fuzz-dir /sciezka/do/oss-fuzz
```

## Dodatkowe potwierdzanie adresów pułapek asemblerowych (opcjonalne)

Aby zrzucić kod asemblera wszystkich binarek z katalogu `build/` i wygenerować szablon `assembly_review/trap_evidence.template.json`:
```bash
python3 scripts/collect_disassembly.py --objdump llvm-objdump
```
Po uzupełnieniu sprawdzonych offsetów instrukcji można przekazać plik do runnera flagą `--trap-evidence trap_evidence.json`.
