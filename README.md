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
- `scripts/` - generator danych wejściowych, klasyfikator wyników, model kosztów, moduł metryk autorskich (`author_metrics.py`) i skrypt pomiarowy
- `docs/AUTHOR_METRICS.md` - wyprowadzenie matematyczne metryk autorskich (`WOC`, `PPS`, `FTI`), macierze empiryczne i bibliografia naukowa
- `scripts/vm/` - skrypty uruchamiające lokalną maszynę `QEMU ARM64` z pełną obsługą `MTE`, `PAC` i `BTI`
- `infra/aws/`, `infra/azure/`, `infra/gcp/` - gotowe konfiguracje `Terraform` dla fizycznych procesorów chmurowych ARMv9 (`AWS Graviton4`, `Azure Cobalt`, `Google Cloud Axion`)
- `tests/` - testy jednostkowe pilnujące poprawności klasyfikatora, manifestów danych, modelu kosztów i metryk autorskich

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

## Autorskie metryki oceny i walidacja empiryczna

Zwięzły moduł obliczeniowy `scripts/author_metrics.py` (uruchamiany automatycznie na końcu `run_benchmarks.py`) wylicza trzy wskaźniki decyzyjne dopasowane do odmiennych środowisk inżynierskich. Pełne wyprowadzenie wzorów, uzasadnienie progów z literatury (ISCA, USENIX Security, USENIX ATC, IEEE/ACM MSR, NDSS) oraz źródłowe macierze binarne znajdują się w pliku [`docs/AUTHOR_METRICS.md`](docs/AUTHOR_METRICS.md):

1. **Model rachunku chmurowego `C_cloud` oraz celowość domenowa `S_dom`:**
   - wagi udziału CPU (`68,9%`) i RAM (`31,1%`) wyprowadzone z cenników **AWS Fargate Graviton**, **Google Cloud Run** i **Azure Container Apps** (`2 vCPU : 8 GB RAM`),
   - `S_dom` mierzy skuteczność mechanizmu wewnątrz jego docelowej klasy błędów, a `E_prod` i `D_CVE` ważą klasy luk zgodnie z rozkładem CVE (MSRC / Chromium / AOSP).
2. **`WOC` — Wskaźnik Opłacalności Chmurowej (dystrybucje Linuksa, kontenery, serwery ogólne):**
   - uwzględnia budżet floty serwerowej (`tau_cloud = 5%`), logarytmiczny narzut rozmiaru ELF `1 + ln(r_bin)` oraz kompatybilność ABI bibliotek dynamicznych `.so`,
   - zestawiany ze skanem **stałej bazy 100 standardowych programów i bibliotek ELF64 Linuksa** (`50` programów + `50` bibliotek `.so`, zapisywanych z nazwy do `benchmark_scanned_elf_list.csv`).
3. **`PPS` — Wskaźnik Ochrony Produktów Krytycznych (monolityczne aplikacje i systemy ARM64):**
   - modeluje pełną kontrolę nad budowaniem `ThinLTO` (brak kary `.so`, budżet `tau_product = 25%`),
   - zestawiany z jawną macierzą incydencji `{0; 0,5; 1}` dla 5 udokumentowanych platform (`Android 15 AOSP`, `Chromium`, `Apple iOS arm64e`, `GrapheneOS`, `Firefox`).
4. **`FTI` — Wskaźnik Testowania i Fuzzingu (klastry fuzzingu i potoki CI/CD):**
   - relacja kwadratu wyroczni detekcyjnej `D_CVE^2` do pierwiastka kosztu obliczeniowego `sqrt(C_cloud)`,
   - zestawiany z macierzą 4 ekosystemów (`Google OSS-Fuzz`, `ClusterFuzz`, `Android CI`, `Firefox/syzbot`) oraz opcjonalnym skanem plików `project.yaml`.

Przeliczenie metryk lub sam skan binarek ELF bieżącego systemu:
```bash
python3 scripts/author_metrics.py --results-dir results/aws_graviton4
python3 scripts/author_metrics.py --scan-only
python3 scripts/author_metrics.py --scan-only --oss-fuzz-dir /sciezka/do/oss-fuzz
```

## Dodatkowe potwierdzanie adresów pułapek asemblerowych (opcjonalne)

Aby zrzucić kod asemblera wszystkich binarek z katalogu `build/` i wygenerować szablon `assembly_review/trap_evidence.template.json`:
```bash
python3 scripts/collect_disassembly.py --objdump llvm-objdump
```
Po uzupełnieniu sprawdzonych offsetów instrukcji można przekazać plik do runnera flagą `--trap-evidence trap_evidence.json`.
