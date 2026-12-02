# Skąd biorą się wzory i liczby w `author_metrics.py`?

Ten plik wyjaśnia po ludzku wszystkie wzory, stałe i tabele z pliku [author_metrics.py](file:///home/piotr/Desktop/Master-Thesis/scripts/author_metrics.py) oraz podaje źródła naukowe, na które możesz się powołać w pracy magisterskiej.

---

## 1. Po co nam aż trzy metryki zamiast jednej?

Nie da się ocenić wszystkich zabezpieczeń jednym wspólnym wzorem „skuteczność dzielona przez czas”, bo w praktyce firmy używają ich w **trzech zupełnie różnych miejscach**:

1. **Zwykłe serwery w chmurze i systemy Linux (`WOC`):**
   Tutaj programy korzystają ze wspólnych bibliotek `.so`, muszą działać bardzo szybko (narzut góra ok. 5% [1, 2]) i uruchamiać się na zwykłych maszynach w AWS, Azure czy GCP (które nie mają sprzętowego `MTE`).
2. **Duże, ważne programy kompilowane w całości przez jedną firmę (`PPS`):**
   Chodzi np. o przeglądarkę Chrome, system Android, iOS czy GrapheneOS. Tutaj jedna firma sama buduje cały program od zera z `ThinLTO`, więc problem bibliotek `.so` znika [3], a dla bezpieczeństwa można poświęcić trochę więcej wydajności (do ok. 25%).
3. **Testy automatyczne i fuzzing przed wdrożeniem (`FTI`):**
   Na serwerach testowych (np. Google OSS-Fuzz) program może działać 3–5 razy wolniej i nikomu to nie przeszkadza. Liczy się to, żeby wykryć jak najwięcej błędów pamięci, zanim kod trafi do użytkowników [4, 5, 6].

---

## 2. Jak liczymy koszt i skuteczność?

### 2.1. Rachunek za chmurę: $C_{\text{cloud}}$

Dla każdego programu mierzymy, ile razy wolniej działa dany wariant względem wersji bez zabezpieczeń ($r_T$) oraz ile razy więcej zużywa pamięci RAM ($r_M$).

W chmurze płaci się za **czas pracy procesora** oraz za **pamięć zajętą w tym czasie**. Dlatego mnożnik rachunku liczymy osobno dla każdej aplikacji, a potem wyciągamy średnią:

$$C_{\text{cloud}}(m) = w_{\text{CPU}} \cdot r_T + w_{\text{RAM}} \cdot (r_T \cdot r_M)$$

Nadwyżka kosztu ponad wariant bazowy (`1.0`) to po prostu:

$$\Delta C(m) = \max\!\big(0,\, C_{\text{cloud}}(m) - 1\big)$$

**Skąd wzięły się wagi $w_{\text{CPU}} = 0{,}6891$ (ok. 69%) i $w_{\text{RAM}} = 0{,}3109$ (ok. 31%)?**
Wprost z oficjalnych cenników trzech chmur dla maszyny `2 vCPU + 8 GB RAM` (dokładnie takiej, jaką uruchamiamy w Terraformie):

| Usługa chmurowa ARM64 | Cena za 1 vCPU/h | Cena za 1 GB RAM/h | Koszt maszyny 2 vCPU + 8 GB na 1h | Udział CPU w cenie | Udział RAM w cenie |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **AWS Fargate Graviton** | 0,03238 USD | 0,003556 USD | 0,09321 USD | **69,48%** | **30,52%** |
| **Google Cloud Run** | 0,08640 USD | 0,009000 USD | 0,24480 USD | **70,59%** | **29,41%** |
| **Azure Container Apps** | 0,08640 USD | 0,010800 USD | 0,25920 USD | **66,67%** | **33,33%** |
| **Średnia z 3 chmur** | — | — | — | **68,91%** | **31,09%** |

We wszystkich trzech chmurach proporcja wychodzi niemal identycznie (różnica to niecałe 4 punkty procentowe).

---

### 2.2. Wagi błędów pamięci i wskaźniki $S_{\text{dom}}$, $E_{\text{prod}}$, $D_{\text{CVE}}$

Według dużych raportów **Microsoftu (MSRC)** [7], **Google Chrome** [8] oraz **Androida** [9] około **70%** groźnych luk w C/C++ to błędy pamięci — z czego połowa (~35%) to błędy czasowe (*Use-After-Free*), a druga połowa (~35%) to wyjścia poza bufor (*Out-of-Bounds*). Pozostałe **30%** dotyczy przejęcia sterowania (powroty ze stosu ROP oraz skoki pośrednie / vtable):

| Grupa ataków | Scenariusze w naszym projekcie | Waga $w_c$ | Źródło |
| :--- | :--- | :---: | :--- |
| `Spatial` (wyjście poza bufor) | `P1`, `P2`, `P3`, `P4`, `P5`, `P6` | **0,35** (35%) | Microsoft MSRC [7], Chrome [8], Szekeres et al. [10] |
| `Temporal` (błędy po `free`) | `M1`, `M2`, `M3` | **0,35** (35%) | Chrome (~50% błędów pamięci to UAF) [8], Android [9] |
| `ControlFlow_Backward` (ROP na stosie) | `D1` | **0,15** (15%) | Szekeres et al. [10], Liljestrand et al. [11] |
| `ControlFlow_Forward` (wskaźniki funkcji / vtable) | `D2`, `D3`, `D4` *(bez `D2_bypass`, bo to test granicy CFI)* | **0,15** (15%) | Tice et al. [3], Szekeres et al. [10] |

Z pomiarów dla każdego ataku mamy dwie proste liczby z przedziału $[0, 1]$:
- $p_{\text{det}}$ — w ilu procentach prób mechanizm **wykrył** atak,
- $p_{\text{prev}}$ — w ilu procentach prób mechanizm **zatrzymał atak od razu**, zanim błędny zapis lub skok zdążył się wykonać.

Na tej podstawie liczymy trzy proste miary skuteczności:
1. **$S_{\text{dom}}$ (skuteczność we własnej klasie):** zwykła średnia $p_{\text{det}}$ policzona tylko dla tych ataków, do których dany mechanizm został stworzony (np. dla `PAC` tylko `D1`, dla `BTI` tylko `D4`). Pokazuje, czy mechanizm dobrze robi swoje własne zadanie.
2. **$D_{\text{CVE}}$ (wykrywalność w testach):** średnia ważona $p_{\text{det}}$ po czterech grupach błędów z tabeli wyżej. W fuzzingu liczy się sam fakt, że błąd został złapany i zgłoszony.
3. **$E_{\text{prod}}$ (ochrona na produkcji):** średnia ważona z $\frac{p_{\text{prev}} + p_{\text{det}}}{2}$. Jeśli mechanizm blokuje błąd przed zapisem (np. `PAC`, `CFI`, `MTE Sync`), dostaje pełny punkt `1.0`. Jeśli wykrywa go dopiero chwilę później przy wyjściu z funkcji (jak `Stack Canary` w `P2`), dostaje `0.5`.

---

## 3. Wzory trzech autorskich metryk (`WOC`, `PPS`, `FTI`)

### 1) `WOC` — opłacalność w chmurze i zwykłym Linuksie
$$\text{WOC}(m) = 100 \cdot \frac{E_{\text{prod}}(m) \cdot \kappa_{\text{DSO}}(m) \cdot \kappa_{\text{HW,cloud}}(m)}{\left(1 + \left(\frac{\Delta C(m)}{\tau_{\text{cloud}}}\right)^2\right) \cdot \Big(1 + \ln \max\big(1,\, r_{\text{bin}}(m)\big)\Big)}$$

Co robi ten wzór? Bierze ochronę na produkcji ($E_{\text{prod}}$) i dzieli ją przez karę za przekroczenie budżetu kosztowego chmury ($\tau_{\text{cloud}} = 5\%$) oraz karę za spuchnięcie pliku binarnego ($r_{\text{bin}}$). Uwzględnia też, czy mechanizm psuje współpracę ze zwykłymi bibliotekami `.so` ($\kappa_{\text{DSO}}$) i czy chmury dają do niego sprzęt ($\kappa_{\text{HW,cloud}}$).

### 2) `PPS` — ochrona dużych, krytycznych produktów (np. Chrome, Android, iOS)
$$\text{PPS}(m) = 100 \cdot \frac{E_{\text{prod}}(m) \cdot \kappa_{\text{HW,prod}}(m)}{1 + \left(\frac{\Delta C(m)}{\tau_{\text{prod}}}\right)^2}$$

Tutaj nie ma kary za biblioteki `.so` (bo jedna firma sama kompiluje cały program z `ThinLTO`), a dopuszczalny narzut wynosi $\tau_{\text{prod}} = 25\%$. Dodatkowo skrypt liczy kolumnę `PPS_Produkt_Pelne_MTE` ($\kappa_{\text{HW,prod}} = 1{,}0$), która pokazuje wynik dla najnowszych telefonów i procesorów mających już sprzętowe `MTE`.

### 3) `FTI` — przydatność w fuzzingu i testach CI/CD
$$\text{FTI}(m) = 100 \cdot \frac{D_{\text{CVE}}(m)^2 \cdot \kappa_{\text{HW,CI}}(m)}{\sqrt{\max\big(1,\, C_{\text{cloud}}(m)\big)}}$$

W testach najważniejsze jest to, żeby wyłapać jak najszerszą pulę błędów — dlatego wykrywalność $D_{\text{CVE}}$ jest podniesiona do kwadratu, a koszt czasu i RAM-u jest pod pierwiastkiem (bo wolniejszy test znajduje błędy trochę wolniej, ale nadal je znajduje [4]).

### Skąd wzięła się każda stała we wzorach?

| Stała w kodzie | Wartość | Proste wyjaśnienie i źródło |
| :--- | :---: | :--- |
| `tau_cloud` | `0.05` (5%) | W dużych serwerowniach narzut powyżej kilku procent CPU/RAM na stałe zabezpieczenie jest nieakceptowalny (badania Google: Kanev et al. [1], dokumentacja GWP-ASan [2]). |
| `tau_product` | `0.25` (25%) | W krytycznych programach (przeglądarki, demony multimediów/Bluetooth w Androidzie) akceptuje się umiarkowany koszt dla silnej ochrony [3, 9], ale nie narzut rzędu 200–500% z ASan. |
| `dso_lto_factor` | `0.25` dla LTO CFI (`1.0` dla reszty) | `Clang CFI` wymaga flag `-flto=thin -fvisibility=hidden`, czego nie da się łatwo włączyć dla wszystkich współdzielonych bibliotek `.so` w dystrybucji Linuksa [3, 12]. |
| `cloud_mte_avail` | `0.25` dla MTE (`1.0` dla reszty) | Dokładnie **1 z 4** naszych środowisk testowych obsługuje `MTE` (tylko `QEMU`; **0 z 3** chmur publicznych AWS, Azure i GCP ma włączone `MTE`). |
| `product_mte_avail` | `0.40` dla MTE (`1.0` dla reszty) | `MTE` mają dziś nowsze układy ARMv9 (np. Pixel 8/9, Apple A19), podczas gdy starsze telefony ARMv8 go nie mają. |
| `ci_hwasan_avail` / `ci_mte_avail` | `0.80` (`hwasan`), `0.35` (`mte`), `1.0` (reszta) | `ASan` działa wszędzie (`x86_64` i `ARM64`), `HWASan` wymaga procesora `ARM64` z `TBI` [13], a `MTE` wymaga nowego sprzętu ARMv9 lub wolnego emulatora. |

**Czy zmiana tych progów psuje wyniki?**
Nie — skrypt automatycznie sprawdza 7 różnych kombinacji tych stałych (np. budżet chmury `3%` i `10%`, budżet produktu `15%` i `35%`) i zapisuje je w `benchmark_metrics_sensitivity.csv`. Na AWS i GCP zwycięzcy wszystkich trzech rankingów (`pac_bti`, `cfi_pac_bti`, `asan`) w ogóle się nie zmieniają.

---

## 4. Skąd pochodzą procenty użycia w praktyce (do porównania z naszymi wzorami)?

W kodzie **nie ma żadnych ręcznie wymyślonych procentów**. Każda liczba pochodzi albo z automatycznego skanu plików binarnych, albo ze zwykłej średniej z prostej tabeli `0 / 0.5 / 1`.

### 4.1. Chmura Linux — stała baza 100 tych samych programów i bibliotek ELF

Żeby porównywać różne maszyny 1:1 (bez przypadkowych przesunięć listy alfabetycznej przez agenty AWS/Azure/GCP), skaner w [metrics_io.py](file:///home/piotr/Desktop/Master-Thesis/scripts/metrics_io.py) bada **zawsze dokładnie tę samą stałą bazę 100 standardowych plików ELF Linuksa**:
- **50 podstawowych programów i usług** (`CANONICAL_ELF_EXECUTABLES`: m.in. `bash`, `ls`, `cp`, `grep`, `awk`, `tar`, `ps`, `mount`, `systemd`, `ssh`, `sshd`, `openssl`, `curl`, `git`, `python3`),
- **50 głównych bibliotek systemowych `.so`** (`CANONICAL_ELF_LIBRARIES`: m.in. `libc.so.6`, `libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libcurl.so.4`, `libz.so.1`, `libsystemd.so.0`, `libpam.so.0`, `libsqlite3.so.0`, `libxml2.so.2`).

Pełny wykaz wszystkich 100 plików wraz z wynikiem `TAK`/`NIE` dla każdego z nich zapisuje się automatycznie do pliku **`benchmark_scanned_elf_list.csv`** (oraz do `benchmark_system_packages_scan.json`).

*(W istniejących katalogach wyników z wcześniejszych przebiegów na AWS Graviton4, Azure Cobalt 200 i GCP Axion zapisany jest przekrojowy skan po 300 plików ELF z tych serwerów — łącznie 900 plików: `93,6%` Stack Canary, `85,3%` Fortify Source, `69,8%` PAC+BTI oraz `0,0%` dla CFI, Scudo, MTE, HWASan i ASan — a także identyczna na wszystkich trzech chmurach dziesiątka głównych usług w `benchmark_cloud_flagship_binaries.csv`).*

### 4.2. Duże produkty ARM64 — tabela 5 systemów i przeglądarek (`0 / 0.5 / 1`)

Zamiast zgadywać procenty, wpisaliśmy prostą punktację na podstawie oficjalnej dokumentacji 5 dużych projektów:
- `1.0` = włączone domyślnie w oficjalnym wydaniu,
- `0.5` = włączone dla najważniejszych usług lub na nowszych procesorach ARMv9,
- `0.0` = wyłączone u zwykłych użytkowników.

| Produkt / System | Źródło dokumentacji | `pac_bti` | `canary` | `cfi` | `cfi_pac_bti` | `scudo` (lub odpowiednik) | `mte_async` | `mte_sync` | `hwasan` | `asan` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Android 15 AOSP** | Dokumentacja Android AOSP [9] | 1,0 | 1,0 | 1,0 | 1,0 | 1,0 *(Scudo domyślne od Androida 11)* | 0,5 | 0,5 | 0,0 | 0,0 |
| **Google Chrome** | Dokumentacja Chromium [3, 8] | 1,0 | 1,0 | 1,0 | 1,0 | 1,0 *(PartitionAlloc / MiraclePtr)* | 0,5 | 0,0 | 0,0 | 0,0 |
| **Apple iOS (`arm64e`)** | Apple Platform Security [15] | 1,0 | 1,0 | 1,0 | 1,0 | 1,0 *(`xzone malloc`)* | 0,0 | 0,5 | 0,0 | 0,0 |
| **GrapheneOS (Pixel 8/9)** | Specyfikacja GrapheneOS [16] | 1,0 | 1,0 | 1,0 | 1,0 | 1,0 *(`hardened_malloc` / Scudo)* | 0,5 | 1,0 | 0,0 | 0,0 |
| **Mozilla Firefox** | Dokumentacja Mozilli [17] | 1,0 | 1,0 | 0,5 | 0,5 | 0,5 *(`mozjemalloc` + PHC)* | 0,0 | 0,0 | 0,0 | 0,0 |
| **Średnia z 5 platform (%)** | suma / 5 × 100% | **100%** | **100%** | **90%** | **90%** | **90%** | **30%** | **40%** | **0%** | **0%** |

### 4.3. Fuzzing i testy CI/CD — tabela 4 platform testowych (`0 / 0.5 / 1`)

Tak samo policzyliśmy udział narzędzi w 4 dużych środowiskach testowych:

| Platforma fuzzingu / CI | Źródło naukowe / techniczne | `asan` | `hwasan` | `mte_sync` | `cfi_pac_bti` | `cfi` | `scudo` | `mte_async` | `pac_bti` | `canary` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Google OSS-Fuzz (>1000 proj.)** | Ding & Le Goues (MSR 2021) [5], Metzman et al. [6] | 1,0 | 0,0 | 0,0 | 0,5 | 0,0 | 0,0 | 0,0 | 0,0 | 0,0 |
| **Chromium ClusterFuzz** | Serebryany et al. (USENIX ATC 2012) [18] | 1,0 | 0,5 | 0,5 | 0,5 | 0,5 | 0,5 | 0,0 | 0,0 | 0,0 |
| **Android Platform CI** | Stepanov & Serebryany [13], AOSP Docs [9] | 1,0 | 1,0 | 1,0 | 0,5 | 0,5 | 0,5 | 0,5 | 0,5 | 0,5 |
| **Firefox CI & Linux `syzbot`** | Dokumentacja Mozilli [17], `syzbot` KASAN | 1,0 | 0,5 | 0,5 | 0,0 | 0,0 | 0,0 | 0,0 | 0,0 | 0,0 |
| **Średnia z 4 platform (%)** | suma / 4 × 100% | **100%** | **50%** | **50%** | **37,5%** | **25%** | **25%** | **12,5%** | **12,5%** | **12,5%** |

Jeśli dodatkowo sklonujesz na dysk repozytorium `https://github.com/google/oss-fuzz` i podasz flagę `--oss-fuzz-dir`, skrypt sam policzy pliki `project.yaml` wszystkich projektów C/C++.

---

## 5. Sześć ważnych rzeczy, o których warto wspomnieć w opisie wyników w pracy

1. **Dlaczego nie oceniamy osobno samego `pac` i samego `bti` w tabelach wdrożeń?**
   Bo standardowa flaga kompilatora `-mbranch-protection=standard` zawsze włącza oba naraz (`pac_bti`). Osobne binarki `pac` i `bti` mamy po to, żeby zmierzyć koszt każdego z nich z osobna.
2. **Skąd wzięło się `98%` (`49 na 50`) dla `pac_bti` w teście `D1_stack_smash` na AWS i GCP?**
   To świetny dowód działania prawdziwego sprzętu! Na Linuksie ARM64 (przy włączonym `TBI` i 48-bitowych adresach) podpis `PAC` ma tylko **7 bitów** długości. Szansa, że niepodpisany adres przypadkiem trafi w poprawny 7-bitowy kod, wynosi $1/128 \approx 0{,}78\%$ w jednej próbie — czyli przy 50 próbach jest aż **32,4% szansy**, że chociaż raz się uda [11, 19].
3. **Dlaczego `P6_stack_dop` ma `0%` nawet przy włączonym `-D_FORTIFY_SOURCE=3`?**
   W `P6` funkcja `memcpy` kopiuje 20 bajtów do 16-bajtowej tablicy leżącej wewnątrz 20-bajtowej struktury (`16 B` bufora + `4 B` pola `is_admin`). W bibliotece `glibc` kontrola `memcpy` sprawdza rozmiar **całej struktury** (`20 B`), a nie pojedynczego pola w środku, dlatego przepuszcza ten zapis.
4. **Dlaczego samo `Scudo` (bez `MTE`) ma `0%` w `P1` i `M1`, a `100%` w `M2`?**
   Bo bez sprzętowego `MTE` alokator `Scudo` sprawdza sumę kontrolną nagłówka leżącego *przed* buforem oraz pilnuje podwójnego zwalniania (`M2_double_free`). W `P1` wychodzimy *za* koniec bufora, a w `M1` piszemy do środka zwolnionego bloku w kwarantannie bez ruszania jego nagłówka. Warto też zaznaczyć w pracy, że dla czystego `scudo` włączyliśmy kwarantannę (`256 KB`), a dla wariantów `mte` ustawiliśmy ją na `0`, żeby mierzyć samo działanie znaczników sprzętowych `MTE`.
5. **Dlaczego na chmurze Microsoft Azure warianty z `BTI` mają `N/A`?**
   Wirtualizator Hyper-V na Azure Cobalt 200 udostępnia maszynie wirtualnej `PAC`, ale ukrywa funkcję `BTI`. Dlatego `mprotect(..., PROT_BTI)` zwraca błąd i skrypt uczciwie oznacza to jako `BRAK_BTI_HOSTA` (podczas gdy na AWS i GCP `BTI` działa normalnie).
6. **Czas z `cntvct_el0` oraz czasy z emulatora `QEMU`:**
   Licznik `cntvct_el0` mierzy czas rzeczywisty, więc pojedynczy pomiar w chmurze może czasem lekko podskoczyć — dlatego robimy rozgrzewkę, losową kolejność (`--shuffle`) i bierzemy medianę z 50 powtórzeń. Z kolei w `QEMU` na zwykłym pececie `x86_64` instrukcje `MTE` są udawane programowo (przez co działają ~40–50 razy wolniej niż normalnie). Dlatego **z `QEMU` bierzemy do pracy wyłącznie skuteczność wykrywania ataków (`%`), a czasy i koszty w dolarach bierzemy z prawdziwych procesorów w chmurach** (skrypt sam dodaje przy `QEMU` ostrzeżenie `UWAGA_EMULACJA`).

---

## 6. Gotowa lista literatury do pracy magisterskiej

1. S. Kanev et al., *"Profiling a warehouse-scale computer"*, **ACM/IEEE ISCA**, 2015, s. 158–169.
2. LLVM Project / Google, *"GWP-ASan: Sampling-Based Detection of Memory-Safety Bugs in Production"*, https://llvm.org/docs/GwpAsan.html.
3. C. Tice et al., *"Enforcing Forward-Edge Control-Flow Integrity in GCC & LLVM"*, **USENIX Security Symposium**, 2014, s. 941–955.
4. M. Böhme, V.-T. Pham, A. Roychoudhury, *"Coverage-based Greybox Fuzzing as Markov Chain"*, **ACM CCS**, 2016 (**IEEE TSE**, 2019).
5. Z. Y. Ding, C. Le Goues, *"An Empirical Study of OSS-Fuzz Bugs"*, **IEEE/ACM MSR**, 2021, s. 131–142 (23 907 błędów w 316 projektach C/C++).
6. J. Metzman et al., *"FuzzBench: An Open Fuzzer Benchmarking Platform and Service"*, **ACM ESEC/FSE**, 2021, s. 1393–1403.
7. M. Miller, *"Trends, Challenges, and Strategic Shifts in the Software Vulnerability Mitigation Landscape"*, **Microsoft Security Response Center (MSRC) / BlueHat IL**, 2019.
8. The Chromium Projects, *"Memory Safety"* & *"Control Flow Integrity"*, https://www.chromium.org/Home/chromium-security/memory-safety/.
9. J. Vander Stoep, A. Rebert, *"Eliminating Memory Safety Vulnerabilities at the Source"*, **Google Online Security Blog / Android AOSP**, 2024; oraz dokumentacja AOSP: https://source.android.com/docs/security/test.
10. L. Szekeres, M. Payer, T. Wei, D. Song, *"SoK: Eternal War in Memory"*, **IEEE S&P**, 2013, s. 48–62.
11. H. Liljestrand et al., *"PAC it up: Towards Pointer Integrity using ARM Pointer Authentication"*, **USENIX Security Symposium**, 2019, s. 177–194.
12. OpenSSF Best Practices Working Group, *"Compiler Options Hardening Guide for C and C++"*, Linux Foundation, 2024.
13. K. Serebryany, E. Stepanov et al., *"MemoryTagging and how it improves C/C++ memory safety"*, **arXiv:1802.09517**, 2018.
14. R. Yu, G. Portokalidis, J. Xu et al., *"Building Embedded Systems Like It's 1996"*, **NDSS Symposium**, 2022.
15. Apple Inc., *"Apple Platform Security: Pointer Authentication (arm64e) & Memory Integrity Enforcement"*, 2024–2025.
16. GrapheneOS Project, *"Features and Exploit Mitigations Specification"*, https://grapheneos.org/features.
17. Mozilla Security, *"Firefox Hardening & Fuzzing Documentation"*, https://firefox-source-docs.mozilla.org/tools/fuzzing/.
18. K. Serebryany, D. Bruening, A. Potapenko, D. Vyukov, *"AddressSanitizer: A Fast Address Sanity Checker"*, **USENIX ATC**, 2012, s. 309–318.
19. J. Ravichandran et al., *"PACMAN: Attacking ARM Pointer Authentication with Speculative Execution"*, **ACM/IEEE ISCA**, 2022, s. 685–698.
