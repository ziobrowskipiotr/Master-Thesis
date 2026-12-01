#ifndef UTILS_H
#define UTILS_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__) && defined(__linux__)
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>

/*
 * Starsze wersje nagłówków systemowych nie zawsze mają stałe dla MTE i BTI,
 * więc dopisujemy brakujące definicje ręcznie.
 */
#ifndef PR_SET_TAGGED_ADDR_CTRL
#define PR_SET_TAGGED_ADDR_CTRL 55
#define PR_GET_TAGGED_ADDR_CTRL 56
#define PR_TAGGED_ADDR_ENABLE (1UL << 0)
#define PR_MTE_TCF_SHIFT 1
#define PR_MTE_TCF_NONE (0UL << PR_MTE_TCF_SHIFT)
#define PR_MTE_TCF_SYNC (1UL << PR_MTE_TCF_SHIFT)
#define PR_MTE_TCF_ASYNC (2UL << PR_MTE_TCF_SHIFT)
#define PR_MTE_TAG_SHIFT 3
#endif

#ifndef PR_MTE_TCF_MASK
#define PR_MTE_TCF_MASK (3UL << PR_MTE_TCF_SHIFT)
#endif
#ifndef PR_MTE_TAG_MASK
#define PR_MTE_TAG_MASK (0xffffUL << PR_MTE_TAG_SHIFT)
#endif

#ifndef PROT_MTE
#define PROT_MTE 0x20
#endif

#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif

#ifndef HWCAP2_MTE
#define HWCAP2_MTE (1UL << 18)
#endif
#endif

/*
 * Gdy procesor nie ma MTE (np. maszyny w chmurze AWS, Azure i GCP),
 * funkcje startowe i wypisujące komunikaty nie mogą używać instrukcji tagowania stosu,
 * bo program dostałby SIGILL zanim zdążyłby wypisać czytelny błąd.
 */
#if defined(__clang__) && defined(__aarch64__)
#define THESIS_NO_MEMTAG __attribute__((no_sanitize("memtag")))
#else
#define THESIS_NO_MEMTAG
#endif

/*
 * Proste funkcje wypisujące tekst i liczby bezpośrednio przez write() na stderr.
 * Używamy ich w obsłudze sygnałów, gdzie zwykłe printf() nie jest bezpieczne
 * (mogłoby się zakleszczyć, gdyby błąd pamięci uszkodził stertę).
 */
THESIS_NO_MEMTAG static inline void thesis_safe_write(const char *msg) {
    if (msg) {
        size_t len = 0;
        while (msg[len] != '\0') {
            len++;
        }
        ssize_t ret = write(STDERR_FILENO, msg, len);
        (void)ret;
    }
}

THESIS_NO_MEMTAG static inline void thesis_safe_write_int(const char *prefix, int val) {
    thesis_safe_write(prefix);
    char buf[16];
    int i = 14;
    buf[15] = '\n';
    unsigned int uval = 0;
    int is_neg = 0;
    if (val < 0) {
        is_neg = 1;
        uval = (unsigned int)(-(val + 1)) + 1U;
    } else if (val == 0) {
        buf[i--] = '0';
    } else {
        uval = (unsigned int)val;
    }
    while (uval > 0 && i >= 0) {
        buf[i--] = (char)('0' + (uval % 10U));
        uval /= 10U;
    }
    if (is_neg && i >= 0) {
        buf[i--] = '-';
    }
    ssize_t ret = write(STDERR_FILENO, &buf[i + 1], (size_t)(15 - i));
    (void)ret;
}

THESIS_NO_MEMTAG static inline void thesis_safe_write_hex(const char *prefix,
                                                          unsigned long long val) {
    thesis_safe_write(prefix);
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    int i = 17;
    for (int j = 0; j < 16; ++j) {
        int nibble = (int)(val & 0xFULL);
        buf[i--] = (char)((nibble < 10) ? ('0' + nibble) : ('a' + (nibble - 10)));
        val >>= 4;
    }
    buf[18] = '\n';
    ssize_t ret = write(STDERR_FILENO, buf, 19);
    (void)ret;
}

/*
 * Kod wyjścia 78 (EX_CONFIG) mówi skryptom pomiarowym wprost:
 * "to środowisko nie obsługuje wymaganego mechanizmu (np. brak MTE w procesorze)".
 * Dzięki temu taka próba dostaje status N/A zamiast fałszywego 0% skuteczności.
 */
THESIS_NO_MEMTAG __attribute__((noreturn)) static inline void
thesis_security_init_error(const char *message) {
    thesis_safe_write("[SECURITY_INIT_ERROR] ");
    thesis_safe_write(message);
    thesis_safe_write("\n");
    _exit(78);
}

/* Znacznik wypisywany dopiero wtedy, gdy nielegalna operacja przeszła bez zatrzymania. */
static inline void thesis_log_exploit_success(const char *exploit_name) {
    thesis_safe_write("[EXPLOIT_SUCCESS] ");
    thesis_safe_write(exploit_name);
    thesis_safe_write("\n");
}

/* Znacznik wypisywany tuż przed próbą ataku, żeby odróżnić atak od błędu na starcie programu. */
static inline void thesis_log_attack_trigger(const char *scenario) {
    thesis_safe_write("[ATTACK_TRIGGER] ");
    thesis_safe_write(scenario);
    thesis_safe_write("\n");
}

/* ============================================================================
 * KONFIGURACJA SPRZĘTOWEGO MTE ORAZ ALOKATORA SCUDO PRZED WEJŚCIEM DO MAIN()
 * ============================================================================
 */
#if (defined(FORCE_MTE_SYNC) || defined(FORCE_MTE_ASYNC)) && defined(__aarch64__) && defined(__linux__)
THESIS_NO_MEMTAG __attribute__((constructor(101), used)) static void init_mte_mode(void) {
    /* Najpierw sprawdzamy w wektorze pomocniczym jądra, czy CPU w ogóle ma rozszerzenie MTE. */
    unsigned long hwcap2 = getauxval(AT_HWCAP2);
    if ((hwcap2 & HWCAP2_MTE) == 0) {
        thesis_security_init_error("CPU does not advertise HWCAP2_MTE (hardware MTE unavailable)");
    }

#if defined(FORCE_MTE_SYNC)
    /* Maska 0xfffe pozwala losować tagi 1..15, zostawiając tag 0 dla pamięci nieotagowanej. */
    const unsigned long ctrl =
        PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC | (0xfffeUL << PR_MTE_TAG_SHIFT);
    const char *mode_str = "MTE Synchronous Mode";
#elif defined(FORCE_MTE_ASYNC)
    const unsigned long ctrl =
        PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_ASYNC | (0xfffeUL << PR_MTE_TAG_SHIFT);
    const char *mode_str = "MTE Asynchronous Mode";
#endif

    if (prctl(PR_SET_TAGGED_ADDR_CTRL, ctrl, 0L, 0L, 0L) != 0) {
        thesis_security_init_error(
            "prctl(PR_SET_TAGGED_ADDR_CTRL): cannot enable requested MTE mode");
    }

    const int active_ctrl = prctl(PR_GET_TAGGED_ADDR_CTRL, 0L, 0L, 0L, 0L);
    if (active_ctrl < 0) {
        thesis_security_init_error(
            "prctl(PR_GET_TAGGED_ADDR_CTRL): cannot verify MTE mode");
    }
    const unsigned long verify_mask =
        PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_MASK | PR_MTE_TAG_MASK;
    if (((unsigned long)active_ctrl & verify_mask) != (ctrl & verify_mask)) {
        thesis_security_init_error(
            "MTE readback differs from requested tagged ABI, fault mode or tag mask");
    }

    /*
     * Żeby tagowanie zmiennych lokalnych (-fsanitize=memtag-stack) działało na Linuksie,
     * strony stosu muszą mieć nadaną flagę PROT_MTE. Dotykamy 16 stron w dół od aktualnego SP
     * i włączamy dla nich PROT_MTE. Do naszych jednowątkowych testów ten zapas w zupełności wystarcza.
     */
    void *sp = NULL;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0 || sp == NULL ||
        (((unsigned long)page_size & ((unsigned long)page_size - 1UL)) != 0)) {
        thesis_security_init_error(
            "invalid page size or stack pointer while preparing MTE stack pages");
    }
    const uintptr_t page_start = (uintptr_t)sp & ~((uintptr_t)page_size - 1);
    if (page_start < 16 * (uintptr_t)page_size) {
        thesis_security_init_error("MTE stack preparation address underflow");
    }
    volatile char *touch = (volatile char *)page_start;
    for (long i = 1; i <= 16; ++i) {
        touch[-i * page_size] = 0;
    }
    if (mprotect((void *)(page_start - 16 * (uintptr_t)page_size),
                 17 * (size_t)page_size,
                 PROT_READ | PROT_WRITE | PROT_MTE) != 0) {
        thesis_security_init_error(
            "mprotect(PROT_MTE): cannot prepare the tested stack range");
    }

    thesis_safe_write("[SECURITY_INIT] ");
    thesis_safe_write(mode_str);
    thesis_safe_write("; tested stack range prepared with PROT_MTE\n");
}
#elif defined(USE_SCUDO) && !defined(FORCE_MTE_SYNC) && !defined(FORCE_MTE_ASYNC) && \
    defined(__aarch64__) && defined(__linux__)
#ifdef __cplusplus
extern "C" {
#endif
__attribute__((weak)) void malloc_disable_memory_tagging(void);
#ifdef __cplusplus
}
#endif

THESIS_NO_MEMTAG __attribute__((constructor(101), used)) static void init_scudo_standalone(void) {
    /*
     * Samodzielny wariant Scudo bada czysto programowe zabezpieczenia alokatora
     * (sumy kontrolne nagłówków, kwarantannę, stany chunków) bez sprzętowych pułapek MTE.
     * Na maszynach z FEAT_MTE (np. QEMU) jawnie wyłączamy tagowanie w samym alokatorze Scudo
     * (malloc_disable_memory_tagging), żeby wskaźniki i nagłówki chunków były spójne.
     */
    unsigned long ctrl = PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_NONE;
    if ((getauxval(AT_HWCAP2) & HWCAP2_MTE) != 0) {
        ctrl |= (0xfffeUL << PR_MTE_TAG_SHIFT);
    }
    if (prctl(PR_SET_TAGGED_ADDR_CTRL, ctrl, 0L, 0L, 0L) != 0) {
        thesis_security_init_error("Scudo: prctl(PR_SET_TAGGED_ADDR_CTRL) failed");
    }
    const int active_ctrl = prctl(PR_GET_TAGGED_ADDR_CTRL, 0L, 0L, 0L, 0L);
    if (active_ctrl < 0 || ((unsigned long)active_ctrl & PR_TAGGED_ADDR_ENABLE) == 0) {
        thesis_security_init_error("Scudo: tagged ABI was not confirmed");
    }
    if (malloc_disable_memory_tagging) {
        malloc_disable_memory_tagging();
    }
    thesis_safe_write(
        "[SECURITY_INIT] Scudo configuration: tagged ABI enabled, MTE tag-check faults disabled\n");
}
#endif

/* ============================================================================
 * OBSŁUGA SYGNAŁÓW DLA MECHANIZMÓW SPRZĘTOWYCH I KOMPILATOROWYCH
 * (Dla ASan i HWASan nie nadpisujemy sygnałów, bo mają własne czytelne raporty)
 * ============================================================================
 */
#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_HWADDRESS__)
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(hwaddress_sanitizer)
#define HAS_SANITIZER 1
#endif
#endif
#else
#define HAS_SANITIZER 1
#endif

#if defined(__has_feature)
#if __has_feature(cfi)
#define THESIS_HAS_CFI 1
#endif
#endif

#ifndef HAS_SANITIZER
#include <signal.h>
#include <ucontext.h>

#ifdef __linux__
#ifdef __cplusplus
extern "C" {
#endif
extern char __executable_start;
extern char _end;
#ifdef __cplusplus
}
#endif
#endif

#ifndef SEGV_MTEAERR
#define SEGV_MTEAERR 8
#endif
#ifndef SEGV_MTESERR
#define SEGV_MTESERR 9
#endif
#ifndef ILL_ILLOPC
#define ILL_ILLOPC 1
#endif
#ifndef ILL_ILLOPN
#define ILL_ILLOPN 2
#endif

THESIS_NO_MEMTAG static void thesis_fault_handler(int sig, siginfo_t *si, void *vcontext) {
    ucontext_t *context = (ucontext_t *)vcontext;
    unsigned long long pc = 0;
#ifdef __aarch64__
    if (context) {
        pc = context->uc_mcontext.pc;
    }
#elif defined(__x86_64__) && defined(REG_RIP)
    if (context) {
        pc = (unsigned long long)context->uc_mcontext.gregs[REG_RIP];
    }
#endif

    unsigned long long fault_addr = si ? (unsigned long long)(uintptr_t)si->si_addr : 0ULL;

    thesis_safe_write("[!] Przechwycono sygnal naruszenia bezpieczenstwa.\n");

    if (sig == SIGSEGV) {
        thesis_safe_write("[!] Sygnal: SIGSEGV (11)\n");
        if (si && si->si_code == SEGV_MTESERR) {
            thesis_safe_write(
                "[SECURITY_TRAP] Kod bledu (si_code): SEGV_MTESERR (9) [MTE Synchronous Tag Check Fault]\n");
        } else if (si && si->si_code == SEGV_MTEAERR) {
            thesis_safe_write(
                "[SECURITY_TRAP] Kod bledu (si_code): SEGV_MTEAERR (8) [MTE Asynchronous Tag Check Fault]\n");
        } else if (si && (si->si_code == 1 || si->si_code == 2)) {
            /*
             * Na starszych rdzeniach ARMv8.3 bez rozszerzenia FPAC niepoprawny podpis PAC
             * ustawia wysoki bit błędu w adresie powrotu i powoduje skok pod niekanoniczny adres
             * (pc == fault_addr, daleko od zera). Zwykłe odwołanie do NULL ma adres bliski 0x0,
             * więc nie oznaczamy go fałszywie jako zadziałania PAC.
             */
#if defined(__ARM_FEATURE_PAC_DEFAULT)
            if (fault_addr >= 0x10000ULL && pc == fault_addr) {
                thesis_safe_write(
                    "[SECURITY_TRAP] mechanism=PAC Kod bledu (si_code): SEGV_MAPERR [Invalid PAC target pointer]\n");
            } else
#endif
            if (si->si_code == 1) {
                thesis_safe_write("[SECURITY_TRAP] Kod bledu (si_code): SEGV_MAPERR (1) [Address not mapped]\n");
            } else {
                thesis_safe_write("[SECURITY_TRAP] Kod bledu (si_code): SEGV_ACCERR (2) [Invalid permissions]\n");
            }
        } else if (si) {
            thesis_safe_write_int("[SECURITY_TRAP] Kod bledu (si_code): ", si->si_code);
        }
    } else if (sig == SIGILL) {
        /*
         * Jądro Linuksa na ARM64 rozróżnia w polu si_code przyczynę sygnału SIGILL:
         * - ILL_ILLOPC (1): skok pośredni ominął instrukcję lądowiska BTI (do_bti),
         * - ILL_ILLOPN (2): weryfikacja podpisu wskaźnika PAC nie powiodła się (FPAC).
         * Sprawdzanie si_code w czasie działania pozwala bezbłędnie rozpoznać mechanizm
         * nawet wtedy, gdy w jednej binarce włączono jednocześnie CFI, PAC i BTI.
         */
        int handled_ill = 0;
#if defined(__ARM_FEATURE_BTI_DEFAULT)
        if (!handled_ill && si && si->si_code == ILL_ILLOPC) {
            thesis_safe_write("[SECURITY_TRAP] mechanism=BTI Sygnal: SIGILL (4) [BTI Branch Fault]\n");
            handled_ill = 1;
        }
#endif
#if defined(__ARM_FEATURE_PAC_DEFAULT)
        if (!handled_ill && si && si->si_code == ILL_ILLOPN) {
            thesis_safe_write("[SECURITY_TRAP] mechanism=PAC Sygnal: SIGILL (4) [PAC FPAC Trap]\n");
            handled_ill = 1;
        }
#endif
#if defined(THESIS_HAS_CFI)
        if (!handled_ill) {
            thesis_safe_write("[SECURITY_TRAP] mechanism=CFI Sygnal: SIGILL (4) [CFI Compiler Trap]\n");
            handled_ill = 1;
        }
#endif
        if (!handled_ill) {
            thesis_safe_write("[SECURITY_TRAP] Sygnal: SIGILL (4) [Illegal opcode]\n");
        }
        if (si) {
            thesis_safe_write_int("[!] Kod bledu (si_code): ", si->si_code);
        }
    } else if (sig == SIGTRAP) {
        /*
         * Na ARM64 Clang generuje dla pułapek UBSan/CFI instrukcję brk #(0x5500 | code):
         * - 0x5502 oznacza CFICheckFail (CFI),
         * - pozostałe kody 0x55xx oznaczają pułapki UBSan (np. -fsanitize=bounds).
         * Dekodujemy kod natychmiastowy brk bezpośrednio z pamięci instrukcji, gdy PC leży w obrazie ELF.
         */
        int handled_trap = 0;
#if defined(THESIS_HAS_CFI) || defined(THESIS_HAS_BOUNDS)
        int is_brk = 0;
        unsigned int brk_imm = 0;
#if defined(__aarch64__) && defined(__linux__)
        unsigned long long trap_img_start = (unsigned long long)(uintptr_t)&__executable_start;
        unsigned long long trap_img_end = (unsigned long long)(uintptr_t)&_end;
        if (pc >= trap_img_start && pc + 4ULL <= trap_img_end && (pc & 3ULL) == 0ULL) {
            uint32_t insn = *(const uint32_t *)(uintptr_t)pc;
            if ((insn & 0xFFE0001FU) == 0xD4200000U) {
                is_brk = 1;
                brk_imm = (unsigned int)((insn >> 5) & 0xFFFFU);
            }
        }
#endif
#if defined(THESIS_HAS_BOUNDS)
        if (!handled_trap && is_brk && (brk_imm & 0xFF00U) == 0x5500U && brk_imm != 0x5502U) {
            thesis_safe_write("[SECURITY_TRAP] mechanism=Bounds Sygnal: SIGTRAP (5) [UBSan Bounds Trap]\n");
            handled_trap = 1;
        }
#endif
#if defined(THESIS_HAS_CFI)
        if (!handled_trap && (!is_brk || brk_imm == 0x5502U || brk_imm == 0x0001U)) {
            thesis_safe_write("[SECURITY_TRAP] mechanism=CFI Sygnal: SIGTRAP (5) [CFI Compiler Trap]\n");
            handled_trap = 1;
        }
#endif
#if defined(THESIS_HAS_BOUNDS) && !defined(THESIS_HAS_CFI)
        if (!handled_trap) {
            thesis_safe_write("[SECURITY_TRAP] mechanism=Bounds Sygnal: SIGTRAP (5) [UBSan Bounds Trap]\n");
            handled_trap = 1;
        }
#endif
#endif
        if (!handled_trap) {
            thesis_safe_write("[SECURITY_TRAP] Sygnal: SIGTRAP (5) [Breakpoint Trap]\n");
        }
        if (si) {
            thesis_safe_write_int("[!] Kod bledu (si_code): ", si->si_code);
        }
    } else if (sig == SIGBUS) {
#if defined(__ARM_FEATURE_PAC_DEFAULT)
        if (fault_addr >= 0x10000ULL) {
            thesis_safe_write("[SECURITY_TRAP] mechanism=PAC Sygnal: SIGBUS (7) [PAC Pointer Auth Fault]\n");
        } else {
            thesis_safe_write("[SECURITY_TRAP] Sygnal: SIGBUS (7) [Bus Error]\n");
        }
#else
        thesis_safe_write("[SECURITY_TRAP] Sygnal: SIGBUS (7) [Bus Error]\n");
#endif
        if (si) {
            thesis_safe_write_int("[!] Kod bledu (si_code): ", si->si_code);
        }
    } else {
        thesis_safe_write_int("[!] Sygnal nieznany: ", sig);
        if (si) {
            thesis_safe_write_int("[!] Kod bledu (si_code): ", si->si_code);
        }
    }

    if (si) {
        thesis_safe_write_hex("[!] Adres bledu: ", fault_addr);
    }
    thesis_safe_write_hex("[!] PC: ", pc);

#ifdef __linux__
    /*
     * Wypisujemy offset instrukcji względem początku głównego pliku ELF (niezależny od ASLR).
     * Sprawdzamy też górną granicę (&_end), żeby nie wypisywać bzdurnych offsetów,
     * gdy błąd wystąpi wewnątrz funkcji bibliotecznej z libc.so (np. w memcpy).
     */
    unsigned long long img_start = (unsigned long long)(uintptr_t)&__executable_start;
    unsigned long long img_end = (unsigned long long)(uintptr_t)&_end;
    if (pc >= img_start && pc < img_end) {
        thesis_safe_write_hex("[!] PC_OFFSET: ", pc - img_start);
    }
#endif

    _exit(128 + sig);
}

THESIS_NO_MEMTAG __attribute__((constructor(102), used)) static void
init_thesis_fault_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_flags = SA_SIGINFO;
    sa.sa_sigaction = thesis_fault_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGTRAP, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Pomiar czasu w nanosekundach. Na ARM64 czytamy bezpośrednio licznik sprzętowy
 * cntvct_el0 (bardzo niski narzut, bez wywołania systemowego).
 */
static inline uint64_t get_time_ns(void) {
#if defined(__aarch64__)
    uint64_t cnt, freq;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(cnt) :: "memory");
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    if (freq == 0) {
        freq = 62500000;
    }
    return (uint64_t)(((unsigned __int128)cnt * 1000000000ULL) / freq);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

#ifdef __cplusplus
}
#endif

#endif /* UTILS_H */
