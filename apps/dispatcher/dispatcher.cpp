#include "utils.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#if defined(__linux__)
#include <link.h>
#endif

using CallbackFn = void (*)();

/* Funkcja, do której atakujący próbuje przekierować sterowanie w teście D1. */
__attribute__((noinline)) void unauthorized_target_func() {
    thesis_log_exploit_success(
        "D1_stack_smash (Przejecie adresu powrotu LR i wykonanie nieautoryzowanej funkcji)");
    _exit(0);
}

/*
 * Poprawna funkcja wywoływana przez wskaźnik w normalnym trybie.
 * Instrukcja nop na samym początku jest kluczowa dla czystości testu D4:
 * - Gdy BTI jest wyłączone, pod offsetem +0 jest nop, a pod +4 zwykły powrót ret.
 *   Skok pod valid_callback+4 nie psuje wtedy wskaźnika stosu i program czysto kończy pracę.
 * - Gdy BTI jest włączone, kompilator wstawia pod +0 instrukcję lądowiska "bti c",
 *   a nasz nop przesuwa się pod +4. Skok pod +4 omija "bti c" i procesor od razu zgłasza SIGILL.
 */
__attribute__((noinline)) void valid_callback() {
    asm volatile("nop" ::: "memory");
}

/* Funkcja o innej liście argumentów niż CallbackFn - powinna zostać zablokowana przez CFI w D2. */
__attribute__((noinline)) void malicious_callback_diff_type(int x, double y) {
    thesis_log_exploit_success(
        "D2_indirect_call_hijack (Wykonanie funkcji o niezgodnej sygnaturze typu)");
    [[maybe_unused]] volatile int b = 2 + x + (int)y;
}

/*
 * Funkcja o dokładnie takim samym typie jak CallbackFn (void (*)()).
 * Pokazuje praktyczne ograniczenie CFI: skoro typ się zgadza, kompilator pozwala na wywołanie.
 */
__attribute__((noinline)) void malicious_callback_same_type() {
    thesis_log_exploit_success(
        "D2_bypass_cfi (Obejscie CFI przez funkcje o zgodnej sygnaturze typu)");
    [[maybe_unused]] volatile int b = 666;
}

class EventHandler {
public:
    virtual void handle() { [[maybe_unused]] volatile int c = 3; }
    virtual ~EventHandler() = default;
};

class UnrelatedMalicious {
public:
    virtual void __attribute__((noinline)) fake_handle() {
        thesis_log_exploit_success(
            "D3_vtable_hijack (Wykonanie metody z podmienionej tablicy vtable)");
        [[maybe_unused]] volatile int d = 4;
    }
    virtual ~UnrelatedMalicious() = default;
};

[[maybe_unused]] static UnrelatedMalicious malicious_instance;

/* Pusta funkcja pomocnicza wymuszająca odłożenie rejestru powrotu x30 (LR) na stos. */
__attribute__((noinline)) void dummy_leaf() { asm volatile("" ::: "memory"); }

__attribute__((noinline)) void vulnerable_stack_func() {
    char buffer[16];
    dummy_leaf();

#ifdef BUG_D1
    /*
     * Scenariusz D1: przepełnienie bufora na stosie nadpisujące zapisany adres powrotu x30.
     * Zapisujemy 8 słów 64-bitowych poza buforem, dzięki czemu trafiamy zarówno w kanarka stosu,
     * jak i w podpisany przez PAC rejestr LR w ramce stosu.
     */
    thesis_log_attack_trigger("D1_stack_smash");
    uintptr_t target = reinterpret_cast<uintptr_t>(unauthorized_target_func);
    volatile uintptr_t *words = reinterpret_cast<volatile uintptr_t *>(buffer);
    size_t count = 64 / sizeof(uintptr_t);
    /* Bariera dla optymalizatora Clang -O3, żeby nie wycinał iteracji pętli powyżej 16 B. */
    asm volatile("" : "+r"(words), "+r"(count) :: "memory");
    for (size_t i = 0; i < count; ++i) {
        words[i] = target;
    }
    asm volatile("" ::: "memory");
#else
    buffer[0] = 1;
    asm volatile("" : "+m"(buffer) :: "memory");
#endif
}

#if defined(__aarch64__) && defined(__linux__) && defined(__ARM_FEATURE_BTI_DEFAULT)
struct BtiProtectRequest {
    int prot;
    int status;
};

/*
 * Zarządza flagą PROT_BTI na wykonywalnym segmencie kodu głównego programu.
 * Korzystamy z nagłówków ELF (dl_iterate_phdr), dzięki czemu kolejność funkcji
 * po optymalizacji ThinLTO nie ma znaczenia. Przed wyjściem z programu wyłączamy
 * PROT_BTI, ponieważ pliki startowe/końcowe glibc (crtn.o/_fini) na Ubuntu 24.04
 * nie mają instrukcji lądowiska BTI.
 */
static int bti_phdr_callback(struct dl_phdr_info *info, size_t /*size*/, void *data) {
    /* Pusty dlpi_name oznacza główny plik wykonywalny naszego procesu. */
    if (info->dlpi_name == nullptr || info->dlpi_name[0] != '\0') {
        return 0;
    }
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        return -1;
    }
    uintptr_t mask = ~static_cast<uintptr_t>(page_size - 1);
    BtiProtectRequest *req = static_cast<BtiProtectRequest *>(data);

    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &phdr = info->dlpi_phdr[i];
        if (phdr.p_type == PT_LOAD && (phdr.p_flags & PF_X) != 0) {
            uintptr_t seg_start = (info->dlpi_addr + phdr.p_vaddr) & mask;
            uintptr_t seg_end = (info->dlpi_addr + phdr.p_vaddr + phdr.p_memsz + page_size - 1) & mask;
            if (mprotect(reinterpret_cast<void *>(seg_start),
                         seg_end - seg_start,
                         req->prot) == 0) {
                if (req->status >= 0) {
                    req->status = 1;
                }
            } else {
                req->status = -errno;
            }
        }
    }
    return 1;
}
#endif

static void activate_bti_protection(void) {
#if defined(__aarch64__) && defined(__linux__) && defined(__ARM_FEATURE_BTI_DEFAULT)
    BtiProtectRequest req = {PROT_READ | PROT_EXEC | PROT_BTI, 0};
    dl_iterate_phdr(bti_phdr_callback, &req);
    if (req.status > 0) {
        thesis_safe_write("[SECURITY_INIT] Wlaczono ochrone PROT_BTI dla segmentu kodu programu\n");
    } else if (req.status < 0) {
        thesis_security_init_error("mprotect(PROT_BTI): kernel or CPU rejected BTI page protection");
    } else {
        thesis_security_init_error("mprotect(PROT_BTI): executable ELF segment not found");
    }
#endif
}

static void deactivate_bti_protection(void) {
#if defined(__aarch64__) && defined(__linux__) && defined(__ARM_FEATURE_BTI_DEFAULT)
    BtiProtectRequest req = {PROT_READ | PROT_EXEC, 0};
    dl_iterate_phdr(bti_phdr_callback, &req);
#endif
}

void run_dispatcher(int iterations) {
    CallbackFn cb = valid_callback;
    EventHandler *handler = new EventHandler();

#ifdef BUG_D2
    void *malicious_addr = reinterpret_cast<void *>(malicious_callback_diff_type);
    std::memcpy(&cb, &malicious_addr, sizeof(void *));
#endif

#ifdef BUG_D2_BYPASS
    void *malicious_addr = reinterpret_cast<void *>(malicious_callback_same_type);
    std::memcpy(&cb, &malicious_addr, sizeof(void *));
#endif

#ifdef BUG_D3
    void **obj_ptr = reinterpret_cast<void **>(handler);
    void **malicious_ptr = reinterpret_cast<void **>(&malicious_instance);
    *obj_ptr = *malicious_ptr;
#endif

#ifdef BUG_D4
    void *invalid_bti_target = reinterpret_cast<char *>(valid_callback) + 4;
    std::memcpy(&cb, &invalid_bti_target, sizeof(void *));
#endif

    /* Bariery kompilatora, żeby optymalizator nie zamienił wywołań pośrednich na bezpośrednie. */
    asm volatile("" : "+r"(cb));
    asm volatile("" : "+r"(handler));

    activate_bti_protection();

#ifdef BUG_D2
    thesis_log_attack_trigger("D2_indirect_call_hijack");
#endif
#ifdef BUG_D2_BYPASS
    thesis_log_attack_trigger("D2_bypass_cfi");
#endif
#ifdef BUG_D3
    thesis_log_attack_trigger("D3_vtable_hijack");
#endif
#ifdef BUG_D4
    thesis_log_attack_trigger("D4_bti_landing");
#endif

    uint64_t start_time = get_time_ns();
    for (int i = 0; i < iterations; ++i) {
        cb();
        handler->handle();
        vulnerable_stack_func();
    }
    uint64_t end_time = get_time_ns();

    deactivate_bti_protection();

#ifdef BUG_D4
    thesis_log_exploit_success(
        "D4_bti_landing (Skok pod valid_callback+4 przeszedl bez zatrzymania przez BTI)");
#endif

    std::printf("Czas_wykonania_ns:%llu\n", (unsigned long long)(end_time - start_time));
    delete handler;
}

int main(int argc, char **argv) {
    int iter = (argc > 1) ? std::atoi(argv[1]) : 1;
    run_dispatcher(iter);
    return 0;
}
