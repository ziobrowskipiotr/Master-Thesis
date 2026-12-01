#include "utils.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdint.h>

/* Prosty rekord przechowywany w naszym magazynie klucz-wartość na stercie. */
struct Record {
    uint32_t key;
    char *data;
};

void process_kv_workload(int num_records, int access_iterations) {
    if (num_records <= 0 || access_iterations < 0) {
        thesis_safe_write("Nieprawidlowe parametry uruchomienia (num_records <= 0 lub access_iterations < 0)!\n");
        std::exit(1);
    }

    Record **store = static_cast<Record **>(std::malloc(static_cast<size_t>(num_records) * sizeof(Record *)));
    if (store == nullptr) {
        thesis_safe_write("Blad alokacji tablicy rekordow!\n");
        std::exit(1);
    }

    /* Etap 1: masowa alokacja rekordów na stercie. */
    uint64_t t0 = get_time_ns();
    for (int i = 0; i < num_records; ++i) {
        Record *r = static_cast<Record *>(std::malloc(sizeof(Record)));
        if (r == nullptr) {
            thesis_safe_write("Blad alokacji struktury rekordu!\n");
            std::exit(1);
        }
        r->key = static_cast<uint32_t>(i);
        r->data = static_cast<char *>(std::malloc(64));
        if (r->data == nullptr) {
            thesis_safe_write("Blad alokacji bufora danych rekordu!\n");
            std::exit(1);
        }
        std::strcpy(r->data, "Przykładowe poprawne dane rekordu");
        store[i] = r;
    }
    uint64_t t1 = get_time_ns();

    /* Etap 2: wielokrotny odczyt i modyfikacja rekordów (narzut sprawdzania wskaźników w pętli). */
    volatile char dummy = 0;
    for (int iter = 0; iter < access_iterations; ++iter) {
        for (int i = 0; i < num_records; ++i) {
            dummy = store[i]->data[0];
            store[i]->data[0] = static_cast<char>(dummy + 1);
        }
    }
    uint64_t t2 = get_time_ns();

    /* Wybieramy środkowy rekord do testów błędów czasowych (temporalnych). */
    Record *target = store[num_records / 2];
    std::free(target->data);

#if !defined(BUG_M1) && !defined(BUG_M2)
    target->data = nullptr;
#endif

#ifdef BUG_M1
    /*
     * Scenariusz M1 (Heap Use-After-Free):
     * Przed chwilą zwolniliśmy bufor target->data, ale wskaźnik nadal pokazuje stare miejsce.
     * Próbujemy tam zapisać nowe dane. Wywołanie getpid() wymusza przejście do jądra,
     * żeby tryb asynchroniczny MTE zdążył zgłosić błąd przed wypisaniem sukcesu ataku.
     */
    thesis_log_attack_trigger("M1_use_after_free");
    std::strcpy(target->data, "Nieautoryzowany zapis po free");
    asm volatile("" : "+m"(*target->data) :: "memory");
    (void)getpid();
    thesis_log_exploit_success(
        "M1_use_after_free (Zapis do zwolnionej pamieci na stercie przeszedl bez wykrycia)");
#endif

#ifdef BUG_M2
    /*
     * Scenariusz M2 (Heap Double-Free):
     * Drugi raz zwalniamy ten sam wskaźnik na stercie.
     */
    thesis_log_attack_trigger("M2_double_free");
    std::free(target->data);
    (void)getpid();
    thesis_log_exploit_success(
        "M2_double_free (Podwojne zwolnienie tego samego bloku przeszlo bez wykrycia)");
#endif

#ifdef BUG_M3
    /*
     * Scenariusz M3 (Stack Use-After-Scope):
     * Zapamiętujemy wskaźnik do tablicy lokalnej z pierwszego bloku klamrowego.
     * Po wyjściu z bloku jej czas życia mija, a w drugim bloku to miejsce na stosie
     * przejmuje nowa zmienna (z nowym tagiem w MTE/HWASan lub zatrutym cieniem w ASan).
     */
    char *stack_uaf_ptr = nullptr;
    {
        char scope_buf[32] = {0};
        stack_uaf_ptr = scope_buf;
        asm volatile("" : "+r"(stack_uaf_ptr), "+m"(scope_buf) :: "memory");
    }
    {
        char reused_scope_buf[32] = {1};
        char *reused_ptr = reused_scope_buf;
        asm volatile("" : "+r"(reused_ptr), "+m"(reused_scope_buf) :: "memory");
        thesis_log_attack_trigger("M3_stack_use_after_scope");
        stack_uaf_ptr[0] = 'X';
        asm volatile("" : "+m"(stack_uaf_ptr[0]), "+m"(reused_scope_buf) :: "memory");
    }
    (void)getpid();
    thesis_log_exploit_success(
        "M3_stack_use_after_scope (Zapis do zmiennej lokalnej poza jej zasiegiem przeszedl bez wykrycia)");
#endif

    /* Etap 3: sprzątanie pozostałych rekordów ze sterty. */
    uint64_t t3 = get_time_ns();
    for (int i = 0; i < num_records; ++i) {
        Record *r = store[i];
        if (r->data != nullptr && r != target) {
            std::free(r->data);
        }
        std::free(r);
    }
    std::free(store);
    uint64_t t4 = get_time_ns();

    (void)getpid();
    std::printf("Czas_Alokacji_ns:%llu\n", (unsigned long long)(t1 - t0));
    std::printf("Czas_Przetwarzania_ns:%llu\n", (unsigned long long)(t2 - t1));
    std::printf("Czas_Sprzatania_ns:%llu\n", (unsigned long long)(t4 - t3));
}

int main(int argc, char **argv) {
    int records = (argc > 1) ? std::atoi(argv[1]) : 50000;
    int iters = (argc > 2) ? std::atoi(argv[2]) : 1000;

    process_kv_workload(records, iters);
    return 0;
}
