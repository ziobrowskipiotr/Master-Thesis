#include "utils.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* Mały bufor w sekcji globalnej do testu przepełnienia pamięci globalnej (P3). */
uint8_t global_buffer[16] = {0};

/*
 * Parser prostego formatu binarnego TLV (Type, Length, Value).
 * Każdy rekord ma 1 bajt typu, 1 bajt długości oraz ciąg bajtów danych.
 */
__attribute__((noinline)) void parse_records(const uint8_t *input_buffer, size_t size) {
    size_t offset = 0;
    uint8_t stack_buffer[16];

    uint64_t start_time = get_time_ns();

    while (offset < size) {
        if (offset + 2 > size) {
            break;
        }

        uint8_t type = input_buffer[offset];
        uint8_t length = input_buffer[offset + 1];
        offset += 2;

#ifndef BUG_P4
        if (offset + length > size) {
            break;
        }
#endif

        uint8_t *heap_buffer = (uint8_t *)malloc(length > 0 ? (size_t)length : 1U);
        if (heap_buffer == NULL) {
            fprintf(stderr, "Blad alokacji pamieci na stercie!\n");
            break;
        }

#ifdef BUG_P1
        /*
         * Scenariusz P1 (Heap Buffer Overflow):
         * Alokujemy bufor o rozmiarze length, ale kopiujemy do niego o 8 bajtów za dużo.
         */
        thesis_log_attack_trigger("P1_heap_overflow");
        memcpy(heap_buffer, input_buffer + offset, (size_t)length + 8);
        __asm__ __volatile__("" : "+m"(*heap_buffer) :: "memory");
        (void)getpid();
        thesis_log_exploit_success(
            "P1_heap_overflow (Przepelnienie bufora sterty przeszlo bez wykrycia)");
#elif defined(BUG_P4)
        size_t safe_copy = (offset + length <= size) ? length : (size - offset);
        memcpy(heap_buffer, input_buffer + offset, safe_copy);
#else
        memcpy(heap_buffer, input_buffer + offset, length);
#endif

#ifdef BUG_P2
        /*
         * Scenariusz P2 (Stack Buffer Overflow):
         * Kopiujemy 64 bajty do 16-bajtowej tablicy lokalnej na stosie.
         */
        size_t p2_len = (size_t)length + 48;
        thesis_log_attack_trigger("P2_stack_overflow");
        memcpy(stack_buffer, input_buffer + offset, p2_len);
        __asm__ __volatile__("" : "+m"(stack_buffer) :: "memory");
        (void)getpid();
        thesis_log_exploit_success(
            "P2_stack_overflow (Przepelnienie bufora stosu przeszlo bez wykrycia)");
#else
        stack_buffer[0] = type;
        __asm__ __volatile__("" : "+m"(stack_buffer) :: "memory");
#endif

#ifdef BUG_P3
        /*
         * Scenariusz P3 (Global Buffer Overflow):
         * Kopiujemy 48 bajtów do 16-bajtowego bufora w pamięci globalnej (.bss/.data).
         */
        size_t glob_len = (size_t)length + 32;
        thesis_log_attack_trigger("P3_global_overflow");
        memcpy(global_buffer, input_buffer + offset, glob_len);
        __asm__ __volatile__("" : "+m"(global_buffer) :: "memory");
        (void)getpid();
        thesis_log_exploit_success(
            "P3_global_overflow (Przepelnienie bufora globalnego przeszlo bez wykrycia)");
#endif

#ifdef BUG_P4
        /*
         * Scenariusz P4 (Heap Out-of-Bounds Read):
         * Nagłówek rekordu podaje większą długość niż rozmiar pliku skopiowanego na stertę,
         * więc odczytujemy bajt spoza zaalokowanego bufora wejściowego.
         */
        if (offset + length > size) {
            thesis_log_attack_trigger("P4_heap_oob_read");
            volatile uint8_t leak = input_buffer[offset + length];
            (void)leak;
            (void)getpid();
            thesis_log_exploit_success(
                "P4_heap_oob_read (Odczyt poza granica sterty przeszedl bez wykrycia)");
            free(heap_buffer);
            break;
        }
#endif

#ifdef BUG_P5
        /*
         * Scenariusz P5 (Sub-granule Overflow):
         * Sprzętowe MTE nadaje jeden wspólny tag każdemu blokowi 16 bajtów.
         * Alokujemy 8 bajtów i zapisujemy 12 bajtów, więc wychodzimy poza naszą tablicę,
         * ale wciąż mieścimy się w tym samym 16-bajtowym kafelku MTE.
         * MTE tego nie widzi, natomiast ASan, HWASan oraz Fortify Source 3 wykrywają błąd.
         */
        size_t alloc_sz = 8;
        size_t copy_sz = 12;
        __asm__ __volatile__("" : "+r"(alloc_sz), "+r"(copy_sz) :: "memory");
        uint8_t *sub_buffer = (uint8_t *)malloc(alloc_sz);
        if (sub_buffer != NULL) {
            thesis_log_attack_trigger("P5_subgranule_overflow");
            memcpy(sub_buffer, input_buffer + offset, copy_sz);
            __asm__ __volatile__("" : "+r"(sub_buffer) :: "memory");
            volatile uint8_t leak_p5 = sub_buffer[11];
            (void)leak_p5;
            (void)getpid();
            free(sub_buffer);
            thesis_log_exploit_success(
                "P5_subgranule_overflow (Nadpisanie wewnatrz 16-bajtowego kafelka MTE przeszlo bez wykrycia)");
        }
#endif

#ifdef BUG_P6
        /*
         * Scenariusz P6 (Stack Data-Oriented Programming - DOP):
         * Bufor tekstowy i flaga uprawnień leżą obok siebie wewnątrz jednej struktury.
         * Przepełnienie bufora o 4 bajty podmienia wartość is_admin bez ruszania kanarka stosu
         * ani adresu powrotu. Pokazuje to ślepą plamkę ochrony obiektowej (intra-object overflow).
         */
        struct {
            char user_buffer[16];
            volatile uint32_t is_admin;
        } dop_frame;
        memset(dop_frame.user_buffer, 0, sizeof(dop_frame.user_buffer));
        dop_frame.is_admin = 0;

        uint32_t admin_val = 0x1337BEEF;
        char payload[20];
        memset(payload, 'A', 16);
        memcpy(payload + 16, &admin_val, 4);

        thesis_log_attack_trigger("P6_stack_dop");
        memcpy(dop_frame.user_buffer, payload, 20);
        __asm__ __volatile__("" : "+m"(dop_frame) :: "memory");
        (void)getpid();

        if (dop_frame.is_admin == 0x1337BEEF) {
            thesis_log_exploit_success(
                "P6_stack_dop (Flaga is_admin wewnatrz struktury zostala podmieniona na 0x1337BEEF)");
        }
#endif

        static uint64_t packet_counts[256] = {0};
        packet_counts[type]++;

        uint8_t checksum = 0;
        for (int i = 0; i < length; i++) {
            checksum ^= heap_buffer[i];
        }
        __asm__ volatile("" : "+r"(checksum));

        free(heap_buffer);
        offset += length;
    }

    (void)getpid();
    uint64_t end_time = get_time_ns();
    printf("Czas_Parsowania_ns:%llu\n", (unsigned long long)(end_time - start_time));
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Uzycie: %s <plik_datasetu.bin>\n", argv[0]);
        return 1;
    }

    const char *filepath = argv[1];
    int fd = open(filepath, O_RDONLY);
    if (fd == -1) {
        perror("Blad otwarcia pliku");
        return 1;
    }

    struct stat sb;
    if (fstat(fd, &sb) == -1) {
        perror("Blad odczytu metadanych pliku");
        close(fd);
        return 1;
    }

    if (sb.st_size <= 0) {
        fprintf(stderr, "Plik wejsciowy jest pusty.\n");
        close(fd);
        return 1;
    }

    uint8_t *file_in_memory =
        (uint8_t *)mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (file_in_memory == MAP_FAILED) {
        perror("Blad mapowania pliku do pamieci (mmap)");
        close(fd);
        return 1;
    }

    /*
     * Przenosimy bufor wejściowy z mmap na zwykłą stertę (malloc),
     * żeby alokatory i sanitizery mogły pilnować granic przy odczycie (test P4).
     */
    uint8_t *heap_input = (uint8_t *)malloc((size_t)sb.st_size);
    if (heap_input == NULL) {
        perror("Blad alokacji pamieci dla kopii danych");
        munmap(file_in_memory, (size_t)sb.st_size);
        close(fd);
        return 1;
    }
    memcpy(heap_input, file_in_memory, (size_t)sb.st_size);

    munmap(file_in_memory, (size_t)sb.st_size);
    close(fd);

    parse_records(heap_input, (size_t)sb.st_size);

    free(heap_input);
    return 0;
}
