/* rijndael-cli.c
 * Windows CLI утилита для шифрования/дешифрования файлов
 * Использует реализацию Rijndael (AES) из книги Брюса Шнайера
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "rijndael-api-ref.h"

#define BLOCK_SIZE_128 128
#define KEY_SIZE_128 128
#define KEY_SIZE_192 192
#define KEY_SIZE_256 256

static void print_usage(const char *prog_name) {
    fprintf(stderr, 
        "Использование: %s <encrypt|decrypt> <input_file> <output_file> <key_hex> [опции]\n"
        "\n"
        "Операции:\n"
        "  encrypt     - Зашифровать файл\n"
        "  decrypt     - Расшифровать файл\n"
        "\n"
        "Параметры:\n"
        "  input_file  - Имя входного файла\n"
        "  output_file - Имя выходного файла\n"
        "  key_hex     - Ключ в шестнадцатеричном формате\n"
        "                Для AES-128: 32 символа (16 байт)\n"
        "                Для AES-192: 48 символов (24 байта)\n"
        "                Для AES-256: 64 символа (32 байта)\n"
        "\n"
        "Опции:\n"
        "  -m <mode>   - Режим шифрования: ecb (по умолчанию) или cbc\n"
        "  -k <bits>   - Размер ключа: 128, 192 или 256 (по умолчанию: 128)\n"
        "  -i <iv_hex> - Начальный вектор (IV) для режима CBC в hex\n"
        "                Если не указан, будет использован нулевой IV\n"
        "  -v          - Подробный вывод\n"
        "\n"
        "Примеры:\n"
        "  %s encrypt file.txt file.enc 000102030405060708090a0b0c0d0e0f\n"
        "  %s decrypt file.enc file.txt 000102030405060708090a0b0c0d0e0f\n"
        "  %s encrypt file.txt file.enc 000102030405060708090a0b0c0d0e0f -m cbc -k 256\n"
        "\n",
        prog_name, prog_name, prog_name, prog_name
    );
}

/* Преобразует строку hex в байты */
static int hex_to_bytes(const char *hex, BYTE *bytes, int max_bytes) {
    int len = strlen(hex);
    if (len % 2 != 0) {
        return -1;
    }
    int byte_count = len / 2;
    if (byte_count > max_bytes) {
        return -1;
    }
    
    for (int i = 0; i < byte_count; i++) {
        char c1 = hex[2*i];
        char c2 = hex[2*i+1];
        int val1, val2;
        
        if (c1 >= '0' && c1 <= '9') val1 = c1 - '0';
        else if (c1 >= 'a' && c1 <= 'f') val1 = c1 - 'a' + 10;
        else if (c1 >= 'A' && c1 <= 'F') val1 = c1 - 'A' + 10;
        else return -1;
        
        if (c2 >= '0' && c2 <= '9') val2 = c2 - '0';
        else if (c2 >= 'a' && c2 <= 'f') val2 = c2 - 'a' + 10;
        else if (c2 >= 'A' && c2 <= 'F') val2 = c2 - 'A' + 10;
        else return -1;
        
        bytes[i] = (BYTE)((val1 << 4) | val2);
    }
    
    return byte_count;
}

/* Преобразует байты в hex строку */
static void bytes_to_hex(const BYTE *bytes, int count, char *hex) {
    for (int i = 0; i < count; i++) {
        sprintf(hex + 2*i, "%02x", bytes[i]);
    }
}

/* Читает файл целиком */
static int read_file(const char *filename, BYTE **data, long *size) {
    FILE *f = fopen(filename, "rb");
    if (!f) {
        fprintf(stderr, "Ошибка: не удалось открыть файл '%s': %s\n", filename, strerror(errno));
        return -1;
    }
    
    fseek(f, 0, SEEK_END);
    *size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    *data = (BYTE*)malloc(*size);
    if (!*data) {
        fprintf(stderr, "Ошибка: не удалось выделить память\n");
        fclose(f);
        return -1;
    }
    
    size_t read_size = fread(*data, 1, *size, f);
    fclose(f);
    
    if (read_size != (size_t)*size) {
        fprintf(stderr, "Ошибка: не удалось прочитать файл полностью\n");
        free(*data);
        return -1;
    }
    
    return 0;
}

/* Записывает данные в файл */
static int write_file(const char *filename, const BYTE *data, int size) {
    FILE *f = fopen(filename, "wb");
    if (!f) {
        fprintf(stderr, "Ошибка: не удалось создать файл '%s': %s\n", filename, strerror(errno));
        return -1;
    }
    
    size_t written = fwrite(data, 1, size, f);
    fclose(f);
    
    if (written != (size_t)size) {
        fprintf(stderr, "Ошибка: не удалось записать файл полностью\n");
        return -1;
    }
    
    return 0;
}

/* PKCS7 padding */
static int add_padding(BYTE *data, int data_len, int block_size_bytes) {
    int pad_len = block_size_bytes - (data_len % block_size_bytes);
    for (int i = 0; i < pad_len; i++) {
        data[data_len + i] = (BYTE)pad_len;
    }
    return data_len + pad_len;
}

/* Удаляет PKCS7 padding */
static int remove_padding(BYTE *data, int data_len, int *output_len) {
    if (data_len == 0) {
        *output_len = 0;
        return 0;
    }
    
    int pad_len = data[data_len - 1];
    if (pad_len > data_len || pad_len == 0) {
        *output_len = data_len;
        return -1; // Неверный padding
    }
    
    // Проверяем, что все байты padding одинаковы
    for (int i = data_len - pad_len; i < data_len; i++) {
        if (data[i] != pad_len) {
            *output_len = data_len;
            return -1;
        }
    }
    
    *output_len = data_len - pad_len;
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 5) {
        print_usage(argv[0]);
        return 1;
    }
    
    const char *operation = argv[1];
    const char *input_file = argv[2];
    const char *output_file = argv[3];
    const char *key_hex = argv[4];
    
    BYTE direction;
    if (strcmp(operation, "encrypt") == 0) {
        direction = DIR_ENCRYPT;
    } else if (strcmp(operation, "decrypt") == 0) {
        direction = DIR_DECRYPT;
    } else {
        fprintf(stderr, "Ошибка: неверная операция '%s'. Используйте 'encrypt' или 'decrypt'\n", operation);
        print_usage(argv[0]);
        return 1;
    }
    
    // Парсинг опций
    BYTE mode = MODE_ECB;
    int key_bits = KEY_SIZE_128;
    char iv_hex[33] = {0};
    int verbose = 0;
    
    for (int i = 5; i < argc; i++) {
        if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) {
            if (strcmp(argv[i+1], "ecb") == 0) {
                mode = MODE_ECB;
            } else if (strcmp(argv[i+1], "cbc") == 0) {
                mode = MODE_CBC;
            } else {
                fprintf(stderr, "Ошибка: неверный режим '%s'. Используйте 'ecb' или 'cbc'\n", argv[i+1]);
                return 1;
            }
            i++;
        } else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc) {
            key_bits = atoi(argv[i+1]);
            if (key_bits != 128 && key_bits != 192 && key_bits != 256) {
                fprintf(stderr, "Ошибка: неверный размер ключа '%d'. Используйте 128, 192 или 256\n", key_bits);
                return 1;
            }
            i++;
        } else if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            strncpy(iv_hex, argv[i+1], sizeof(iv_hex) - 1);
            i++;
        } else if (strcmp(argv[i], "-v") == 0) {
            verbose = 1;
        } else {
            fprintf(stderr, "Ошибка: неизвестная опция '%s'\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }
    
    // Проверка длины ключа
    int key_hex_len = strlen(key_hex);
    int expected_key_hex_len = key_bits / 4; // ключ в hex = ключ_в_битах / 4
    if (key_hex_len != expected_key_hex_len) {
        fprintf(stderr, "Ошибка: длина ключа неверна. Ожидается %d символов hex для %d-битного ключа\n",
                expected_key_hex_len, key_bits);
        return 1;
    }
    
    if (verbose) {
        printf("Операция: %s\n", operation);
        printf("Входной файл: %s\n", input_file);
        printf("Выходной файл: %s\n", output_file);
        printf("Режим: %s\n", mode == MODE_ECB ? "ECB" : "CBC");
        printf("Размер ключа: %d бит\n", key_bits);
    }
    
    // Читаем входной файл
    BYTE *input_data;
    long input_size;
    if (read_file(input_file, &input_data, &input_size) != 0) {
        return 1;
    }
    
    if (verbose) {
        printf("Размер входного файла: %ld байт\n", input_size);
    }
    
    // Инициализация ключа
    keyInstance keyInst;
    keyInst.blockLen = BLOCK_SIZE_128;
    int result = makeKey(&keyInst, direction, key_bits, (char*)key_hex);
    if (result != TRUE) {
        fprintf(stderr, "Ошибка создания ключа: %d\n", result);
        free(input_data);
        return 1;
    }
    
    // Инициализация шифра
    cipherInstance cipherInst;
    cipherInst.blockLen = BLOCK_SIZE_128;
    
    char *iv = NULL;
    if (mode == MODE_CBC) {
        if (iv_hex[0] == '\0') {
            // Генерируем нулевой IV
            static char zero_iv[33] = "00000000000000000000000000000000";
            iv = zero_iv;
        } else {
            iv = iv_hex;
        }
    }
    
    result = cipherInit(&cipherInst, mode, iv);
    if (result != TRUE) {
        fprintf(stderr, "Ошибка инициализации шифра: %d\n", result);
        free(input_data);
        return 1;
    }
    
    // Обработка данных
    BYTE *output_data;
    int output_size;
    
    if (direction == DIR_ENCRYPT) {
        // Шифрование: добавляем padding
        int padded_size = ((input_size + 15) / 16) * 16; // Округляем до размера блока
        output_data = (BYTE*)malloc(padded_size);
        if (!output_data) {
            fprintf(stderr, "Ошибка: не удалось выделить память\n");
            free(input_data);
            return 1;
        }
        
        memcpy(output_data, input_data, input_size);
        int actual_padded_size = add_padding(output_data, (int)input_size, 16);
        
        // Шифруем
        // ВАЖНО: blockEncrypt ожидает размер в битах, а не в байтах!
        int encrypted_size_bits = blockEncrypt(&cipherInst, &keyInst, output_data, 
                                          actual_padded_size * 8, output_data);
        if (encrypted_size_bits < 0) {
            fprintf(stderr, "Ошибка шифрования: %d\n", encrypted_size_bits);
            free(input_data);
            free(output_data);
            return 1;
        }
        // Конвертируем размер из битов обратно в байты
        output_size = encrypted_size_bits / 8;
        
        if (verbose) {
            printf("Размер после padding: %d байт\n", actual_padded_size);
            printf("Размер зашифрованного файла: %d байт\n", output_size);
        }
    } else {
        // Дешифрование
        if (input_size % 16 != 0) {
            fprintf(stderr, "Ошибка: размер зашифрованного файла должен быть кратен 16 байтам\n");
            free(input_data);
            return 1;
        }
        
        output_data = (BYTE*)malloc((size_t)input_size);
        if (!output_data) {
            fprintf(stderr, "Ошибка: не удалось выделить память\n");
            free(input_data);
            return 1;
        }
        
        // Дешифруем
        // ВАЖНО: blockDecrypt ожидает размер в битах, а не в байтах!
        int decrypted_size_bits = blockDecrypt(&cipherInst, &keyInst, input_data, 
                                         (int)input_size * 8, output_data);
        if (decrypted_size_bits < 0) {
            fprintf(stderr, "Ошибка дешифрования: %d\n", decrypted_size_bits);
            free(input_data);
            free(output_data);
            return 1;
        }
        // Конвертируем размер из битов обратно в байты
        int decrypted_size = decrypted_size_bits / 8;
        
        // Удаляем padding
        int unpadded_size;
        if (remove_padding(output_data, decrypted_size, &unpadded_size) != 0) {
            fprintf(stderr, "Предупреждение: возможно неверный padding, сохраняем все данные\n");
            unpadded_size = decrypted_size;
        }
        output_size = unpadded_size;
        
        if (verbose) {
            printf("Размер после дешифрования: %d байт\n", decrypted_size);
            printf("Размер после удаления padding: %d байт\n", output_size);
        }
    }
    
    // Записываем результат
    if (write_file(output_file, output_data, output_size) != 0) {
        free(input_data);
        free(output_data);
        return 1;
    }
    
    if (verbose) {
        printf("Операция успешно завершена!\n");
    } else {
        printf("OK\n");
    }
    
    free(input_data);
    free(output_data);
    return 0;
}

